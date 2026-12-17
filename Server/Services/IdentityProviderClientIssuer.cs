#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Google.Cloud.Storage.V1;
using Microsoft.Extensions.Options;
using UdapEd.Shared.Services.x509;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Services;

/// <summary>The <c>IdentityProviderClientIssuer</c> configuration of a host that issues client certificates.</summary>
public class IdentityProviderClientIssuerOptions
{
    /// <summary>The issuing certificate with its key (PKCS#12): a file, or empty to read <see cref="GcsObject"/>.</summary>
    public string? IntermediatePath { get; set; }

    public string GcsBucket { get; set; } = "cert_store_private";

    public string GcsObject { get; set; } = "pqc.fhirlabs/intermediates/SureFhir-PQC-Intermediate.p12";

    public string IntermediatePassword { get; set; } = "udap-test";

    /// <summary>Every certificate issued here names its host under this address, and nothing else.</summary>
    public string SubjectAltNamePrefix { get; set; } = "https://udaped.fhirlabs.net/hosts/";

    public string? Crl { get; set; } = "http://crl.fhircerts.net/crls/SureFhir-PQC-Intermediate.crl";

    public string? AuthorityInformationAccess { get; set; } = "http://crl.fhircerts.net/certs/SureFhir-PQC-Intermediate.cer";
}

/// <summary>
/// Issues a UdapEd host its own client certificate for identity providers, in the post-quantum community. Two
/// hosts that share one certificate are one client to an identity provider, and each registration replaces the
/// other's redirect URIs; a certificate per host keeps them apart. The subject alt name is always under
/// <see cref="IdentityProviderClientIssuerOptions.SubjectAltNamePrefix"/>, so a certificate from here cannot
/// name another party.
/// </summary>
public partial class IdentityProviderClientIssuer
{
    public const string CertificatePassword = "udap-test";

    private readonly IdentityProviderClientIssuerOptions _options;
    private readonly ILogger<IdentityProviderClientIssuer> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private byte[]? _intermediate;

    public IdentityProviderClientIssuer(
        IOptions<IdentityProviderClientIssuerOptions> options,
        ILogger<IdentityProviderClientIssuer> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    [GeneratedRegex("^[a-z0-9]{16,64}$")]
    private static partial Regex HostIdPattern();

    public static bool IsHostId(string? hostId) => hostId != null && HostIdPattern().IsMatch(hostId);

    /// <summary>A PKCS#12 file with the new certificate, its key, and the certificate that issued it.</summary>
    public async Task<byte[]> IssueAsync(string hostId, CancellationToken token)
    {
        if (!IsHostId(hostId))
        {
            throw new ArgumentException("A host id is 16 to 64 lowercase letters and digits.", nameof(hostId));
        }

        using var intermediate = X509CertificateLoader.LoadPkcs12(
            await IntermediateAsync(token), _options.IntermediatePassword, X509KeyStorageFlags.Exportable);
        using var intermediateKey = intermediate.GetMLDsaPrivateKey()
            ?? throw new InvalidOperationException("The issuing certificate has no ML-DSA key.");

        var subjectAltName = _options.SubjectAltNamePrefix + hostId;
        var name = new X500DistinguishedNameBuilder();
        name.AddCommonName($"UdapEd host {hostId[..8]}");
        name.AddOrganizationalUnitName("UDAP");
        name.AddOrganizationName("Fhir Coding");
        name.AddCountryOrRegion("US");

        using var key = MLDsa.GenerateKey(intermediateKey.Algorithm);
        var request = new CertificateRequest(name.Build(), key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intermediate, true, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));

        if (!string.IsNullOrEmpty(_options.Crl))
        {
            request.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([_options.Crl]));
        }

        if (!string.IsNullOrEmpty(_options.AuthorityInformationAccess))
        {
            request.CertificateExtensions.Add(
                new X509AuthorityInformationAccessExtension(null, [_options.AuthorityInformationAccess]));
        }

        // Written as given: the iss claim must match the SAN character for character.
        request.CertificateExtensions.Add(SubjectAltName.FromUris([subjectAltName]));

        using var certificate = request.Create(
            intermediate.SubjectName,
            X509SignatureGenerator.CreateForMLDsa(intermediateKey),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            Earliest(DateTimeOffset.UtcNow.AddYears(1), intermediate.NotAfter),
            RandomNumberGenerator.GetBytes(16));
        using var withKey = certificate.CopyWithPrivateKey(key);

        _logger.LogInformation("Issued an identity provider client certificate for {SubjectAltName}", subjectAltName);

        return new X509Certificate2Collection
        {
            withKey,
            X509CertificateLoader.LoadCertificate(intermediate.RawData)
        }.Export(X509ContentType.Pkcs12, CertificatePassword)!;
    }

    private static DateTimeOffset Earliest(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

    private async Task<byte[]> IntermediateAsync(CancellationToken token)
    {
        if (_intermediate != null)
        {
            return _intermediate;
        }

        await _gate.WaitAsync(token);
        try
        {
            if (_intermediate != null)
            {
                return _intermediate;
            }

            if (!string.IsNullOrEmpty(_options.IntermediatePath))
            {
                _intermediate = await File.ReadAllBytesAsync(_options.IntermediatePath, token);
            }
            else
            {
                var storage = await StorageClient.CreateAsync();
                using var stream = new MemoryStream();
                await storage.DownloadObjectAsync(_options.GcsBucket, _options.GcsObject, stream, cancellationToken: token);
                _intermediate = stream.ToArray();
            }

            return _intermediate;
        }
        finally
        {
            _gate.Release();
        }
    }
}
