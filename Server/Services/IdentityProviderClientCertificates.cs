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
using Microsoft.Extensions.Options;
using UdapEd.Server.Controllers;

namespace UdapEd.Server.Services;

/// <summary>
/// This host's own UDAP client certificate for identity providers. A host that is configured with one uses it.
/// A host that is not asks <see cref="IdentityProviderClientOptions.IssuerUrl"/> for a certificate of its own,
/// under a name only this host has, and keeps it; so a developer's machine or a container never shares a client
/// with another host.
/// </summary>
public class IdentityProviderClientCertificates
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(2);

    private readonly IdentityProviderClientOptions _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<IdentityProviderClientCertificates> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "udaped-idp-client");
    private byte[]? _issued;
    private DateTime _lastFailureUtc = DateTime.MinValue;

    public IdentityProviderClientCertificates(
        IOptions<IdentityProviderClientOptions> options,
        IHttpClientFactory httpClientFactory,
        ILogger<IdentityProviderClientCertificates> logger)
    {
        _options = options.Value;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <summary>True once the host holds a certificate, configured or issued.</summary>
    public bool Available => _options.HasCertificate || _issued != null;

    /// <summary>Makes sure the host holds a certificate if it can get one. Never throws.</summary>
    public async Task<bool> EnsureAsync(CancellationToken token)
    {
        if (Available)
        {
            return true;
        }

        if (string.IsNullOrEmpty(_options.IssuerUrl) || DateTime.UtcNow - _lastFailureUtc < RetryAfter)
        {
            return false;
        }

        await _gate.WaitAsync(token);
        try
        {
            if (_issued != null)
            {
                return true;
            }

            var file = Path.Combine(_directory, "client.p12");

            if (File.Exists(file))
            {
                var kept = await File.ReadAllBytesAsync(file, token);

                if (IsUsable(kept))
                {
                    _issued = kept;
                    return true;
                }
            }

            var hostId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            var http = _httpClientFactory.CreateClient();
            http.Timeout = TimeSpan.FromSeconds(30);
            var base64 = (await http.GetStringAsync(
                $"{_options.IssuerUrl.TrimEnd('/')}/IdentityProvider/ClientCertificate?host={hostId}", token)).Trim().Trim('"');
            var issued = Convert.FromBase64String(base64);

            if (!IsUsable(issued))
            {
                throw new InvalidOperationException("The issued certificate cannot be used on this host.");
            }

            _issued = issued;
            _logger.LogInformation("This host's identity provider client certificate was issued by {Issuer} for host {HostId}",
                _options.IssuerUrl, hostId);

            try
            {
                Directory.CreateDirectory(_directory);
                await File.WriteAllBytesAsync(file, issued, token);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not keep the issued certificate; a restart asks for a new one");
            }

            return true;
        }
        catch (Exception ex)
        {
            _lastFailureUtc = DateTime.UtcNow;
            _logger.LogWarning(ex, "Could not get an identity provider client certificate from {Issuer}", _options.IssuerUrl);

            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    public X509Certificate2Collection Load()
    {
        if (_options.HasCertificate)
        {
            var bytes = !string.IsNullOrEmpty(_options.CertificateBase64)
                ? Convert.FromBase64String(_options.CertificateBase64)
                : File.ReadAllBytes(_options.CertificatePath!);

            return X509CertificateLoader.LoadPkcs12Collection(bytes, _options.CertificatePassword, X509KeyStorageFlags.Exportable);
        }

        return X509CertificateLoader.LoadPkcs12Collection(
            _issued ?? throw new InvalidOperationException("This host has no identity provider client certificate."),
            IdentityProviderClientIssuer.CertificatePassword,
            X509KeyStorageFlags.Exportable);
    }

    private static bool IsUsable(byte[] pkcs12)
    {
        try
        {
            var certificates = X509CertificateLoader.LoadPkcs12Collection(
                pkcs12, IdentityProviderClientIssuer.CertificatePassword, X509KeyStorageFlags.Exportable);
            var signer = certificates.FirstOrDefault(c => c.HasPrivateKey);

            return signer != null && signer.NotAfter > DateTime.Now.AddDays(7);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
