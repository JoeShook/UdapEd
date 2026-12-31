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
using System.Text;
using Npgsql;
using Udap.Util.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>
/// Certificates a person uploaded and asked to have kept. The certificate service did not issue them for
/// UdapEd: they are kept, used, downloaded and deleted like the others, and neither renewed nor revoked.
/// </summary>
public sealed partial class AccountCertificateService
{
    /// <summary>The largest certificate file that is kept. A client certificate with its issuers is a few thousand bytes.</summary>
    public const int MaxUploadedBytes = 64 * 1024;

    private const string UploadedLabel = "Uploaded certificate";

    private static string NotIssuedHere(string action) =>
        $"This certificate was uploaded, not issued here, so UdapEd cannot {action} it. Delete it to remove it and its key.";

    /// <summary>
    /// Keeps a certificate file the person uploaded among their own: its key goes to the key vault and the
    /// certificate is recorded. A certificate they already have, kept before or issued here, is given back as
    /// it is and nothing is stored: one certificate is listed once.
    /// </summary>
    /// <param name="pkcs12">The file as it was uploaded.</param>
    /// <param name="password">The password that opens it. It is used for this call and kept nowhere.</param>
    public async Task<MyCertificate> KeepUploadedAsync(
        CertificateOwner owner, byte[] pkcs12, string? password, CancellationToken token = default)
    {
        if (pkcs12.Length is 0 or > MaxUploadedBytes)
        {
            throw new AccountCertificateException($"A certificate file of at most {MaxUploadedBytes / 1024} KB can be kept.", invalid: true);
        }

        var vault = vaults.For(VaultPurpose);

        if (vault.Problem is { } problem)
        {
            throw new AccountCertificateException(problem);
        }

        var opened = OpenedCertificate.Open(UploadedLabel, pkcs12, password ?? string.Empty, null, null, null);
        var now = _clock.GetUtcNow();

        var mine = await store.ListAsync(owner.Issuer, owner.Subject, token);

        if (mine.FirstOrDefault(own => string.Equals(own.Thumbprint, opened.Thumbprint, StringComparison.OrdinalIgnoreCase)) is { } had)
        {
            return Shown(had, now);
        }

        if (mine.Count(own => own.Uploaded) >= Options.MaxUploadedPerAccount)
        {
            throw new AccountCertificateException(
                $"You already keep {Options.MaxUploadedPerAccount} uploaded certificates, which is the most one account may have. Delete one you no longer use, then upload again.");
        }

        var described = Described(opened, mine, now);
        string? reference = null;

        try
        {
            reference = await vault.StoreAsync(opened.PrivateKeyPem, token);
            described = described with { VaultReference = reference };
            await store.InsertAsync(owner.Issuer, owner.Subject, described, token);
            logger.LogInformation("An uploaded certificate with thumbprint {Thumbprint} was kept for an account", described.Thumbprint);

            return Shown(described, now);
        }
        catch (Exception ex)
        {
            // Whatever went wrong, a request that was called off included: nothing points at the key, so it is
            // made unusable. There is no certificate of Sigyll's to take back.
            await TakeBackAsync(vault, reference, null);

            // The same upload from two tabs at once: the other one kept it.
            if (ex is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation }
                && await store.FindUploadedAsync(owner.Issuer, owner.Subject, opened.Thumbprint, token) is { } meanwhile)
            {
                return Shown(meanwhile, now);
            }

            if (!NotKept(ex))
            {
                throw;
            }

            throw new AccountCertificateException("UdapEd could not keep the certificate or its key. It is still loaded for this session. Try again in a moment.");
        }
    }

    /// <summary>
    /// What goes in the database for an uploaded certificate, read from the certificate itself. It is filed
    /// under the trust domain of the person's other certificates from the same issuer, when there are any.
    /// </summary>
    /// <param name="mine">The certificates the person already has.</param>
    private static StoredAccountCertificate Described(OpenedCertificate opened, IReadOnlyList<StoredAccountCertificate> mine, DateTimeOffset now)
    {
        using var certificate = X509Certificate2.CreateFromPem(opened.CertificatePem);

        var algorithm = CertificateKeys.NameOf(certificate)
                        ?? throw new AccountCertificateException("UdapEd keeps certificates with an RSA, an ECDSA or an ML-DSA key only.", invalid: true);
        var uris = certificate
            .GetSubjectAltNames(name => name.TagNo == (int)X509Extensions.GeneralNameType.URI)
            .Select(name => name.Item2)
            .ToList();

        return new StoredAccountCertificate(
            Guid.NewGuid(), Label(certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false)),
            TrustDomainOf(certificate, mine), string.Empty, uris.FirstOrDefault() ?? string.Empty,
            opened.SerialNumber, opened.Thumbprint, algorithm, opened.NotBefore, opened.NotAfter, opened.CertificatePem, opened.ChainPem,
            string.Empty, MyCertificate.Issued, now, null)
        {
            SubjectAltNames = [.. uris.Select(uri => new CertificateName(UriName, uri))],
            Uploaded = true
        };
    }

    /// <summary>
    /// What the certificate is called: its common name, without control characters and cut to the length a
    /// label may have, never through the middle of a character.
    /// </summary>
    private static string Label(string? commonName)
    {
        var label = new StringBuilder();

        foreach (var rune in (commonName ?? string.Empty).Trim().EnumerateRunes())
        {
            if (Rune.IsControl(rune))
            {
                continue;
            }

            if (label.Length + rune.Utf16SequenceLength > MyCertificateRequest.MaxLabelLength)
            {
                break;
            }

            label.Append(rune.ToString());
        }

        return label.Length > 0 ? label.ToString() : UploadedLabel;
    }

    /// <summary>
    /// The trust domain of a certificate the certificate service issued to this person under the same issuer
    /// name; empty when they have none. Only a way to file the upload beside its like: nothing is trusted by it.
    /// </summary>
    private static string TrustDomainOf(X509Certificate2 uploaded, IReadOnlyList<StoredAccountCertificate> mine)
    {
        var issuer = uploaded.IssuerName.RawData;

        // Every one of them is read: a trust domain can issue from more than one authority.
        foreach (var issued in mine.Where(own => !own.Uploaded && own.Set?.FaultCode != MyCertificate.UntrustedFault))
        {
            try
            {
                using var own = X509Certificate2.CreateFromPem(issued.CertificatePem);

                if (own.IssuerName.RawData.AsSpan().SequenceEqual(issuer))
                {
                    return issued.TrustDomain;
                }
            }
            catch (CryptographicException)
            {
                // A record that does not read as a certificate says nothing about where the upload belongs.
            }
        }

        return string.Empty;
    }
}
