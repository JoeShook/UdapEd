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

namespace UdapEd.Server.Certificates;

/// <summary>
/// A certificate the certificate service made with its key and handed over as a PKCS #12, opened: its key as
/// the vault keeps keys, and the certificate itself.
/// </summary>
internal sealed record OpenedCertificate(
    string PrivateKeyPem, string CertificatePem, string ChainPem, string SerialNumber, string Thumbprint, DateTimeOffset NotBefore, DateTimeOffset NotAfter)
{
    /// <summary>
    /// Opens the file with the password of the request that asked for it. A file that does not open, holds no
    /// key, or holds another certificate than the answer names is refused: recording it would leave a
    /// certificate nobody can sign with.
    /// </summary>
    /// <param name="label">What the certificate is called, for the sentence that says what went wrong.</param>
    /// <param name="certificatePem">The certificate as the answer names it; left out, the file's own is taken.</param>
    /// <param name="chainPem">The issuers as the answer names them; left out, the others in the file.</param>
    public static OpenedCertificate Open(
        string label, byte[] pkcs12, string password, string? certificatePem, string? chainPem, string? serialNumber)
    {
        X509Certificate2Collection bundle;

        try
        {
            // Opened in memory only, and so that the key can be moved to the vault.
            bundle = X509CertificateLoader.LoadPkcs12Collection(pkcs12, password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
        }
        catch (CryptographicException)
        {
            throw new AccountCertificateException($"The file of the certificate \"{label}\" did not open.");
        }

        try
        {
            var leaf = bundle.FirstOrDefault(certificate => certificate.HasPrivateKey)
                       ?? throw new AccountCertificateException($"The file of the certificate \"{label}\" holds no private key.");

            if (!string.IsNullOrWhiteSpace(certificatePem))
            {
                using var named = X509Certificate2.CreateFromPem(certificatePem);

                if (!named.RawData.AsSpan().SequenceEqual(leaf.RawData))
                {
                    throw new AccountCertificateException($"The file of the certificate \"{label}\" holds another certificate than its answer names.");
                }
            }

            var chain = string.IsNullOrWhiteSpace(chainPem)
                ? string.Join('\n', bundle.Where(certificate => !ReferenceEquals(certificate, leaf)).Select(certificate => certificate.ExportCertificatePem()))
                : chainPem;

            return new OpenedCertificate(
                CertificateKeys.PrivateKeyPem(leaf), leaf.ExportCertificatePem(), chain,
                string.IsNullOrWhiteSpace(serialNumber) ? leaf.SerialNumber : serialNumber, leaf.Thumbprint,
                new DateTimeOffset(leaf.NotBefore.ToUniversalTime()), new DateTimeOffset(leaf.NotAfter.ToUniversalTime()));
        }
        catch (CryptographicException)
        {
            throw new AccountCertificateException($"The certificate \"{label}\" or its key could not be read.");
        }
        finally
        {
            foreach (var certificate in bundle)
            {
                certificate.Dispose();
            }
        }
    }
}
