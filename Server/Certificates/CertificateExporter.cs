#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace UdapEd.Server.Certificates;

/// <summary>A file to hand to a person: its name, what kind of file it is, and its bytes.</summary>
public sealed record ExportedFile(string FileName, string ContentType, byte[] Content);

/// <summary>
/// Packages a certificate for leaving UdapEd: with its private key and issuers as a PKCS #12 file under a
/// password the person chose, and several such files with what describes them as one zip. The certificate and
/// key come as PEM text, the key from the vault, whoever made it. It keeps nothing, so whoever calls it decides
/// where the key comes from and for how long it is held.
/// </summary>
public sealed class CertificateExporter
{
    public const string Pkcs12ContentType = "application/x-pkcs12";
    public const string ZipContentType = "application/zip";
    public const string Pkcs12Extension = ".p12";

    private const int MaxNameLength = 60;

    /// <summary>
    /// The certificate, its private key and its issuers as a PKCS #12, encrypted with AES-256 under a key made
    /// from the password with PBKDF2 and SHA-256. RSA, ECDSA and ML-DSA keys are packaged alike.
    /// </summary>
    /// <param name="chainPem">The issuers, issuer first; may be empty.</param>
    public byte[] Pkcs12(string certificatePem, string chainPem, string privateKeyPem, string password)
    {
        var bundle = new X509Certificate2Collection(CertificateKeys.WithPrivateKey(certificatePem, privateKeyPem));

        try
        {
            if (!string.IsNullOrWhiteSpace(chainPem))
            {
                bundle.ImportFromPem(chainPem);
            }

            return Wrapped(bundle, password);
        }
        finally
        {
            Dispose(bundle);
        }
    }

    /// <summary>The one place that says how a file a person takes away is protected.</summary>
    private static byte[] Wrapped(X509Certificate2Collection bundle, string password) =>
        bundle.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);

    private static void Dispose(X509Certificate2Collection bundle)
    {
        foreach (var certificate in bundle)
        {
            certificate.Dispose();
        }
    }

    /// <summary>A PKCS #12 made here, as a file named after what the person calls the certificate.</summary>
    public static ExportedFile Pkcs12File(string label, byte[] pkcs12) =>
        new(FileName(label, Pkcs12Extension), Pkcs12ContentType, pkcs12);

    /// <summary>
    /// Several files as one zip, named after what the person calls the whole. Files are written in the order
    /// given; the caller sees to it that no two share a name.
    /// </summary>
    public static ExportedFile Zip(string label, IEnumerable<(string Name, byte[] Content)> files)
    {
        using var bytes = new MemoryStream();

        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in files)
            {
                using var entry = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
                entry.Write(content);
            }
        }

        return new ExportedFile(FileName(label, ".zip"), ZipContentType, bytes.ToArray());
    }

    /// <summary>
    /// A file name any system takes, made from a label a person typed: letters and digits stay, everything else
    /// becomes a single hyphen. A label with nothing usable in it gives "certificate".
    /// </summary>
    public static string FileName(string label, string extension)
    {
        var name = new StringBuilder(MaxNameLength);

        foreach (var letter in label.Normalize(NormalizationForm.FormKD))
        {
            if (name.Length == MaxNameLength)
            {
                break;
            }

            if (char.IsAsciiLetterOrDigit(letter))
            {
                name.Append(letter);
            }
            else if (name.Length > 0 && name[^1] != '-' && !char.IsBetween(letter, '\u0300', '\u036f'))
            {
                // An accent taken off its letter by the normalising above leaves no gap; anything else does.
                name.Append('-');
            }
        }

        var made = name.ToString().Trim('-');

        return (made.Length == 0 ? "certificate" : made) + extension;
    }
}
