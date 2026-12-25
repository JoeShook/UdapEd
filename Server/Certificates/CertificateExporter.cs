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

namespace UdapEd.Server.Certificates;

/// <summary>A file to hand to a person: its name, what kind of file it is, and its bytes.</summary>
public sealed record ExportedFile(string FileName, string ContentType, byte[] Content);

/// <summary>
/// Packages a certificate for leaving UdapEd: with its private key and issuers as a PKCS #12 file under a
/// password the person chose. The certificate and key come either as PEM text (a key UdapEd made and keeps in
/// its vault) or as a PKCS #12 that is already kept under another password (a certificate whose key was made
/// elsewhere); both give the same file. It keeps nothing, so whoever calls it decides where the key comes from
/// and for how long it is held. Packaging a whole set of certificates as one download belongs here too, when
/// that is wanted.
/// </summary>
public sealed class CertificateExporter
{
    public const string Pkcs12ContentType = "application/x-pkcs12";

    private const string Pkcs12Extension = ".p12";
    private const int MaxNameLength = 60;

    /// <summary>
    /// The certificate, its private key and its issuers as a PKCS #12, encrypted with AES-256 under a key made
    /// from the password with PBKDF2 and SHA-256. RSA and ECDSA keys are packaged alike.
    /// </summary>
    /// <param name="chainPem">The issuers, issuer first; may be empty.</param>
    public byte[] Pkcs12(string certificatePem, string chainPem, string privateKeyPem, string password)
    {
        var bundle = new X509Certificate2Collection(X509Certificate2.CreateFromPem(certificatePem, privateKeyPem));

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

    /// <summary>
    /// A PKCS #12 that is kept under <paramref name="storedPassword"/>, wrapped again under the person's
    /// <paramref name="password"/> with the same protection as <see cref="Pkcs12(string,string,string,string)"/>.
    /// Everything the stored file holds goes into the new one.
    /// </summary>
    /// <exception cref="CryptographicException">The stored file does not open with its password.</exception>
    public byte[] Pkcs12(ReadOnlySpan<byte> storedPkcs12, string? storedPassword, string password)
    {
        // The keys are opened in memory only, and so that they can be written out again.
        var bundle = X509CertificateLoader.LoadPkcs12Collection(
            storedPkcs12, storedPassword, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);

        try
        {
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
