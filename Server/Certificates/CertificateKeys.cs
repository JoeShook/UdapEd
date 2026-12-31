#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace UdapEd.Server.Certificates;

/// <summary>
/// The key pair behind a person's certificate. UdapEd makes it and sends the certificate service a signing
/// request, so the private key never leaves this server. Which key to make is decided here and only here.
/// </summary>
public static class CertificateKeys
{
    public const string EcdsaP384 = "ECDSA-P384";
    public const string EcdsaP256 = "ECDSA-P256";
    public const string Rsa2048 = "RSA-2048";
    public const string Rsa3072 = "RSA-3072";
    public const string Rsa4096 = "RSA-4096";

    /// <summary>The keys UdapEd makes, the one it would rather make first.</summary>
    public static readonly IReadOnlyList<string> Preferred = [EcdsaP384, EcdsaP256, Rsa2048, Rsa3072, Rsa4096];

    /// <summary>
    /// The key to make for a profile: the first of <see cref="Preferred"/> that the profile names among its
    /// own key algorithms. A profile names the keys the certificate service would make itself; one that names
    /// none, or none of ours, still takes a signing request, and then the first preference stands.
    /// </summary>
    public static string Choose(IEnumerable<string>? profileAlgorithms) => Among(profileAlgorithms ?? []) ?? Preferred[0];

    /// <summary>The first of <see cref="Preferred"/> among the keys a profile allows; null when it allows none of them.</summary>
    public static string? Among(IEnumerable<string> allowed) => AllAmong(allowed).FirstOrDefault();

    /// <summary>Every one of <see cref="Preferred"/> among the keys a profile allows, the one UdapEd would rather make first.</summary>
    public static IReadOnlyList<string> AllAmong(IEnumerable<string> allowed)
    {
        var named = allowed.Select(Canonical).ToHashSet(StringComparer.Ordinal);

        return [.. Preferred.Where(algorithm => named.Contains(Canonical(algorithm)))];
    }

    /// <summary>A new key pair of the kind <see cref="Choose"/> named. The caller disposes it.</summary>
    public static AsymmetricAlgorithm Create(string algorithm) => algorithm switch
    {
        EcdsaP384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        EcdsaP256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        Rsa2048 => RSA.Create(2048),
        Rsa3072 => RSA.Create(3072),
        Rsa4096 => RSA.Create(4096),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "UdapEd does not make this kind of key.")
    };

    /// <summary>
    /// What the key of a certificate is called here, such as RSA-2048 or ECDSA-P384, whether or not UdapEd
    /// would make one like it. Null for a key that is neither RSA nor ECDSA.
    /// </summary>
    public static string? NameOf(X509Certificate2 certificate)
    {
        if (certificate.GetRSAPublicKey() is { } rsa)
        {
            using (rsa)
            {
                return $"RSA-{rsa.KeySize}";
            }
        }

        if (certificate.GetECDsaPublicKey() is { } ecdsa)
        {
            using (ecdsa)
            {
                return $"ECDSA-P{ecdsa.KeySize}";
            }
        }

        return null;
    }

    /// <summary>
    /// The private key of a certificate that was opened from a PKCS #12 file, as PKCS #8 PEM: the form every
    /// key in the key vault has, whoever made it.
    /// </summary>
    /// <exception cref="CryptographicException">The certificate has no private key, or one of a kind UdapEd does not keep.</exception>
    public static string PrivateKeyPem(X509Certificate2 certificate)
    {
        using AsymmetricAlgorithm key = (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey() ?? certificate.GetRSAPrivateKey()
            ?? throw new CryptographicException("The certificate has no private key of a kind UdapEd keeps.");

        // A key opened from a file may refuse to be written out in the clear (Windows does that). Written out
        // under a password that lives for these few lines and read back into a key of our own, it does not.
        var wrap = RandomNumberGenerator.GetBytes(32);
        var wrapped = key.ExportEncryptedPkcs8PrivateKey(wrap, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1));

        try
        {
            using AsymmetricAlgorithm own = key is ECDsa ? ECDsa.Create() : RSA.Create();
            own.ImportEncryptedPkcs8PrivateKey(wrap, wrapped, out _);

            return own.ExportPkcs8PrivateKeyPem();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrap);
        }
    }

    /// <summary>
    /// A PKCS#10 signing request, PEM, for one URI name. The common name is there for a person reading the
    /// certificate; the name that counts is the URI.
    /// </summary>
    public static string SigningRequestPem(AsymmetricAlgorithm key, string commonName, params IReadOnlyList<string> subjectAltNames)
    {
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(commonName);

        var request = key switch
        {
            ECDsa ecdsa => new CertificateRequest(subject.Build(), ecdsa, ecdsa.KeySize > 256 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentException("UdapEd does not make signing requests for this kind of key.", nameof(key))
        };

        request.CertificateExtensions.Add(UriNames(subjectAltNames));

        return request.CreateSigningRequestPem();
    }

    /// <summary>
    /// The subject alternative name extension with these URIs, written as given and in this order. .NET's own
    /// builder rewrites a URI without a path to end in a slash, and a UDAP client's name must match its
    /// <c>iss</c> to the letter.
    /// </summary>
    private static X509Extension UriNames(IReadOnlyList<string> uris)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            foreach (var uri in uris)
            {
                // GeneralName, choice 6: uniformResourceIdentifier.
                writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
            }
        }

        return new X509Extension("2.5.29.17", writer.Encode(), critical: false);
    }

    // "ECDSA-P384", "ecdsa_p384" and "EcdsaP384" are one name.
    private static string Canonical(string algorithm) =>
        new(algorithm.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant).ToArray());
}
