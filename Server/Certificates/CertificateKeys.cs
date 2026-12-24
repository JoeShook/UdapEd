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

    /// <summary>The keys UdapEd makes, the one it would rather make first.</summary>
    public static readonly IReadOnlyList<string> Preferred = [EcdsaP384, EcdsaP256, Rsa2048];

    /// <summary>
    /// The key to make for a profile: the first of <see cref="Preferred"/> that the profile names among its
    /// own key algorithms. A profile names the keys the certificate service would make itself; one that names
    /// none, or none of ours, still takes a signing request, and then the first preference stands.
    /// </summary>
    public static string Choose(IEnumerable<string>? profileAlgorithms)
    {
        var named = (profileAlgorithms ?? []).Select(Canonical).ToHashSet(StringComparer.Ordinal);

        return Preferred.FirstOrDefault(algorithm => named.Contains(Canonical(algorithm))) ?? Preferred[0];
    }

    /// <summary>A new key pair of the kind <see cref="Choose"/> named. The caller disposes it.</summary>
    public static AsymmetricAlgorithm Create(string algorithm) => algorithm switch
    {
        EcdsaP384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        EcdsaP256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        Rsa2048 => RSA.Create(2048),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "UdapEd does not make this kind of key.")
    };

    /// <summary>
    /// A PKCS#10 signing request, PEM, for one URI name. The common name is there for a person reading the
    /// certificate; the name that counts is the URI.
    /// </summary>
    public static string SigningRequestPem(AsymmetricAlgorithm key, string commonName, string subjectAltName)
    {
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(commonName);

        var request = key switch
        {
            ECDsa ecdsa => new CertificateRequest(subject.Build(), ecdsa, ecdsa.KeySize > 256 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentException("UdapEd does not make signing requests for this kind of key.", nameof(key))
        };

        request.CertificateExtensions.Add(UriName(subjectAltName));

        return request.CreateSigningRequestPem();
    }

    /// <summary>
    /// The subject alternative name extension with one URI, written as given. .NET's own builder rewrites a
    /// URI without a path to end in a slash, and a UDAP client's name must match its <c>iss</c> to the letter.
    /// </summary>
    private static X509Extension UriName(string uri)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            // GeneralName, choice 6: uniformResourceIdentifier.
            writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
        }

        return new X509Extension("2.5.29.17", writer.Encode(), critical: false);
    }

    // "ECDSA-P384", "ecdsa_p384" and "EcdsaP384" are one name.
    private static string Canonical(string algorithm) =>
        new(algorithm.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant).ToArray());
}
