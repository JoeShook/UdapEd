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

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Certificates;

/// <summary>
/// One key pair for a certificate, whatever its kind: what the rest of UdapEd needs of it is the same for an
/// RSA, an ECDSA and an ML-DSA key. A new kind of key is a new class here and a line in
/// <see cref="CertificateKeys.Create"/>.
/// </summary>
public abstract class CertificateKey : IDisposable
{
    /// <summary>The private key as PKCS #8 PEM: the form every key in the key vault has.</summary>
    public abstract string Pkcs8Pem();

    /// <summary>The public key as it stands in a certificate, to tell whether a certificate is for this key.</summary>
    public abstract byte[] SubjectPublicKeyInfo();

    /// <summary>A signing request for this subject, to be signed with this key.</summary>
    internal abstract CertificateRequest Request(X500DistinguishedName subject);

    public abstract void Dispose();

    internal sealed class Classical(AsymmetricAlgorithm key) : CertificateKey
    {
        public override string Pkcs8Pem() => key.ExportPkcs8PrivateKeyPem();

        public override byte[] SubjectPublicKeyInfo() => key.ExportSubjectPublicKeyInfo();

        internal override CertificateRequest Request(X500DistinguishedName subject) => key switch
        {
            ECDsa ecdsa => new CertificateRequest(subject, ecdsa, ecdsa.KeySize > 256 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new InvalidOperationException("UdapEd does not make signing requests for this kind of key.")
        };

        public override void Dispose() => key.Dispose();
    }

    /// <summary>An ML-DSA key. It signs with itself: there is no hash to choose.</summary>
    internal sealed class PostQuantum(MLDsa key) : CertificateKey
    {
        public override string Pkcs8Pem() => key.ExportPkcs8PrivateKeyPem();

        public override byte[] SubjectPublicKeyInfo() => key.ExportSubjectPublicKeyInfo();

        internal override CertificateRequest Request(X500DistinguishedName subject) => new(subject, key);

        public override void Dispose() => key.Dispose();
    }
}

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
    public const string MlDsa87 = "ML-DSA-87";
    public const string MlDsa65 = "ML-DSA-65";
    public const string MlDsa44 = "ML-DSA-44";

    private static readonly string[] Classical = [EcdsaP384, EcdsaP256, Rsa2048, Rsa3072, Rsa4096];

    // By the object identifier of the key in a certificate, which reads the same on a host that cannot make one.
    private static readonly Dictionary<string, MLDsaAlgorithm> PostQuantum = new(StringComparer.Ordinal)
    {
        ["2.16.840.1.101.3.4.3.19"] = MLDsaAlgorithm.MLDsa87,
        ["2.16.840.1.101.3.4.3.18"] = MLDsaAlgorithm.MLDsa65,
        ["2.16.840.1.101.3.4.3.17"] = MLDsaAlgorithm.MLDsa44
    };

    /// <summary>
    /// The keys UdapEd makes, the one it would rather make first. The post-quantum ones come last, so a profile
    /// that allows both kinds gets the key it always got, and they are left out on a host whose platform cannot
    /// make them: such a host is not offered a profile it could not order from.
    /// </summary>
    public static readonly IReadOnlyList<string> Preferred =
        MLDsa.IsSupported ? [.. Classical, MlDsa87, MlDsa65, MlDsa44] : Classical;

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
    public static CertificateKey Create(string algorithm) => algorithm switch
    {
        EcdsaP384 => new CertificateKey.Classical(ECDsa.Create(ECCurve.NamedCurves.nistP384)),
        EcdsaP256 => new CertificateKey.Classical(ECDsa.Create(ECCurve.NamedCurves.nistP256)),
        Rsa2048 => new CertificateKey.Classical(RSA.Create(2048)),
        Rsa3072 => new CertificateKey.Classical(RSA.Create(3072)),
        Rsa4096 => new CertificateKey.Classical(RSA.Create(4096)),
        _ when MLDsa.IsSupported && PostQuantumByName(algorithm) is { } postQuantum => new CertificateKey.PostQuantum(MLDsa.GenerateKey(postQuantum)),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "UdapEd does not make this kind of key.")
    };

    private static MLDsaAlgorithm? PostQuantumByName(string algorithm) =>
        PostQuantum.Values.FirstOrDefault(known => string.Equals(known.Name, algorithm, StringComparison.Ordinal));

    /// <summary>
    /// What the key of a certificate is called here, such as RSA-2048, ECDSA-P384 or ML-DSA-87, whether or not
    /// UdapEd would make one like it. Null for a key of another kind.
    /// </summary>
    public static string? NameOf(X509Certificate2 certificate)
    {
        if (PostQuantum.TryGetValue(certificate.GetKeyAlgorithm(), out var postQuantum))
        {
            return postQuantum.Name;
        }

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
    /// The certificate with the private key that belongs to it, read from the PEM the key vault holds. The
    /// caller disposes it.
    /// </summary>
    public static X509Certificate2 WithPrivateKey(string certificatePem, string privateKeyPem)
    {
        using var bare = X509Certificate2.CreateFromPem(certificatePem);

        if (!PostQuantum.ContainsKey(bare.GetKeyAlgorithm()))
        {
            return X509Certificate2.CreateFromPem(certificatePem, privateKeyPem);
        }

        using var key = MLDsa.ImportFromPem(privateKeyPem);

        return bare.CopyWithPrivateKey(key);
    }

    /// <summary>
    /// The private key of a certificate that was opened from a PKCS #12 file, as PKCS #8 PEM: the form every
    /// key in the key vault has, whoever made it.
    /// </summary>
    /// <exception cref="CryptographicException">The certificate has no private key, or one of a kind UdapEd does not keep.</exception>
    public static string PrivateKeyPem(X509Certificate2 certificate)
    {
        if (PostQuantum.ContainsKey(certificate.GetKeyAlgorithm()))
        {
            using var postQuantum = certificate.GetMLDsaPrivateKey()
                ?? throw new CryptographicException("The certificate has no private key of a kind UdapEd keeps.");

            return postQuantum.ExportPkcs8PrivateKeyPem();
        }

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
    public static string SigningRequestPem(CertificateKey key, string commonName, params IReadOnlyList<string> subjectAltNames)
    {
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(commonName);

        var request = key.Request(subject.Build());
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
