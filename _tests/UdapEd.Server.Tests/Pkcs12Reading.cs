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
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Shouldly;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>What the tests ask of a PKCS #12 file a person was given: that it opens, and how it was protected.</summary>
internal static class Pkcs12Reading
{
    private const string Pbes2 = "1.2.840.113549.1.5.13";
    private const string Pbkdf2 = "1.2.840.113549.1.5.12";
    private const string HmacSha256 = "1.2.840.113549.2.9";
    private const string Aes256Cbc = "2.16.840.1.101.3.4.1.42";

    /// <summary>The file's certificates, opened with its password. The keys stay in memory.</summary>
    public static X509Certificate2Collection Open(byte[] file, string password) =>
        X509CertificateLoader.LoadPkcs12Collection(file, password, X509KeyStorageFlags.EphemeralKeySet);

    /// <summary>
    /// The file holds one certificate with a private key, that key is the one the certificate names (it signs
    /// what the certificate's public key then verifies), and the given issuers come with it.
    /// </summary>
    public static X509Certificate2 ShouldHoldItsKeyAndIssuers(this X509Certificate2Collection opened, string certificatePem, params X509Certificate2[] issuers)
    {
        var withKey = opened.Where(c => c.HasPrivateKey).ShouldHaveSingleItem();
        using var expected = X509Certificate2.CreateFromPem(certificatePem);
        withKey.Thumbprint.ShouldBe(expected.Thumbprint);

        var data = RandomNumberGenerator.GetBytes(32);

        if (withKey.GetECDsaPrivateKey() is { } ecdsa)
        {
            using var signer = ecdsa;
            using var verifier = expected.GetECDsaPublicKey()!;
            verifier.VerifyData(data, signer.SignData(data, HashAlgorithmName.SHA384), HashAlgorithmName.SHA384).ShouldBeTrue();
        }
        else if (withKey.GetRSAPrivateKey() is { } rsa)
        {
            using var signer = rsa;
            using var verifier = expected.GetRSAPublicKey()!;
            verifier.VerifyData(data, signer.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .ShouldBeTrue();
        }
        else
        {
            using var signer = withKey.GetMLDsaPrivateKey().ShouldNotBeNull();
            using var verifier = expected.GetMLDsaPublicKey()!;
            verifier.VerifyData(data, signer.SignData(data)).ShouldBeTrue();
        }

        opened.Where(c => !c.HasPrivateKey).Select(c => c.Thumbprint).ShouldBe(issuers.Select(i => i.Thumbprint), ignoreOrder: true);

        return withKey;
    }

    /// <summary>
    /// Everything in the file that is encrypted (the key, and the certificates) is encrypted with AES-256 under
    /// a key made by PBKDF2 with HMAC-SHA-256, and the whole file is sealed with the password.
    /// </summary>
    public static void ShouldBeProtectedWithAes256AndSha256(byte[] file, string password)
    {
        var info = Pkcs12Info.Decode(file, out _);
        info.IntegrityMode.ShouldBe(Pkcs12IntegrityMode.Password);
        info.VerifyMac(password).ShouldBeTrue();

        var keys = 0;

        foreach (var contents in info.AuthenticatedSafe)
        {
            if (contents.ConfidentialityMode == Pkcs12ConfidentialityMode.Password)
            {
                contents.Decrypt(password);
            }

            foreach (var bag in contents.GetBags())
            {
                // A key in the clear would be a Pkcs12KeyBag.
                bag.ShouldNotBeOfType<Pkcs12KeyBag>();

                if (bag is Pkcs12ShroudedKeyBag shrouded)
                {
                    keys++;
                    ShouldBePbes2WithAes256AndSha256(shrouded.EncryptedPkcs8PrivateKey);
                }
            }
        }

        keys.ShouldBe(1);
    }

    /// <summary>Reads the algorithm an EncryptedPrivateKeyInfo names (RFC 8018, appendix A.4).</summary>
    private static void ShouldBePbes2WithAes256AndSha256(ReadOnlyMemory<byte> encryptedKey)
    {
        var algorithm = new AsnReader(encryptedKey, AsnEncodingRules.BER).ReadSequence().ReadSequence();
        algorithm.ReadObjectIdentifier().ShouldBe(Pbes2);

        var parameters = algorithm.ReadSequence();
        var derivation = parameters.ReadSequence();
        derivation.ReadObjectIdentifier().ShouldBe(Pbkdf2);

        var pbkdf2 = derivation.ReadSequence();
        pbkdf2.ReadOctetString().Length.ShouldBeGreaterThanOrEqualTo(8);
        pbkdf2.ReadInteger().ShouldBeGreaterThanOrEqualTo(2000);

        if (pbkdf2.PeekTag() == Asn1Tag.Integer)
        {
            pbkdf2.ReadInteger();
        }

        pbkdf2.ReadSequence().ReadObjectIdentifier().ShouldBe(HmacSha256);
        parameters.ReadSequence().ReadObjectIdentifier().ShouldBe(Aes256Cbc);
    }
}
