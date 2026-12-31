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

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>
/// Key pairs of every kind the tests issue certificates for, by the name Sigyll gives them, made without the
/// code under test. An ML-DSA key is no <see cref="AsymmetricAlgorithm"/>, so what differs by kind is here.
/// </summary>
internal static class TestKeys
{
    public static IDisposable New(string algorithm) => algorithm switch
    {
        "RSA-2048" => RSA.Create(2048),
        "ECDSA-P256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        "ECDSA-P384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        "ECDSA-P521" => ECDsa.Create(ECCurve.NamedCurves.nistP521),
        "ML-DSA-44" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44),
        "ML-DSA-65" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65),
        "ML-DSA-87" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "The tests do not make this kind of key.")
    };

    public static CertificateRequest Request(string subject, IDisposable key) => key switch
    {
        RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
        ECDsa ecdsa => new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA384),
        MLDsa mlDsa => new CertificateRequest(subject, mlDsa),
        _ => throw Unknown(key)
    };

    public static PublicKey Public(IDisposable key) => key switch
    {
        RSA rsa => new PublicKey(rsa),
        ECDsa ecdsa => new PublicKey(ecdsa),
        MLDsa mlDsa => new PublicKey(mlDsa),
        _ => throw Unknown(key)
    };

    /// <summary>What an authority with this key signs with: .NET signs with an ML-DSA issuer only through one of these.</summary>
    public static X509SignatureGenerator Signer(IDisposable key) => key switch
    {
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
        ECDsa ecdsa => X509SignatureGenerator.CreateForECDsa(ecdsa),
        MLDsa mlDsa => X509SignatureGenerator.CreateForMLDsa(mlDsa),
        _ => throw Unknown(key)
    };

    public static X509Certificate2 With(this X509Certificate2 certificate, IDisposable key) => key switch
    {
        RSA rsa => certificate.CopyWithPrivateKey(rsa),
        ECDsa ecdsa => certificate.CopyWithPrivateKey(ecdsa),
        MLDsa mlDsa => certificate.CopyWithPrivateKey(mlDsa),
        _ => throw Unknown(key)
    };

    public static string Pem(IDisposable key) => key switch
    {
        AsymmetricAlgorithm classical => classical.ExportPkcs8PrivateKeyPem(),
        MLDsa mlDsa => mlDsa.ExportPkcs8PrivateKeyPem(),
        _ => throw Unknown(key)
    };

    /// <summary>A certificate that signed itself, good for a day either way.</summary>
    public static X509Certificate2 SelfSigned(string algorithm)
    {
        using var key = New(algorithm);

        return Request("CN=test", key).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static ArgumentException Unknown(IDisposable key) => new($"{key.GetType().Name} is not a kind of key the tests make.", nameof(key));
}
