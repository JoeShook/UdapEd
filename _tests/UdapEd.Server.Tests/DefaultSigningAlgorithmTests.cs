using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>The signing algorithm a page starts with is the one that fits the chosen certificate's key.</summary>
public class DefaultSigningAlgorithmTests
{
    [Theory]
    [InlineData("nistP256", "ES256")]
    [InlineData("nistP384", "ES384")]
    [InlineData("nistP521", null)]
    public void AnEllipticCurveKeySignsWithTheAlgorithmOfItsCurve(string curve, string? expected)
    {
        using var key = ECDsa.Create(ECCurve.CreateFromFriendlyName(curve));
        using var certificate = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        certificate.GetDefaultSigningAlgorithm().ShouldBe(expected);
    }

    [Fact]
    public void AnRsaKeyStartsWithRs256()
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        certificate.GetDefaultSigningAlgorithm().ShouldBe("RS256");
    }

    [Theory]
    [MlDsaInlineData("ML-DSA-44")]
    [MlDsaInlineData("ML-DSA-65")]
    [MlDsaInlineData("ML-DSA-87")]
    public void AnMlDsaKeySignsWithItsOwnParameterSetAndIsShownByThatName(string algorithm)
    {
        using var certificate = TestKeys.SelfSigned(algorithm);

        certificate.GetDefaultSigningAlgorithm().ShouldBe(algorithm);
        new CertificateDisplayBuilder(certificate).BuildCertificateDisplayData().ShouldNotBeNull()
            .TableDisplay.ShouldHaveSingleItem()["Public Key Algorithm"].ShouldBe(algorithm);
    }

    [Theory]
    [InlineData("RSA-2048", "RS")]
    [InlineData("ECDSA-P384", "ES")]
    [MlDsaInlineData("ML-DSA-44", CertificateExtensions.MlDsa)]
    [MlDsaInlineData("ML-DSA-65", CertificateExtensions.MlDsa)]
    [MlDsaInlineData("ML-DSA-87", CertificateExtensions.MlDsa)]
    public void ThePagesAreToldTheFamilyOfTheKey(string algorithm, string family)
    {
        using var certificate = TestKeys.SelfSigned(algorithm);

        certificate.GetPublicKeyAlgorithm().ShouldBe(family);
    }
}
