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
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>Signing requests and certificates read apart into what a person is shown, for each kind of key UdapEd makes.</summary>
public class CertificateDescriberTests
{
    private const string Name = "https://udaped.example/client/0123456789abcdef";

    private static string Value(IEnumerable<SigyllField> fields, string name) => fields.Single(f => f.Name == name).Value;

    [Theory]
    [InlineData(CertificateKeys.EcdsaP384, "ECDSA, curve P-384", "ECDSA with SHA-384")]
    [InlineData(CertificateKeys.EcdsaP256, "ECDSA, curve P-256", "ECDSA with SHA-256")]
    [InlineData(CertificateKeys.Rsa2048, "RSA, 2048 bits", "RSA with SHA-256 (PKCS #1 v1.5)")]
    [MlDsaInlineData(CertificateKeys.MlDsa87, "ML-DSA-87", "ML-DSA-87")]
    [MlDsaInlineData(CertificateKeys.MlDsa65, "ML-DSA-65", "ML-DSA-65")]
    [MlDsaInlineData(CertificateKeys.MlDsa44, "ML-DSA-44", "ML-DSA-44")]
    public void ASigningRequestIsReadApart(string algorithm, string key, string signature)
    {
        using var pair = CertificateKeys.Create(algorithm);
        var pem = CertificateKeys.SigningRequestPem(pair, "Joe's laptop, \"at home\"", Name);

        var shown = CertificateDescriber.SigningRequest(pem);

        shown.Pem.ShouldBe(pem.Trim());
        Value(shown.Fields, "Subject").ShouldBe("CN=\"Joe's laptop, \"\"at home\"\"\"");
        Value(shown.Fields, "Subject alternative name").ShouldBe("URI: " + Name);
        Value(shown.Fields, "Public key").ShouldBe(key);
        Value(shown.Fields, "Signature algorithm").ShouldBe(signature);
        // The request and what is said about it hold the public half only.
        System.Text.Json.JsonSerializer.Serialize(shown).ShouldNotContain("PRIVATE KEY", Case.Sensitive);
    }

    [Theory]
    [InlineData(CertificateKeys.EcdsaP256)]
    [MlDsaInlineData(CertificateKeys.MlDsa87)]
    public void ASigningRequestThatWasChangedAfterItWasSignedIsRefused(string algorithm)
    {
        using var pair = CertificateKeys.Create(algorithm);
        var pem = CertificateKeys.SigningRequestPem(pair, "Mine", Name);
        var der = Convert.FromBase64String(pem[PemEncoding.Find(pem).Base64Data]);
        // The first letter of the common name, well inside what the signature covers.
        der[Array.IndexOf(der, (byte)'M')] = (byte)'N';

        Should.Throw<CryptographicException>(() => CertificateDescriber.SigningRequest(PemEncoding.WriteString("CERTIFICATE REQUEST", der)));
    }

    [Fact]
    public void AnEcCertificateIsReadApartWithItsChain()
    {
        using var authority = new TestCertificateAuthority { NamesAddresses = true };
        using var pair = CertificateKeys.Create(CertificateKeys.EcdsaP384);
        var names = System.Text.Json.JsonDocument.Parse($$"""[{"type":"uri","value":"{{Name}}"},{"type":"dns","value":"udaped.example"}]""").RootElement;
        var now = new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero);
        using var certificate = authority.Issue(CertificateKeys.SigningRequestPem(pair, "Mine", Name), names, now)!;

        var shown = CertificateDescriber.Certificate(certificate.ExportCertificatePem(), authority.ChainPem);

        Value(shown.Fields, "Subject").ShouldBe("CN=Mine");
        Value(shown.Fields, "Issuer").ShouldBe(authority.Intermediate.Subject);
        Value(shown.Fields, "Serial number").ShouldBe(certificate.SerialNumber);
        Value(shown.Fields, "Valid from").ShouldBe("2026-12-24 09:55 UTC");
        Value(shown.Fields, "Valid until").ShouldBe("2027-12-24 10:00 UTC");

        // The moment goes with the text, so a page can also say it in the reader's own time.
        shown.Fields.Single(field => field.Name == "Valid until").Time.ShouldBe(now.AddYears(1));
        shown.Fields.Single(field => field.Name == "Subject").Time.ShouldBeNull();
        Value(shown.Fields, "Subject alternative name").ShouldBe($"URI: {Name}\nDNS: udaped.example");
        Value(shown.Fields, "Public key").ShouldBe("ECDSA, curve P-384");
        Value(shown.Fields, "Signature algorithm").ShouldBe("ECDSA with SHA-384");
        Value(shown.Fields, "Key usage").ShouldBe("digital signature");
        Value(shown.Fields, "Extended key usage").ShouldBe("client authentication (1.3.6.1.5.5.7.3.2)");
        Value(shown.Fields, "Basic constraints").ShouldBe("Not a certificate authority: it cannot issue certificates.");
        Value(shown.Fields, "Revocation list (CRL)").ShouldBe(TestCertificateAuthority.CrlAddress);
        Value(shown.Fields, "Issuer's certificate (AIA)").ShouldBe(TestCertificateAuthority.IssuerAddress);
        Value(shown.Fields, "Thumbprint (SHA-1)").ShouldBe(certificate.Thumbprint);
        Value(shown.Fields, "Thumbprint (SHA-256)").ShouldBe(certificate.GetCertHashString(HashAlgorithmName.SHA256));
        shown.Fields.ShouldNotContain(f => f.Name.Contains("OCSP"));

        shown.Chain.Count.ShouldBe(2);
        shown.Chain[0].Subject.ShouldBe(authority.Intermediate.Subject);
        shown.Chain[0].Issued.ShouldBe("CN=Mine");
        shown.Chain[0].Issuer.ShouldBe(authority.Root.Subject);
        shown.Chain[0].Linked.ShouldBeTrue();
        shown.Chain[0].Root.ShouldBeFalse();
        shown.Chain[1].Subject.ShouldBe(authority.Root.Subject);
        shown.Chain[1].Issued.ShouldBe(authority.Intermediate.Subject);
        shown.Chain[1].Linked.ShouldBeTrue();
        shown.Chain[1].Root.ShouldBeTrue();

        // A chain in the wrong order is shown as it is, with the link that does not hold marked.
        var wrong = CertificateDescriber.Certificate(
            certificate.ExportCertificatePem(), authority.Root.ExportCertificatePem() + "\n" + authority.Intermediate.ExportCertificatePem());
        wrong.Chain.Select(c => c.Linked).ShouldBe([false, false]);

        // And a certificate that came without one has none.
        CertificateDescriber.Certificate(certificate.ExportCertificatePem(), null).Chain.ShouldBeEmpty();
    }

    [MlDsaFact]
    public void AnMlDsaCertificateIsReadApart()
    {
        using var certificate = TestKeys.SelfSigned(CertificateKeys.MlDsa87);

        var shown = CertificateDescriber.Certificate(certificate.ExportCertificatePem(), null);

        Value(shown.Fields, "Public key").ShouldBe("ML-DSA-87");
        Value(shown.Fields, "Signature algorithm").ShouldBe("ML-DSA-87");
    }

    [Fact]
    public void AnRsaCertificateAuthorityIsReadApartWithWhatItLacksSaidPlainly()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=An RSA root, O=Example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(["http://ocsp.example"], ["http://example/root.cer"]));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        var shown = CertificateDescriber.Certificate(certificate.ExportCertificatePem(), string.Empty);

        Value(shown.Fields, "Subject").ShouldBe("CN=An RSA root, O=Example");
        Value(shown.Fields, "Public key").ShouldBe("RSA, 2048 bits");
        Value(shown.Fields, "Signature algorithm").ShouldBe("RSA with SHA-256 (PKCS #1 v1.5)");
        Value(shown.Fields, "Key usage").ShouldBe("signing certificates, signing revocation lists");
        Value(shown.Fields, "Basic constraints").ShouldBe("A certificate authority, with at most 1 more below it.");
        Value(shown.Fields, "Revocation responder (OCSP)").ShouldBe("http://ocsp.example");
        Value(shown.Fields, "Issuer's certificate (AIA)").ShouldBe("http://example/root.cer");
        Value(shown.Fields, "Subject alternative name").ShouldBe("(not in the certificate)");
        Value(shown.Fields, "Extended key usage").ShouldBe("(not in the certificate)");
        Value(shown.Fields, "Revocation list (CRL)").ShouldBe("(not in the certificate)");
        shown.Chain.ShouldBeEmpty();
    }

    [Fact]
    public void WhatIsNotACertificateIsRefused() =>
        Should.Throw<CryptographicException>(() => CertificateDescriber.Certificate("not a certificate", null));
}
