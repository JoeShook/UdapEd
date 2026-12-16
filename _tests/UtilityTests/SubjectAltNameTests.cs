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
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Shouldly;
using X509Extension = System.Security.Cryptography.X509Certificates.X509Extension;
using UdapEd.Shared.Services.x509;

namespace UtilityTests;

public class SubjectAltNameTests
{
    [Theory]
    [InlineData("https://idp.example.com")]
    [InlineData("https://idp.example.com:5055")]
    [InlineData("https://fhir.example.com/fhir/r4")]
    [InlineData("https://fhir.example.com/fhir/r4/")]
    public void A_Uri_Is_Written_As_Given(string uri)
    {
        ReadUris(SubjectAltName.FromUris([uri])).ShouldBe([uri]);
    }

    [Fact]
    public void An_Issued_Certificate_Keeps_A_Path_Less_Uri_Without_A_Trailing_Slash()
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        var pkcs12 = new CertificateTooling().BuildUdapClientCertificate(
            ca, ca, caKey,
            new X500DistinguishedName("CN=client"),
            ["https://idp.example.com", "https://app.example.com/client"],
            crl: null);

        pkcs12.ShouldNotBeNull();
        var issued = X509CertificateLoader.LoadPkcs12Collection(pkcs12, "udap-test").Single(c => c.HasPrivateKey);
        var extension = issued.Extensions.Single(e => e.Oid?.Value == "2.5.29.17");

        ReadUris(extension).ShouldBe(["https://idp.example.com", "https://app.example.com/client"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("idp.example.com")]
    public void A_Name_That_Is_Not_An_Absolute_Uri_Is_Refused(string uri)
    {
        Should.Throw<ArgumentException>(() => SubjectAltName.FromUris([uri]));
    }

    private static List<string> ReadUris(X509Extension extension) =>
        GeneralNames.GetInstance(Asn1Object.FromByteArray(extension.RawData)).GetNames()
            .Where(name => name.TagNo == GeneralName.UniformResourceIdentifier)
            .Select(name => name.Name.ToString()!)
            .ToList();
}
