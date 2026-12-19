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
using UdapEd.Shared.Services.x509;

namespace UtilityTests;

public class CertificateValidityTests
{
    [Fact]
    public void Only_One_Seven_And_Thirty_Days_Are_Offered()
    {
        CertificateValidity.AllowedDays.ShouldBe([1, 7, 30]);
        CertificateValidity.IsAllowed(CertificateValidity.DefaultDays).ShouldBeTrue();
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(30)]
    public void An_Issued_Certificate_Lasts_As_Long_As_Asked(int days)
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        var pkcs12 = new CertificateTooling().BuildUdapClientCertificate(
            ca, ca, caKey,
            new X500DistinguishedName("CN=client"),
            ["https://app.example.com/client"],
            crl: null,
            notAfter: CertificateValidity.NotAfter(days));

        pkcs12.ShouldNotBeNull();
        var issued = X509CertificateLoader.LoadPkcs12Collection(pkcs12, "udap-test").Single(c => c.HasPrivateKey);

        (issued.NotAfter - issued.NotBefore).TotalDays.ShouldBe(days, tolerance: 0.01);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(365)]
    [InlineData(730)]
    public void Any_Other_Length_Is_Refused(int days)
    {
        CertificateValidity.IsAllowed(days).ShouldBeFalse();
        Should.Throw<ArgumentOutOfRangeException>(() => CertificateValidity.NotAfter(days));
    }
}
