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

namespace UdapEd.Server.Tests;

/// <summary>Packaging a certificate with its key for a person to take away, for each kind of key UdapEd makes.</summary>
public class CertificateExporterTests
{
    private const string Password = "a password of my own";

    private readonly CertificateExporter _exporter = new();

    /// <summary>
    /// A certificate signed by an authority made for the test, with the PEM of its private key. The authority
    /// comes back as its certificate alone, as an issuer is held anywhere but at the authority itself.
    /// </summary>
    private static (string CertificatePem, string KeyPem, X509Certificate2 Issuer) Issued(string kind)
    {
        // An authority signs with a key of the same family as the one it certifies here.
        using var issuerRsa = kind == "RSA-2048" ? RSA.Create(2048) : null;
        using var issuerEcdsa = issuerRsa == null ? ECDsa.Create(ECCurve.NamedCurves.nistP384) : null;
        var authority = issuerRsa != null
            ? new CertificateRequest("CN=Test authority", issuerRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Test authority", issuerEcdsa!, HashAlgorithmName.SHA384);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        using var signing = authority.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        var issuer = X509CertificateLoader.LoadCertificate(signing.RawData);

        using var rsa = kind == "RSA-2048" ? RSA.Create(2048) : null;
        using var ecdsa = rsa == null ? ECDsa.Create(kind == "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384) : null;

        var request = rsa != null
            ? new CertificateRequest("CN=Test client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Test client", ecdsa!, HashAlgorithmName.SHA384);
        using var certificate = request.Create(signing, now.AddDays(-1), now.AddDays(20), RandomNumberGenerator.GetBytes(12));

        return (certificate.ExportCertificatePem(), rsa?.ExportPkcs8PrivateKeyPem() ?? ecdsa!.ExportPkcs8PrivateKeyPem(), issuer);
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("RSA-2048")]
    public void TheFileOpensWithThePasswordAndHoldsTheKeyAndTheIssuers(string kind)
    {
        var (certificatePem, keyPem, issuer) = Issued(kind);

        using (issuer)
        {
            var file = _exporter.Pkcs12(certificatePem, issuer.ExportCertificatePem(), keyPem, Password);

            var opened = Pkcs12Reading.Open(file, Password);
            opened.ShouldHoldItsKeyAndIssuers(certificatePem, issuer);
            Pkcs12Reading.ShouldBeProtectedWithAes256AndSha256(file, Password);

            Should.Throw<CryptographicException>(() => Pkcs12Reading.Open(file, "some other password"));
        }
    }

    [Fact]
    public void ACertificateWithNoIssuersOnRecordIsPackagedAlone()
    {
        var (certificatePem, keyPem, issuer) = Issued("P-384");
        issuer.Dispose();

        var file = CertificateExporter.Pkcs12File("My laptop", _exporter.Pkcs12(certificatePem, string.Empty, keyPem, Password));

        file.FileName.ShouldBe("My-laptop.p12");
        file.ContentType.ShouldBe("application/x-pkcs12");
        Pkcs12Reading.Open(file.Content, Password).ShouldHoldItsKeyAndIssuers(certificatePem);
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    [InlineData("RSA-2048")]
    public void TheKeyOfAFileMadeElsewhereComesOutAsTheVaultKeepsKeysAndGoesBackIntoAFile(string kind)
    {
        var (certificatePem, keyPem, issuer) = Issued(kind);

        using (issuer)
        {
            // As a certificate service hands one over: made elsewhere, with older protection, under a password of its own.
            using var made = X509Certificate2.CreateFromPem(certificatePem, keyPem);
            var handedOver = new X509Certificate2Collection { made, issuer }.Export(X509ContentType.Pkcs12, "handed over under this")!;
            var opened = X509CertificateLoader.LoadPkcs12Collection(
                handedOver, "handed over under this", X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);

            var pem = CertificateKeys.PrivateKeyPem(opened.Single(certificate => certificate.HasPrivateKey));

            pem.ShouldStartWith("-----BEGIN PRIVATE KEY-----");
            var file = _exporter.Pkcs12(certificatePem, issuer.ExportCertificatePem(), pem, Password);
            Pkcs12Reading.Open(file, Password).ShouldHoldItsKeyAndIssuers(certificatePem, issuer);
            Should.Throw<CryptographicException>(() => CertificateKeys.PrivateKeyPem(issuer));
        }
    }

    [Fact]
    public void SeveralFilesGoIntoOneZipInTheOrderGiven()
    {
        var file = CertificateExporter.Zip("My set", [("b.p12", [1, 2, 3]), ("a.txt", [4])]);

        file.FileName.ShouldBe("My-set.zip");
        file.ContentType.ShouldBe("application/zip");
        using var zip = new System.IO.Compression.ZipArchive(new MemoryStream(file.Content));
        zip.Entries.Select(entry => (entry.FullName, entry.Length)).ShouldBe([("b.p12", 3L), ("a.txt", 1L)]);
    }

    [Theory]
    [InlineData("My laptop", "My-laptop.p12")]
    [InlineData("  Büro / Köln (2) ", "Buro-Koln-2.p12")]
    [InlineData("..\\..\\etc/passwd", "etc-passwd.p12")]
    [InlineData("\"; filename=evil.exe", "filename-evil-exe.p12")]
    [InlineData("日本語", "certificate.p12")]
    [InlineData("", "certificate.p12")]
    public void TheFileIsNamedAfterTheLabelWithNothingAFileSystemOrAHeaderMinds(string label, string expected) =>
        CertificateExporter.FileName(label, ".p12").ShouldBe(expected);

    [Fact]
    public void AVeryLongLabelMakesANameOfModestLength() =>
        CertificateExporter.FileName(new string('a', 500), ".p12").Length.ShouldBe(64);
}
