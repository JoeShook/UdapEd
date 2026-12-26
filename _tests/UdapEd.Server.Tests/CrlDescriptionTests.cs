#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

public class CrlDescriptionTests
{
    [Fact]
    public void ARevocationListIsDescribedWithHexSerialNumbersNamedReasonsAndTimesInUtc()
    {
        var keys = new RsaKeyPairGenerator();
        keys.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), new SecureRandom(), 2048, 100));
        var issued = new DateTime(2026, 12, 26, 21, 57, 8, DateTimeKind.Utc);

        var list = new X509V2CrlGenerator();
        list.SetIssuerDN(new X509Name("C=US,O=Example,CN=Example Intermediate"));
        list.SetThisUpdate(issued);
        list.SetNextUpdate(issued.AddDays(7));
        list.AddExtension(X509Extensions.CrlNumber, false, new CrlNumber(BigInteger.ValueOf(42)));
        list.AddCrlEntry(new BigInteger("a1b2c", 16), issued.AddMinutes(-1), CrlReason.PrivilegeWithdrawn);
        list.AddCrlEntry(new BigInteger("4ddb6d14229b04fb908cbd3ef8c92f0e", 16), issued.AddDays(-30), CrlReason.KeyCompromise);

        var described = CrlDescription.From(list.Generate(new Asn1SignatureFactory("SHA256WithRSA", keys.GenerateKeyPair().Private)));

        described.Problem.ShouldBeNull();
        described.Issuer.ShouldBe("C=US,O=Example,CN=Example Intermediate");
        described.Number.ShouldBe("42");
        described.ThisUpdate.ShouldBe(new DateTimeOffset(issued, TimeSpan.Zero));
        described.NextUpdate.ShouldBe(new DateTimeOffset(issued.AddDays(7), TimeSpan.Zero));
        described.SignatureAlgorithm.ShouldBe("SHA-256withRSA");

        described.Revoked.Select(revoked => (revoked.SerialNumber, revoked.Reason)).ShouldBe(
            [("0A1B2C", "privilegeWithdrawn"), ("4DDB6D14229B04FB908CBD3EF8C92F0E", "keyCompromise")], ignoreOrder: true);
        described.Revoked.Single(revoked => revoked.SerialNumber == "0A1B2C").RevokedAt.ShouldBe(new DateTimeOffset(issued.AddMinutes(-1), TimeSpan.Zero));
    }

    [Fact]
    public void AReasonCodeWithoutANameIsShownAsItsNumber() => RevokedCertificate.ReasonName(7).ShouldBe("reason code 7");
}
