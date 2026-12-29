using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>A certificate's serial number is shown as its entry in a revocation list is, so the two can be compared by eye.</summary>
public class SerialNumberDisplayTests
{
    [Theory]
    [InlineData("00960341BF7D53727F9EE679318F657DFE", "960341BF7D53727F9EE679318F657DFE")]
    [InlineData("960341bf", "960341BF")]
    [InlineData("0A", "0A")]
    [InlineData("000A01", "0A01")]
    [InlineData("00", "00")]
    public void TheSignByteIsNotPartOfTheNumber(string encoded, string shown) =>
        CertificateDisplayBuilder.SerialHex(encoded).ShouldBe(shown);

    [Fact]
    public void ACertificateIsFoundOnAListByTheSerialNumberShownForIt()
    {
        var display = new Dictionary<string, string> { ["Serial Number"] = "Hex : 960341BF\nDecimal : 2516795839\n" };
        var crl = new CrlDescription
        {
            Revoked = [new RevokedCertificate { SerialNumber = "11" }, new RevokedCertificate { SerialNumber = "960341BF" }],
            CheckedSerialNumber = CertificateDisplayBuilder.SerialHexOf(display)
        };

        crl.CheckedEntry.ShouldBe(crl.Revoked[1]);

        crl.CheckedSerialNumber = "22";
        crl.CheckedEntry.ShouldBeNull();
    }
}
