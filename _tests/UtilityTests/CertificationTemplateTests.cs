#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UtilityTests;

public class CertificationTemplateTests
{
    private static CertificationTemplate TefcaTemplate =>
        CertificationTemplates.Entries.Single(t => t.Name == "TEFCA Basic App");

    private static string[] ExchangePurposes(CertificationTemplate template, string? san) =>
        template.AdditionalClaimsFor(san)![CertificationTemplate.ExchangePurposesClaim]
            .EnumerateArray().Select(e => e.GetString()!).ToArray();

    [Theory]
    [InlineData("https://fhirlabs.net/fhir/r4#T-TRTMNT", "T-TRTMNT")]
    [InlineData("https://fhirlabs.net/fhir/r4#T-IAS", "T-IAS")]
    [InlineData("https://fhirlabs.net/fhir/r4#T-PYMNT", "T-PYMNT")]
    public void TefcaTemplate_ExchangePurpose_FollowsTheSan(string san, string expectedCode)
    {
        Assert.Equal(
            new[] { $"urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#{expectedCode}" },
            ExchangePurposes(TefcaTemplate, san));
    }

    [Theory]
    [InlineData("https://fhirlabs.net/fhir/r4")]
    [InlineData("https://fhirlabs.net/fhir/r4#")]
    [InlineData(null)]
    public void TefcaTemplate_WithoutSanPurpose_KeepsTheTemplateValue(string? san)
    {
        Assert.Equal(
            new[] { "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-IAS" },
            ExchangePurposes(TefcaTemplate, san));
    }

    [Fact]
    public void TefcaTemplate_KeepsTheOtherClaims_AndIsNotChanged()
    {
        var claims = TefcaTemplate.AdditionalClaimsFor("https://fhirlabs.net/fhir/r4#T-TRTMNT")!;

        Assert.Equal("urn:oid:2.16.840.1.113883.3.2054.2.4", claims["home_community_id"].GetString());
        Assert.Equal(
            new[] { "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-IAS" },
            ExchangePurposes(TefcaTemplate, null));
    }

    [Fact]
    public void TemplateWithoutExchangePurposes_IsUnaffectedBySan()
    {
        var template = CertificationTemplates.Entries[0];

        Assert.Same(template.AdditionalClaims, template.AdditionalClaimsFor("https://fhirlabs.net/fhir/r4#T-TRTMNT"));
    }
}
