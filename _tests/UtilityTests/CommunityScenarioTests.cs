#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Model;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;

namespace UtilityTests;

public class CommunityScenarioTests
{
    private const string FhirLabs = "https://fhirlabs.net/fhir/r4";

    [Fact]
    public void Every_PrePackaged_Anchor_Name_In_The_Catalog_Exists()
    {
        foreach (var scenario in CommunityScenarios.Hosts.SelectMany(h => h.Scenarios).Where(s => s.Anchor != null))
        {
            scenario.AnchorEntry.ShouldNotBeNull($"{scenario.Community} names anchor '{scenario.Anchor}'");
        }
    }

    [Fact]
    public void Communities_Are_Unique_Per_Host()
    {
        foreach (var host in CommunityScenarios.Hosts)
        {
            host.Scenarios.Select(s => s.Community).ShouldBeUnique(host.Name);
        }
    }

    [Theory]
    [InlineData("https://fhirlabs.net/fhir/r4", "FhirLabs")]
    [InlineData("https://fhirlabs.net/fhir/r4/", "FhirLabs")]
    [InlineData("HTTPS://FHIRLABS.NET/fhir/r4", "FhirLabs")]
    [InlineData("https://dev-mtx-interop.meditech.com/v2/uscore/STU6", "MEDITECH interop")]
    [InlineData("https://dev-mtx-interop.meditech.com", null)]
    [InlineData("https://fhirlabs.net/fhir/r4/stage", null)]
    [InlineData("https://stage.healthtogo.me:8181/fhir/r4/stage", null)]
    [InlineData("https://udap-fhirlabs-api.dev.localhost:7016/fhir/r4", null)]
    [InlineData("https://example.com/fhir", null)]
    [InlineData(null, null)]
    public void Host_Is_Matched_By_Exact_Base_Url(string? baseUrl, string? expected)
    {
        (CommunityScenarios.HostFor(baseUrl)?.Name).ShouldBe(expected);
    }

    [Fact]
    public void Server_Communities_Not_In_The_Catalog_Are_Appended()
    {
        var scenarios = CommunityScenarios.For(FhirLabs, ["udap://fhirlabs.net/", "udap://new.fhirlabs.net/", " "]);

        scenarios.Count.ShouldBe(CommunityScenarios.HostFor(FhirLabs)!.Scenarios.Count + 1);
        scenarios.Take(scenarios.Count - 1).ShouldBe(CommunityScenarios.HostFor(FhirLabs)!.Scenarios);
        scenarios[^1].Community.ShouldBe("udap://new.fhirlabs.net/");
        scenarios[^1].Expected.ShouldBeNull();
    }

    [Fact]
    public void Server_Not_In_The_Catalog_Gets_No_List()
    {
        CommunityScenarios.For("https://example.com/fhir").ShouldBeEmpty();
        CommunityScenarios.For("https://example.com/fhir", ["udap://a/"]).ShouldBeEmpty();
    }

    [Fact]
    public void Find_Matches_The_Exact_Community()
    {
        CommunityScenarios.Find(FhirLabs, "udap://expired.fhirlabs.net/")!.Expected.ShouldBe(DiscoveryOutcome.Untrusted);
        CommunityScenarios.Find(FhirLabs, "udap://EXPIRED.fhirlabs.net/").ShouldBeNull();
        CommunityScenarios.Find(FhirLabs, null).ShouldBeNull();
    }

    [Fact]
    public void Empty_Community_Is_The_Default_Community()
    {
        var scenario = CommunityScenarios.Find(FhirLabs, "")!;
        scenario.IsDefault.ShouldBeTrue();
        scenario.Anchor.ShouldBe("EMR Direct Test CA");
    }

    [Theory]
    [InlineData("EMR Direct Test CA", new[] { "", "udap://stage.healthtogo.me/" })]
    [InlineData("TEFCA Mock CA", new[] { "tefca://test-community" })]
    [InlineData("TEFCA RCE Val CA", new[] { "urn:oid:2.16.840.1.113883.3.7204.1.5" })]
    public void A_Loaded_Anchor_Narrows_The_List_To_Its_Communities(string anchor, string[] communities)
    {
        CommunityScenarios.ForAnchor(CommunityScenarios.For(FhirLabs), anchor)
            .Select(s => s.Community).ShouldBe(communities);
    }

    [Fact]
    public void Without_A_PrePackaged_Anchor_Every_Community_Is_Listed()
    {
        var all = CommunityScenarios.For(FhirLabs, new[] { "udap://new/" });
        CommunityScenarios.ForAnchor(all, null).Count.ShouldBe(all.Count);

        // A community UdapEd has no notes on stays, whichever anchor is loaded.
        CommunityScenarios.ForAnchor(all, "TEFCA Mock CA").Select(s => s.Community)
            .ShouldBe(new[] { "tefca://test-community", "udap://new/" });
    }

    [Fact]
    public void Outcome_Needs_Metadata_And_An_Anchor()
    {
        CommunityScenarios.Outcome(null, true).ShouldBeNull();
        CommunityScenarios.Outcome(new MetadataVerificationModel(), true).ShouldBeNull();
        CommunityScenarios.Outcome(Model(), false).ShouldBeNull();
    }

    [Fact]
    public void Outcome_Reads_The_Verification_Result()
    {
        CommunityScenarios.Outcome(Model(), true).ShouldBe(DiscoveryOutcome.Trusted);
        CommunityScenarios.Outcome(Model(untrusted: "Untrusted: CN=x"), true).ShouldBe(DiscoveryOutcome.Untrusted);
        CommunityScenarios.Outcome(Model(tokenError: "TokenError: iss"), true).ShouldBe(DiscoveryOutcome.TokenError);
        CommunityScenarios.Outcome(Model("Untrusted: CN=x", "TokenError: iss"), true).ShouldBe(DiscoveryOutcome.TokenError);
    }

    [Theory]
    [InlineData("https://fhirlabs.net/fhir/r4", "https://fhirlabs.net/fhir/r4/.well-known/udap/communities")]
    [InlineData("https://fhirlabs.net/fhir/r4/", "https://fhirlabs.net/fhir/r4/.well-known/udap/communities")]
    [InlineData("https://fhirlabs.net/fhir/r4?x=1#y", "https://fhirlabs.net/fhir/r4/.well-known/udap/communities")]
    [InlineData("file:///etc/passwd", null)]
    [InlineData("not a url", null)]
    [InlineData(null, null)]
    public void Communities_Url(string? baseUrl, string? expected)
    {
        CommunityScenarios.CommunitiesUrl(baseUrl).ShouldBe(expected);
    }

    [Theory]
    [InlineData("[\"udap://a/\",\"udap://b/\"]", 2)]
    [InlineData("[\"udap://a/\",\"\"]", 1)]
    [InlineData("<html>not json</html>", 0)]
    [InlineData("{\"a\":1}", 0)]
    [InlineData("", 0)]
    [InlineData(null, 0)]
    public void Parse_Communities(string? json, int count)
    {
        CommunityScenarios.ParseCommunities(json).Count.ShouldBe(count);
    }

    private static MetadataVerificationModel Model(string? untrusted = null, string? tokenError = null)
    {
        var model = new MetadataVerificationModel { UdapServerMetaData = new UdapMetadata() };
        if (untrusted != null) model.Untrusted.Add(untrusted);
        if (tokenError != null) model.TokenErrors.Add(tokenError);
        return model;
    }
}
