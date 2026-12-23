#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Nodes;
using Shouldly;
using UdapEd.Shared.Services;

namespace UtilityTests;

public class ProfileSubsetTests
{
    private const string State = """
        {"BaseUrl":"https://fhir.example/r4","Community":"udap://one","ClientMode":1,
         "ClientRegistrations":{"Registrations":{"abc":{"ClientId":"abc"}}},
         "AccessTokens":{"AccessToken":"secret-token"},"ClientHeaders":{"Headers":[{"Name":"x-api-key","Value":"k"}]},
         "LaunchContext":{"Patient":"123"}}
        """;

    [Fact]
    public void ExtractKeepsOnlyProfileProperties()
    {
        var profile = JsonNode.Parse(ProfileSubset.Extract(State))!.AsObject();

        profile.Select(p => p.Key).ShouldBe(["BaseUrl", "Community", "ClientRegistrations", "ClientMode"], ignoreOrder: true);
        profile.ToJsonString().ShouldNotContain("secret-token");
        profile.ToJsonString().ShouldNotContain("x-api-key");
    }

    [Fact]
    public void ExtractGivesTheSameTextWhateverTheOrderInTheState()
    {
        var reordered = """{"Community":"udap://one","AccessTokens":{},"BaseUrl":"https://fhir.example/r4"}""";
        var ordered = """{"BaseUrl":"https://fhir.example/r4","Community":"udap://one"}""";

        ProfileSubset.Extract(reordered).ShouldBe(ProfileSubset.Extract(ordered));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[1]")]
    public void ExtractOfNothingIsAnEmptyObject(string? state) =>
        ProfileSubset.Extract(state).ShouldBe("{}");

    [Fact]
    public void MergeReplacesTheProfilePartAndLeavesTheRest()
    {
        var merged = JsonNode.Parse(ProfileSubset.Merge(State, """{"BaseUrl":"https://other.example/r4","Oauth2Flow":2}"""))!.AsObject();

        merged["BaseUrl"]!.GetValue<string>().ShouldBe("https://other.example/r4");
        merged["Oauth2Flow"]!.GetValue<int>().ShouldBe(2);
        merged["AccessTokens"]!["AccessToken"]!.GetValue<string>().ShouldBe("secret-token");
        merged["LaunchContext"].ShouldNotBeNull();
    }

    [Fact]
    public void MergeRemovesProfilePropertiesTheServerDoesNotHave()
    {
        var merged = JsonNode.Parse(ProfileSubset.Merge(State, "{}"))!.AsObject();

        merged.ContainsKey("BaseUrl").ShouldBeFalse();
        merged.ContainsKey("ClientRegistrations").ShouldBeFalse();
        merged.ContainsKey("AccessTokens").ShouldBeTrue();
    }

    [Fact]
    public void MergeIgnoresAnythingInTheProfileThatIsNotAProfileProperty()
    {
        var merged = JsonNode.Parse(ProfileSubset.Merge("{}", """{"AccessTokens":{"AccessToken":"planted"},"Community":"udap://two"}"""))!.AsObject();

        merged.Select(p => p.Key).ShouldBe(["Community"]);
    }

    [Fact]
    public void UnknownPropertiesAreNamed()
    {
        ProfileSubset.UnknownProperties("""{"BaseUrl":"x","AccessTokens":{},"baseurls":{}}""").ShouldBe(["AccessTokens"]);
        ProfileSubset.UnknownProperties(ProfileSubset.Extract(State)).ShouldBeEmpty();
    }
}
