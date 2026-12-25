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

    // What a browser holds after someone worked in it as a visitor, and what their account already has.
    private const string Held = """
        {"BaseUrl":"https://visitor.example/r4","Community":"udap://visitor","ClientMode":1,
         "BaseUrls":{"https://visitor.example/r4":null,"https://shared.example/r4":null},
         "ClientRegistrations":{"SelectedRegistration":{"ClientId":"tefca-1"},
           "Registrations":{"tefca-1":{"ClientId":"tefca-1","SubjAltName":"urn:oid:2.999#T-TREAT"},
                            "both":{"ClientId":"both","Scope":"the browser's"}}},
         "AuthorizationExtObjects":{"hl7-b2b":{"Json":"the browser's"},"tefca_ias":{"Json":"ias"}},
         "AccessTokens":{"AccessToken":"secret-token"}}
        """;

    private const string Account = """
        {"BaseUrl":"https://account.example/r4",
         "BaseUrls":{"https://account.example/r4":null,"https://shared.example/r4":null},
         "ClientRegistrations":{"Registrations":{"mine-1":{"ClientId":"mine-1","SubjAltName":"https://udaped.example/client/1"},
                                                 "both":{"ClientId":"both","Scope":"the account's"}}},
         "AuthorizationExtObjects":{"hl7-b2b":{"Json":"the account's"}}}
        """;

    [Fact]
    public void JoinKeepsTheRegisteredClientsAServerProfileDoesNotHave()
    {
        var joined = JsonNode.Parse(ProfileSubset.Join(Held, Account, out var added))!.AsObject();

        added.ShouldBeTrue();
        var registrations = joined["ClientRegistrations"]!["Registrations"]!.AsObject();
        registrations.Select(r => r.Key).ShouldBe(["mine-1", "both", "tefca-1"], ignoreOrder: true);
        registrations["tefca-1"]!["SubjAltName"]!.GetValue<string>().ShouldBe("urn:oid:2.999#T-TREAT");
        // Where both have an entry, the account's is the one kept.
        registrations["both"]!["Scope"]!.GetValue<string>().ShouldBe("the account's");
    }

    [Fact]
    public void JoinKeepsTheServersAndExtensionObjectsOnlyTheBrowserHas()
    {
        var joined = JsonNode.Parse(ProfileSubset.Join(Held, Account, out _))!.AsObject();

        joined["BaseUrls"]!.AsObject().Select(u => u.Key).ShouldBe(
            ["https://account.example/r4", "https://shared.example/r4", "https://visitor.example/r4"]);
        var extensions = joined["AuthorizationExtObjects"]!.AsObject();
        extensions.Select(e => e.Key).ShouldBe(["hl7-b2b", "tefca_ias"]);
        extensions["hl7-b2b"]!["Json"]!.GetValue<string>().ShouldBe("the account's");
    }

    [Fact]
    public void JoinTakesTheSingleSettingsFromTheAccountAndLeavesTheRestOfTheStateAlone()
    {
        var joined = JsonNode.Parse(ProfileSubset.Join(Held, Account, out _))!.AsObject();

        joined["BaseUrl"]!.GetValue<string>().ShouldBe("https://account.example/r4");
        // Not in the account's profile, so they are at their defaults there.
        joined.ContainsKey("Community").ShouldBeFalse();
        joined.ContainsKey("ClientMode").ShouldBeFalse();
        joined["ClientRegistrations"]!.AsObject().ContainsKey("SelectedRegistration").ShouldBeFalse();
        joined["AccessTokens"]!["AccessToken"]!.GetValue<string>().ShouldBe("secret-token");
    }

    [Fact]
    public void JoinOfABrowserThatHoldsNothingMoreIsTheAccountsProfile()
    {
        var copy = ProfileSubset.Merge("{}", Account);

        var joined = ProfileSubset.Join(copy, Account, out var added);

        added.ShouldBeFalse();
        ProfileSubset.Extract(joined).ShouldBe(ProfileSubset.Extract(Account));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"ClientRegistrations":{"SelectedRegistration":null,"Registrations":{}}}""")]
    [InlineData("""{"BaseUrl":"https://account.example/r4"}""")]
    public void JoinGivesAnAccountWithoutCollectionsTheOnesTheBrowserHolds(string account)
    {
        var joined = JsonNode.Parse(ProfileSubset.Join(Held, account, out var added))!.AsObject();

        added.ShouldBeTrue();
        joined["ClientRegistrations"]!["Registrations"]!.AsObject().Select(r => r.Key).ShouldBe(["tefca-1", "both"]);
        joined["BaseUrls"]!.AsObject().Count.ShouldBe(2);
        joined["AuthorizationExtObjects"]!.AsObject().Count.ShouldBe(2);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("""{"ClientRegistrations":{"Registrations":{}},"BaseUrls":{}}""")]
    public void JoinOfABrowserThatHoldsNothingAddsNothing(string? held)
    {
        var joined = ProfileSubset.Join(held, Account, out var added);

        added.ShouldBeFalse();
        ProfileSubset.Extract(joined).ShouldBe(ProfileSubset.Extract(Account));
    }

    [Fact]
    public void AProfilesFingerprintChangesWithItsTextAndOnlyThen()
    {
        var profile = ProfileSubset.Extract(Held);

        ProfileSubset.Fingerprint(profile).ShouldBe(ProfileSubset.Fingerprint(ProfileSubset.Extract(Held)));
        ProfileSubset.Fingerprint(profile).ShouldNotBe(ProfileSubset.Fingerprint(ProfileSubset.Extract(Account)));
        ProfileSubset.Fingerprint(profile).Length.ShouldBe(64);
    }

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
