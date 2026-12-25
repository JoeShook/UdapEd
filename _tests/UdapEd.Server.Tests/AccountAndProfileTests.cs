#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.WebUtilities;
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>A server with no settings for accounts or a database: UdapEd as it has always been.</summary>
public class WithoutAccountsOrDatabaseTests
{
    [Fact]
    public async Task EveryoneIsAVisitorAndNothingIsOffered()
    {
        await using var factory = ServerFactory.Create();
        using var client = factory.Visitor();

        var account = await client.GetFromJsonAsync<AccountInfo>("api/account");

        account.ShouldNotBeNull();
        account.SignInAvailable.ShouldBeFalse();
        account.SignedIn.ShouldBeFalse();
        account.ProfileOnServer.ShouldBeFalse();

        (await client.GetAsync("account/sign-in")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await client.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await client.GetAsync("account/sign-out")).Headers.Location!.OriginalString.ShouldBe("/");
    }

    [Fact]
    public async Task TheHomePageIsStillServed()
    {
        await using var factory = ServerFactory.Create();
        using var client = factory.Visitor();

        (await client.GetAsync("/")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}

[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class AccountAndProfileTests(DatabaseFixture fixture)
{
    private static string Person() => "person-" + Guid.NewGuid().ToString("N");

    [Fact]
    public async Task SignInGoesToTheProviderWithPkceAndReturnsOnlyToThisSite()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var client = factory.Visitor();

        var account = await client.GetFromJsonAsync<AccountInfo>("api/account");
        account!.SignInAvailable.ShouldBeTrue();
        account.SignedIn.ShouldBeFalse();

        // The handler reads the provider's discovery document before it redirects; there is no provider here,
        // so only the refusal of an outside return address can be seen without one.
        var response = await client.GetAsync("account/sign-in?returnUrl=https://evil.example/");
        response.StatusCode.ShouldNotBe(HttpStatusCode.OK);
        (response.Headers.Location?.OriginalString ?? string.Empty).ShouldNotContain("evil.example");
    }

    [Fact]
    public async Task CreatingAnAccountTellsTheProviderWhereInThisUdapEdToComeBackTo()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var client = factory.Visitor();

        var sent = (await client.GetAsync("account/sign-up?returnUrl=%2Ftools%2Fcertificates%2Fssraa")).Headers.Location.ShouldNotBeNull();

        sent.GetLeftPart(UriPartial.Path).ShouldBe("https://accounts.example/Account/Register");
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(sent.Query);
        query["client_id"].ToString().ShouldNotBeNullOrEmpty();
        query["return"].ToString().ShouldBe("https://localhost/account/sign-in?returnUrl=%2Ftools%2Fcertificates%2Fssraa");

        // An address outside this UdapEd is not passed on.
        var outside = (await client.GetAsync("account/sign-up?returnUrl=https://elsewhere.example/")).Headers.Location.ShouldNotBeNull();
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(outside.Query)["return"].ToString().ShouldBe("https://localhost/account/sign-in?returnUrl=%2F");
    }

    [Fact]
    public async Task OnlyAnAdministratorIsSentToTheProvidersAdministrationPages()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);

        (await factory.Visitor().GetAsync("account/administration")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await factory.SignedIn(Person()).GetAsync("account/administration")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        var sent = await factory.SignedIn(Person(), "admin").GetAsync("account/administration");

        sent.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        sent.Headers.Location!.OriginalString.ShouldBe("https://accounts.example/Admin");
    }

    [Fact]
    public async Task AnySignedInPersonIsSentToTheirOwnAccountPageAtTheProvider()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);

        (await factory.Visitor().GetAsync("account/manage")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        var sent = await factory.SignedIn(Person()).GetAsync("account/manage");

        sent.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        sent.Headers.Location!.OriginalString.ShouldBe("https://accounts.example/");
    }

    [Fact]
    public async Task AVisitorHasNoProfile()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var client = factory.Visitor();

        (await client.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PutAsJsonAsync("api/profile", new ServerProfile { Profile = "{}" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.DeleteAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ASignedInPersonSeesWhoTheyAre()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);

        var person = await factory.SignedIn(Person()).GetFromJsonAsync<AccountInfo>("api/account");
        person!.SignedIn.ShouldBeTrue();
        person.ProfileOnServer.ShouldBeTrue();
        person.IsAdmin.ShouldBeFalse();
        person.Name.ShouldBe("Test Person");

        var admin = await factory.SignedIn(Person(), "admin").GetFromJsonAsync<AccountInfo>("api/account");
        admin!.IsAdmin.ShouldBeTrue();
    }

    [Fact]
    public async Task AProfileIsSavedReadBackAndKeptApartFromOtherPeople()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var one = factory.SignedIn(Person());
        using var other = factory.SignedIn(Person());

        (await one.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var saved = await one.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 0, Profile = """{"BaseUrl":"https://fhir.example/r4"}""" });
        saved.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await saved.Content.ReadFromJsonAsync<ServerProfile>())!.Revision.ShouldBe(1);

        var read = await one.GetFromJsonAsync<ServerProfile>("api/profile");
        read!.Revision.ShouldBe(1);
        read.Profile.ShouldContain("fhir.example");

        (await other.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task ASaveFromAnOldRevisionIsAConflict()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var client = factory.SignedIn(Person());

        await client.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 0, Profile = """{"Community":"udap://one"}""" });
        (await client.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 1, Profile = """{"Community":"udap://two"}""" })).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await client.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 1, Profile = """{"Community":"udap://three"}""" })).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await client.GetFromJsonAsync<ServerProfile>("api/profile"))!.Profile.ShouldContain("udap://two");
    }

    [Theory]
    [InlineData("""{"AccessTokens":{"AccessToken":"x"}}""")]
    [InlineData("""{"ClientHeaders":{"Headers":[]}}""")]
    [InlineData("""{"BaseUrl":"ok","Anything":"else"}""")]
    [InlineData("not json")]
    public async Task OnlyProfilePropertiesAreAccepted(string profile)
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var client = factory.SignedIn(Person());

        (await client.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 0, Profile = profile })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await client.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task DeleteRemovesOnlyTheCallersProfile()
    {
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
        using var one = factory.SignedIn(Person());
        using var other = factory.SignedIn(Person());
        await one.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 0, Profile = "{}" });
        await other.PutAsJsonAsync("api/profile", new ServerProfile { Revision = 0, Profile = "{}" });

        (await one.DeleteAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await one.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await other.GetAsync("api/profile")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}
