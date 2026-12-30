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
using System.Text.Json;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A person's ready-made test certificates: one set of their own from the recipe the server is set up with,
/// made the first time it is wanted, under a name no one else has, and made again once it no longer works.
/// </summary>
public partial class AccountCertificateTests
{
    private const string ReadyMade = $"{Sets}/ready-made";
    private const string ReadyMadeRecipe = "ready-made-set";
    private const string OwnPrefix = "https://localhost/client/";

    private static async Task<ReadyMadeCertificates> ReadyMadeNow(HttpClient person) =>
        (await person.GetFromJsonAsync<ReadyMadeCertificates>(ReadyMade, Web))!;

    private static Task<HttpResponseMessage> AskForReadyMade(HttpClient person) => person.PostAsync(ReadyMade, null);

    /// <summary>Asks for the ready-made set and returns it; it must come back fresh.</summary>
    private static async Task<MyCertificateSet> EnsureReadyMade(HttpClient person)
    {
        var response = await AskForReadyMade(person);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        var answer = JsonSerializer.Deserialize<ReadyMadeCertificates>(body, Web)!;
        answer.Available.ShouldBeTrue();
        answer.Fresh.ShouldBeTrue();

        return answer.Set.ShouldNotBeNull();
    }

    /// <summary>The one name Sigyll was sent with the last run.</summary>
    private string NameSent()
    {
        var name = _sigyll.LastRun.ShouldNotBeNull().GetProperty("subjectAltNames").EnumerateArray().ShouldHaveSingleItem();
        name.GetProperty("type").GetString().ShouldBe("uri");

        return name.GetProperty("value").GetString()!;
    }

    [Fact]
    public async Task AServerNotSetUpForReadyMadeCertificatesOffersAndMakesNone()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var before = await ReadyMadeNow(person);
        var response = await AskForReadyMade(person);
        var asked = (await response.Content.ReadFromJsonAsync<ReadyMadeCertificates>(Web))!;

        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        foreach (var answer in new[] { before, asked })
        {
            answer.Available.ShouldBeFalse();
            answer.Set.ShouldBeNull();
            answer.Fresh.ShouldBeFalse();
        }

        _sigyll.LastRun.ShouldBeNull();
        (await SetRows()).ShouldBe(0);
    }

    [Fact]
    public async Task TheReadyMadeSetIsMadeWhenItIsFirstAskedForAndOnlyReadAfterThat()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        // Looking makes nothing.
        var before = await ReadyMadeNow(person);
        before.Available.ShouldBeTrue();
        before.Set.ShouldBeNull();
        before.Fresh.ShouldBeFalse();
        _sigyll.LastRun.ShouldBeNull();

        var made = await EnsureReadyMade(person);

        made.Name.ShouldBe(new ReadyMadeOptions().Name);
        made.TrustDomain.ShouldBe(Domain);
        made.Recipe.ShouldBe(ReadyMadeRecipe);
        made.Certificates.Select(certificate => certificate.Label).ShouldBe(["valid", "expired", "revoked", "wrong-name"]);

        var after = await ReadyMadeNow(person);
        after.Available.ShouldBeTrue();
        after.Fresh.ShouldBeTrue();
        after.Set.ShouldNotBeNull().Id.ShouldBe(made.Id);
        _sigyll.Runs.ShouldBe(1);
    }

    [Fact]
    public async Task TheReadyMadeCertificatesAreListedWithTheNameOfTheReadyMadeRecipe()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        await EnsureReadyMade(person);

        var listed = await List(person);

        listed.Count.ShouldBe(4);
        listed.ShouldAllBe(certificate => certificate.SetName == new ReadyMadeOptions().Name && certificate.SetRecipe == ReadyMadeRecipe);
    }

    [Fact]
    public async Task AskingAgainWhileTheReadyMadeSetWorksMakesNoOther()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        var first = await EnsureReadyMade(person);
        var second = await EnsureReadyMade(person);

        second.Id.ShouldBe(first.Id);
        _sigyll.Runs.ShouldBe(1);
        (await SetRows()).ShouldBe(1);
    }

    [Theory]
    [InlineData(null, OwnPrefix)]
    [InlineData("https://ready.example/", "https://ready.example/")]
    public async Task EveryPersonGetsAReadyMadeNameOfTheirOwnThatStaysTheSame(string? recipePrefix, string expectedPrefix)
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);

        if (recipePrefix != null)
        {
            // The first is the one used.
            _sigyll.UriPrefixes.AddRange([recipePrefix, "https://second.example/"]);
        }

        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        var subject = Person();
        using var person = server.SignedIn(subject);
        using var another = server.SignedIn(Person());

        var made = await EnsureReadyMade(person);
        var name = NameSent();
        name.ShouldStartWith($"{expectedPrefix}{subject}-");
        Entry(made, "valid").SubjectAltName.ShouldBe(name);

        await EnsureReadyMade(another);
        NameSent().ShouldStartWith(expectedPrefix);
        NameSent().ShouldNotBe(name);

        // Made again a year later, under the same name.
        _sigyll.Clock.Now += PastExpiry;
        await EnsureReadyMade(person);
        _sigyll.Runs.ShouldBe(3);
        NameSent().ShouldBe(name);
    }

    [Theory]
    [InlineData("jane.doe@example.org", "jane-doe")]
    [InlineData("Joe.O'Hara+test@example.org", "joe-ohara-test")]
    [InlineData("__@example.org", "user")]
    [InlineData("subject-1", "user")]
    public void AReadyMadeNameIsReadableAndEndsInWhoThePersonIs(string requester, string readable)
    {
        var name = CertificateSetService.ReadyMadeName(OwnPrefix, new CertificateOwner(TestSignIn.Issuer, "subject-1", requester));

        name.ShouldMatch($"^{OwnPrefix}{readable}-[0-9a-f]{{8}}$");
        SubjectAltNameRules.Problem(name).ShouldBeNull();
    }

    [Fact]
    public void TheEndOfAReadyMadeNameFollowsFromTheIssuerAndSubjectAndNothingElse()
    {
        static string End(string issuer, string subject, string requester) =>
            CertificateSetService.ReadyMadeName(OwnPrefix, new CertificateOwner(issuer, subject, requester))[^8..];

        var end = End(TestSignIn.Issuer, "subject-1", "jane@example.org");

        // The address may change; the person stays who they are.
        End(TestSignIn.Issuer, "subject-1", "jane.doe@elsewhere.example").ShouldBe(end);
        End(TestSignIn.Issuer, "subject-2", "jane@example.org").ShouldNotBe(end);
        End("https://other.example/", "subject-1", "jane@example.org").ShouldNotBe(end);
    }

    [Fact]
    public async Task TheReadyMadeSetIsMadeForAPersonWhoHasAllTheSetsTheyMay()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(maxSets: 1, readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        await MakeSet(person);
        (await AskForSet(person, "One too many")).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        await EnsureReadyMade(person);

        (await SetRows()).ShouldBe(2);
    }

    [Fact]
    public async Task TheReadyMadeSetTakesNoPlaceFromThePersonsOwnSets()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(maxSets: 1, readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        await EnsureReadyMade(person);

        await MakeSet(person);

        (await SetRows()).ShouldBe(2);
    }

    [Theory]
    [InlineData(null, new[] { Recipe, ReadyMadeRecipe })]
    [InlineData(ReadyMadeRecipe, new[] { Recipe })]
    public async Task TheReadyMadeRecipeIsAKindOfSetToAskForOnlyWhereItIsNotKeptForReadyMadeSets(string? readyMade, string[] offered)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: readyMade);
        using var person = server.SignedIn(Person());

        var offer = (await person.GetFromJsonAsync<CertificateSetOffer>($"{Sets}/kinds", Web))!;

        offer.Kinds.Select(kind => kind.Recipe).ShouldBe(offered);
    }

    [Fact]
    public async Task ASetOfTheReadyMadeRecipeCannotBeAskedForLikeAnyOther()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        var response = await AskForSet(person, recipe: ReadyMadeRecipe);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldContain("That kind of set is not offered here. Choose one from the list.");
        _sigyll.LastRun.ShouldBeNull();
        (await SetRows()).ShouldBe(0);

        // It is still made for them the way it is meant to be.
        await EnsureReadyMade(person);
    }

    [Fact]
    public async Task AReadyMadeSetThatNoLongerWorksIsReplacedWhenItIsAskedFor()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var old = await EnsureReadyMade(person);
        var oldKeys = _certificateKeys.Stored.Keys.ToList();
        _sigyll.Clock.Now += PastExpiry;

        // Looking says so, and leaves it as it is.
        var stale = await ReadyMadeNow(person);
        stale.Available.ShouldBeTrue();
        stale.Fresh.ShouldBeFalse();
        stale.Set.ShouldNotBeNull().Id.ShouldBe(old.Id);
        _sigyll.Runs.ShouldBe(1);

        var made = await EnsureReadyMade(person);

        made.Id.ShouldNotBe(old.Id);
        _sigyll.Runs.ShouldBe(2);
        (await ListSets(person)).ShouldHaveSingleItem().Id.ShouldBe(made.Id);
        (await List(person)).Select(certificate => certificate.Id).ShouldBe(made.Certificates.Select(certificate => certificate.Id), ignoreOrder: true);
        _certificateKeys.Destroyed.ShouldBe(oldKeys, ignoreOrder: true);
    }

    [Fact]
    public async Task ASessionDoesNotGoOnSigningWithACertificateOfAReplacedReadyMadeSet()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var old = await EnsureReadyMade(person);
        var valid = Entry(old, "valid");
        (await person.PostAsync($"{Mine}/{valid.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).Thumbprint.ShouldBe(valid.Thumbprint);
        // Revoked, not expired: the clock stands still, so the session is the same one and has not run out.
        (await person.PostAsync($"{Mine}/{valid.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        await EnsureReadyMade(person);

        // Its key is gone, as when the person deletes the set.
        (await ListSets(person)).ShouldHaveSingleItem().Id.ShouldNotBe(old.Id);
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
    }

    [Fact]
    public async Task UntilSigyllGrantsTheReadyMadeRecipeThePersonIsToldSo()
    {
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        var response = await AskForReadyMade(person);

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldContain("The certificate service has not granted this UdapEd its ready-made set yet.");
        _sigyll.LastRun.ShouldBeNull();
        _certificateKeys.Stored.ShouldBeEmpty();
        (await Rows()).ShouldBe(0);
        (await SetRows()).ShouldBe(0);
    }

    [Fact]
    public async Task AReadyMadeRecipeThatNeedsANameOnlyThePersonCouldGiveIsRefusedBeforeSigyllRunsIt()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe).RequiredTypes.Add("dns");
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        var response = await AskForReadyMade(person);
        var said = await response.Content.ReadAsStringAsync();

        // The person asked for nothing wrong, so it is not a bad request.
        response.StatusCode.ShouldBe(HttpStatusCode.Conflict, said);
        said.ShouldStartWith("The ready-made set cannot be made for you");
        said.ShouldContain("\"dns\"");
        _sigyll.LastRun.ShouldBeNull();
        (await SetRows()).ShouldBe(0);
    }

    [Fact]
    public async Task AReadyMadeSetIsItsOwnersAloneAndNotForAVisitor()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        using var another = server.SignedIn(Person());
        using var visitor = server.Visitor();
        var made = await EnsureReadyMade(person);

        (await visitor.GetAsync(ReadyMade)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await AskForReadyMade(visitor)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        _sigyll.Runs.ShouldBe(1);

        (await ReadyMadeNow(another)).Set.ShouldBeNull();
        var anothers = await EnsureReadyMade(another);
        anothers.Id.ShouldNotBe(made.Id);
        (await ReadyMadeNow(another)).Set.ShouldNotBeNull().Id.ShouldBe(anothers.Id);
        (await ReadyMadeNow(person)).Set.ShouldNotBeNull().Id.ShouldBe(made.Id);
    }

    [Fact]
    public async Task AskingTwiceAtTheSameMomentMakesOneReadyMadeSet()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        var subject = Person();
        using var laptop = server.SignedIn(subject);
        using var phone = server.SignedIn(subject);
        // The first run takes long enough for the other request to arrive before there is a set to find.
        RunsAnswer(() =>
        {
            Thread.Sleep(TimeSpan.FromMilliseconds(500));
            return null;
        });

        var made = await Task.WhenAll(EnsureReadyMade(laptop), EnsureReadyMade(phone));

        made[0].Id.ShouldBe(made[1].Id);
        _sigyll.Runs.ShouldBe(1);
        (await SetRows()).ShouldBe(1);
    }
}
