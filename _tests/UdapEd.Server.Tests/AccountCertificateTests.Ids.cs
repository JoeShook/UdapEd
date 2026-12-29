#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// Sigyll's trust domains, profiles and recipes are known by their ids: a new name changes what is shown and
/// nothing else, and a set kept before there were ids is given them once, by the names it was kept under.
/// </summary>
public partial class AccountCertificateTests
{
    private const string RenamedDomain = "udap://renamed-community";

    private static readonly RecipeKey ReadyMadeKey = new(FakeSigyll.TrustDomainId(Domain), FakeSigyll.RecipeId(ReadyMadeRecipe));

    /// <summary>Renames the trust domain, the profile and both recipes at Sigyll, and lets the names read before run out.</summary>
    private void RenameEverything()
    {
        _sigyll.NewNames[FakeSigyll.TrustDomainId(Domain)] = RenamedDomain;
        _sigyll.NewNames[FakeSigyll.ProfileId(Profile)] = Profile + ", renamed";
        _sigyll.NewNames[FakeSigyll.RecipeId(Recipe)] = Recipe + "-renamed";
        _sigyll.NewNames[FakeSigyll.RecipeId(ReadyMadeRecipe)] = ReadyMadeRecipe + "-renamed";
        ForgetTheRecipes();
    }

    /// <summary>Makes these sets rows as they were written before there were ids.</summary>
    private async Task KeptBeforeIds(params MyCertificateSet[] made)
    {
        await using var command = fixture.Database.Source.CreateCommand(
            "UPDATE udaped.account_certificate_set SET trust_domain_id = NULL, recipe_id = NULL WHERE id = ANY($1)");
        command.Parameters.AddWithValue(made.Select(set => set.Id).ToArray());
        (await command.ExecuteNonQueryAsync()).ShouldBe(made.Length);
    }

    private static (string?, string?) Ids(MyCertificateSet set) => (set.TrustDomainId, set.RecipeId);

    private static (string?, string?) IdsOf(string recipe) => (FakeSigyll.TrustDomainId(Domain), FakeSigyll.RecipeId(recipe));

    [Fact]
    public async Task WhatIsRenamedAtSigyllIsShownUnderItsNewNameAndIsOtherwiseTheSame()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var readyMade = await EnsureReadyMade(person);
        var own = await MakeSet(person);
        RenameEverything();

        // Still the ready-made set, so no other is made; and its recipe is still not one to ask for.
        (await EnsureReadyMade(person)).Id.ShouldBe(readyMade.Id);
        _sigyll.Runs.ShouldBe(2);
        var kind = (await person.GetFromJsonAsync<CertificateSetOffer>($"{Sets}/kinds", Web))!.Kinds.ShouldHaveSingleItem();
        (kind.TrustDomainId, kind.RecipeId).ShouldBe(IdsOf(Recipe));
        (kind.TrustDomain, kind.Recipe).ShouldBe((RenamedDomain, Recipe + "-renamed"));

        // A set is told from the others by its ids, says what it was made from by the names of the time, and is still found to be out of date.
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });
        ForgetTheRecipes();
        var sets = await ListSets(person);
        sets.Select(set => (set.Id, set.ReadyMade, set.TrustDomain, set.Recipe))
            .ShouldBe([(own.Id, false, Domain, Recipe), (readyMade.Id, true, Domain, ReadyMadeRecipe)], ignoreOrder: true);
        Reason(sets.Single(set => set.Id == own.Id), "valid").ShouldBe(MyCertificate.Renewals.Changed);
        sets.Single(set => set.Id == readyMade.Id).Certificates.ShouldAllBe(certificate => certificate.Renewal == null);

        // Asking goes on as before, also from a page that was open all along, and what is made now has the new names.
        var issued = await Order(person);
        (issued.TrustDomain, issued.Profile).ShouldBe((RenamedDomain, Profile + ", renamed"));
        var another = await MakeSet(person, "After");
        Ids(another).ShouldBe(IdsOf(Recipe));
        (another.TrustDomain, another.Recipe).ShouldBe((RenamedDomain, Recipe + "-renamed"));
    }

    [Fact]
    public async Task ASetKeptBeforeThereWereIdsIsGivenThoseOfTheRecipeWithItsNames()
    {
        const string withdrawn = "withdrawn-set";
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var noLongerGranted = _sigyll.GrantRecipe(Domain, withdrawn);
        var before = await ConnectedServer(readyMade: ReadyMadeRecipe);
        var subject = Person();
        using var earlier = before.SignedIn(subject);
        var readyMade = await EnsureReadyMade(earlier);
        var own = await MakeSet(earlier);
        var orphan = JsonSerializer.Deserialize<MyCertificateSet>(
            await (await AskForSet(earlier, "Withdrawn", recipe: withdrawn)).Content.ReadAsStringAsync(), Web)!;
        await KeptBeforeIds(readyMade, own, orphan);
        _sigyll.Recipes.Remove(noLongerGranted);

        // The server is started again, as the version that knows ids is.
        using var person = (await ConnectedServer(readyMade: ReadyMadeRecipe, connect: false)).SignedIn(subject);
        var sets = (await ListSets(person)).ToDictionary(set => set.Id);

        (Ids(sets[readyMade.Id]), sets[readyMade.Id].ReadyMade).ShouldBe((IdsOf(ReadyMadeRecipe), true));
        (Ids(sets[own.Id]), sets[own.Id].ReadyMade).ShouldBe((IdsOf(Recipe), false));
        (Ids(sets[orphan.Id]), sets[orphan.Id].ReadyMade).ShouldBe(((null, null), false));

        // They are kept, so names no longer matter to them.
        RenameEverything();
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });
        using var later = (await ConnectedServer(readyMade: ReadyMadeRecipe, connect: false)).SignedIn(subject);
        (await EnsureReadyMade(later)).Id.ShouldBe(readyMade.Id);
        sets = (await ListSets(later)).ToDictionary(set => set.Id);
        Ids(sets[own.Id]).ShouldBe(IdsOf(Recipe));
        Reason(sets[own.Id], "valid").ShouldBe(MyCertificate.Renewals.Changed);
        Ids(sets[orphan.Id]).ShouldBe((null, null));
        _sigyll.Runs.ShouldBe(3);
    }

    [Fact]
    public async Task ASetKeptBeforeThereWereIdsWaitsForASigyllThatGivesThem()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var made = await EnsureReadyMade(person);
        await KeptBeforeIds(made);
        _sigyll.GivesIds = false;
        ForgetTheRecipes();

        Ids(await OnlySet(person)).ShouldBe((null, null));

        _sigyll.GivesIds = true;
        ForgetTheRecipes();
        var set = await OnlySet(person);
        (Ids(set), set.ReadyMade).ShouldBe((IdsOf(ReadyMadeRecipe), true));
    }

    [Fact]
    public async Task SpacesAroundTheIdsInTheSettingsDoNotMatter()
    {
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = (await ConnectedServer()).WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AccountCertificates:ReadyMade:TrustDomainId", $" {ReadyMadeKey.TrustDomainId} ");
            builder.UseSetting("AccountCertificates:ReadyMade:RecipeId", $"{ReadyMadeKey.RecipeId} ");
        });
        _factories.Add(server);
        using var person = server.SignedIn(Person());

        var made = await EnsureReadyMade(person);

        made.ReadyMade.ShouldBeTrue();
        (await EnsureReadyMade(person)).Id.ShouldBe(made.Id);
    }

    [Fact]
    public async Task OnlySetsOfTheReadyMadeRecipeAreLeftOutOfHowManyAPersonHas()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GrantRecipe(Domain, ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        var subject = Person();
        using var person = server.SignedIn(subject);
        await EnsureReadyMade(person);
        await MakeSet(person, "With ids");
        await KeptBeforeIds(await MakeSet(person, "Kept before ids"));
        var store = new CertificateSetStore(fixture.Database);

        Task<int> Live(RecipeKey? except) => store.CountLiveAsync(TestSignIn.Issuer, subject, _sigyll.Clock.Now, except);

        (await Live(ReadyMadeKey)).ShouldBe(2);
        (await Live(null)).ShouldBe(3);
        // Half of the pair is not the pair.
        (await Live(ReadyMadeKey with { TrustDomainId = FakeSigyll.TrustDomainId(RenamedDomain) })).ShouldBe(3);
        (await Live(ReadyMadeKey with { RecipeId = FakeSigyll.RecipeId("another") })).ShouldBe(3);
    }
}
