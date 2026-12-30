#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.Json;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// Adding to a set what its recipe makes and the set has no certificate of: what is offered, that only that is
/// made and the rest of the set stays as it is, and that a run that cannot be kept whole leaves nothing behind.
/// </summary>
public partial class AccountCertificateTests
{
    private const string NothingNew = "The recipe makes nothing that this set does not have.";

    private static Task<HttpResponseMessage> AskToAddNew(HttpClient person, Guid set) => person.PostAsync($"{Sets}/{set}/add-new", null);

    private static async Task<MyCertificateSet> AddNew(HttpClient person, MyCertificateSet set)
    {
        var response = await AskToAddNew(person, set.Id);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<MyCertificateSet>(body, Web)!;
    }

    /// <summary>Asks for what must be refused as things stand, and returns the sentence the person gets.</summary>
    private static async Task<string> RefusedToAddNew(HttpClient person, MyCertificateSet set, HttpStatusCode status = HttpStatusCode.Conflict)
    {
        var response = await AskToAddNew(person, set.Id);
        var said = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(status, said);

        return said;
    }

    /// <summary>Staff add entries to the recipe, and the server reads the recipes again.</summary>
    private void Gains(FakeRecipe recipe, params FakeRecipeEntry[] added)
    {
        _sigyll.AddToRecipe(recipe, added);
        ForgetTheRecipes();
    }

    private static IEnumerable<string> NewIn(MyCertificateSet set) => set.NewEntries.Select(entry => entry.Label);

    private static string IdOf(FakeRecipe recipe, string label) => recipe.Entries.Single(entry => entry.Label == label).Id;

    private static Dictionary<string, string?> EntryIdsOf(FakeRecipe recipe) => recipe.Entries.ToDictionary(entry => entry.Label, entry => (string?)entry.Id);

    /// <summary>The entry each certificate of the set was made from, by its label, as the database has it.</summary>
    private async Task<Dictionary<string, string?>> EntryIdsKept(MyCertificateSet set)
    {
        await using var command = fixture.Database.Source.CreateCommand("SELECT entry_label, entry_id FROM udaped.account_certificate WHERE set_id = $1");
        command.Parameters.AddWithValue(set.Id);
        await using var reader = await command.ExecuteReaderAsync();
        var kept = new Dictionary<string, string?>();

        while (await reader.ReadAsync())
        {
            kept.Add(reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetString(1));
        }

        return kept;
    }

    private IEnumerable<string?> EntryIdsAsked() =>
        _sigyll.LastRun.ShouldNotBeNull().GetProperty("entryIds").EnumerateArray().Select(id => id.GetString());

    private static IEnumerable<(Guid, string, string)> Identities(IEnumerable<MyCertificate> certificates) =>
        certificates.Select(certificate => (certificate.Id, certificate.SerialNumber, certificate.State));

    /// <summary>The person has the set as it was, and no key but those of its certificates is left usable.</summary>
    private async Task ShouldHaveOnly(HttpClient person, MyCertificateSet before)
    {
        Identities((await OnlySet(person)).Certificates).ShouldBe(Identities(before.Certificates));
        (await Rows()).ShouldBe(before.Certificates.Count);
        _certificateKeys.Stored.Keys.Except(_certificateKeys.Destroyed).Count().ShouldBe(before.Certificates.Count);
    }

    /// <summary>Takes a certificate out of its set, revoked first when it is still good.</summary>
    private static async Task Remove(HttpClient person, MyCertificate certificate)
    {
        if (!certificate.Deletable)
        {
            (await person.PostAsync($"{Mine}/{certificate.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        }

        (await person.DeleteAsync($"{Mine}/{certificate.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task EveryCertificateOfASetRemembersTheEntryItWasMadeFrom()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var set = await MakeSet(person);

        // A whole set is asked for as before: nothing is said of entries.
        _sigyll.LastRun.ShouldNotBeNull().TryGetProperty("entryIds", out _).ShouldBeFalse();
        set.Certificates.ToDictionary(certificate => certificate.Label, certificate => certificate.EntryId).ShouldBe(EntryIdsOf(recipe), ignoreOrder: true);
        (await EntryIdsKept(set)).ShouldBe(EntryIdsOf(recipe), ignoreOrder: true);
        (await OnlySet(person)).NewEntries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatARecipeGainedIsOfferedAndAddedToTheSetAndTheRestStaysAsItWas(bool readyMade)
    {
        var recipe = _sigyll.GrantRecipe(Domain, readyMade ? ReadyMadeRecipe : Recipe);
        var server = await ConnectedServer(readyMade: readyMade ? ReadyMadeRecipe : null);
        using var person = server.SignedIn(Person());
        var set = readyMade
            ? await EnsureReadyMade(person)
            : await MakeSet(person, "My test set", new CertificateName("uri", MyName), new CertificateName("dns", "client.example"));
        var names = Entry(set, "valid").SubjectAltNames;
        var setsKey = _sigyll.LastIdempotencyKey;

        Gains(recipe, new("second"), new("expired-too", FakeRecipeEntry.Expired));

        // Said wherever the set is shown, with what the person is to know of each.
        var shown = await OnlySet(person);
        NewIn(shown).ShouldBe(["second", "expired-too"]);
        shown.NewEntries.Select(entry => (entry.ExpectedToWork, entry.FaultCode, entry.KeyAlgorithm))
            .ShouldBe([(true, null, "ECDSA-P384"), (false, FakeRecipeEntry.Expired, "ECDSA-P384")]);

        if (readyMade)
        {
            NewIn((await ReadyMadeNow(person)).Set.ShouldNotBeNull()).ShouldBe(["second", "expired-too"]);
        }

        var after = await AddNew(person, set);

        // Sigyll was asked for the two alone, with the names of the set, as a request of its own.
        EntryIdsAsked().ShouldBe([IdOf(recipe, "second"), IdOf(recipe, "expired-too")]);
        _sigyll.LastRun!.Value.GetProperty("subjectAltNames").EnumerateArray()
            .Select(name => new CertificateName(name.GetProperty("type").GetString()!, name.GetProperty("value").GetString()!)).ShouldBe(names);
        _sigyll.LastIdempotencyKey.ShouldNotBeNull().ShouldNotBe(setsKey);
        _sigyll.RunPasswords.Distinct().Count().ShouldBe(2);
        _sigyll.MadeByRuns.Count.ShouldBe(6);

        // The same set with two more, their names made as a whole run makes them.
        after.Id.ShouldBe(set.Id);
        Identities(after.Certificates.Where(certificate => certificate.Label is not ("second" or "expired-too"))).ShouldBe(Identities(set.Certificates));
        after.Certificates.Count.ShouldBe(6);
        var second = Entry(after, "second");
        (second.State, second.ExpectedToWork, second.SetId, second.EntryId).ShouldBe((MyCertificate.Issued, true, set.Id, IdOf(recipe, "second")));
        second.SubjectAltNames.ShouldBe(names);
        var expired = Entry(after, "expired-too");
        (expired.State, expired.FaultCode).ShouldBe((MyCertificate.Expired, FakeRecipeEntry.Expired));
        expired.SubjectAltNames.ShouldBe(names.Select(name => new CertificateName(name.Type, FakeSigyll.Renamed("expired-too", name.Type, name.Value))));

        // Kept, usable, and no longer offered.
        after.NewEntries.ShouldBeEmpty();
        var listed = await OnlySet(person);
        listed.NewEntries.ShouldBeEmpty();
        Identities(listed.Certificates).ShouldBe(Identities(after.Certificates));
        listed.Certificates.ShouldAllBe(certificate => certificate.Renewal == null);
        (await EntryIdsKept(set)).ShouldBe(EntryIdsOf(recipe), ignoreOrder: true);
        (await SetRows()).ShouldBe(1);
        _sigyll.Revoked.ShouldBeEmpty();
        _certificateKeys.Destroyed.ShouldBeEmpty();
        await ShouldHaveAndUse(person, second);
    }

    [Fact]
    public async Task ACertificateThePersonDeletedIsOfferedAgain()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        var gone = Entry(set, "expired");
        await Remove(person, gone);

        NewIn(await OnlySet(person)).ShouldBe(["expired"]);

        var after = await AddNew(person, set);

        EntryIdsAsked().ShouldBe([IdOf(recipe, "expired")]);
        after.Certificates.Select(certificate => certificate.Label).ShouldBe(["valid", "expired", "revoked", "wrong-name"]);
        Entry(after, "expired").SerialNumber.ShouldNotBe(gone.SerialNumber);
        after.NewEntries.ShouldBeEmpty();
    }

    [Fact]
    public async Task ARelabelledEntryIsNotNewAndItsCertificateIsStillFound()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);

        _sigyll.EditRecipe(recipe, "valid", entry => entry with { Label = "good", ValidityDays = 90 });
        ForgetTheRecipes();

        var shown = await OnlySet(person);
        shown.NewEntries.ShouldBeEmpty();
        // Compared with the entry under its new label, or there would be nothing to say.
        var valid = Entry(shown, "valid");
        valid.Renewal.ShouldBe(MyCertificate.Renewals.Changed);
        valid.RenewalChanges.ShouldBe(["valid for 90 days (yours: 365)"]);
        (await RefusedToAddNew(person, set, HttpStatusCode.BadRequest)).ShouldContain(NothingNew);
    }

    [Theory]
    // Adding matches by label itself, so the set need not have been listed first.
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACertificateFromBeforeEntryIdsIsMatchedByLabelOnceAndKeepsTheId(bool addsBeforeListing)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.GivesEntryIds = false;
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        set.Certificates.ShouldAllBe(certificate => certificate.EntryId == null);
        (await EntryIdsKept(set)).Values.ShouldAllBe(id => id == null);

        _sigyll.GivesEntryIds = true;
        Gains(recipe, new FakeRecipeEntry("second"));

        List<string> stillNew = addsBeforeListing ? [] : ["second"];

        if (addsBeforeListing)
        {
            var after = await AddNew(person, set);
            EntryIdsAsked().ShouldBe([IdOf(recipe, "second")]);
            after.Certificates.Count.ShouldBe(5);
        }

        NewIn(await OnlySet(person)).ShouldBe(stillNew);
        (await EntryIdsKept(set)).ShouldBe(EntryIdsOf(recipe).Where(entry => !stillNew.Contains(entry.Key)), ignoreOrder: true);

        // From then on the label does not matter.
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { Label = "good" });
        ForgetTheRecipes();
        var shown = await OnlySet(person);
        NewIn(shown).ShouldBe(stillNew);
        Reason(shown, "valid").ShouldBe(MyCertificate.Renewals.Changed);
    }

    [Fact]
    public async Task TheRenewalOfACertificateFromBeforeEntryIdsBringsTheId()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        // Sigyll knew the entry; a UdapEd from before ids kept the certificate without it.
        await using var forget = fixture.Database.Source.CreateCommand("UPDATE udaped.account_certificate SET entry_id = NULL");
        await forget.ExecuteNonQueryAsync();
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { Label = "good" });

        await Renew(person, Entry(set, "valid"));

        (await EntryIdsKept(set))["valid"].ShouldBe(IdOf(recipe, "good"));
        (await OnlySet(person)).NewEntries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(SigyllAge.OldAuthority)]
    [InlineData(SigyllAge.OldPortal)]
    public async Task ASigyllThatGivesNoEntryIdsHasNothingNewToOffer(SigyllAge age)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.Age = age;
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new FakeRecipeEntry("second"));

        (await OnlySet(person)).NewEntries.ShouldBeEmpty();
        // It would make the whole recipe again, or refuse; it is not asked.
        (await RefusedToAddNew(person, set, HttpStatusCode.BadRequest)).ShouldContain(NothingNew);
        _sigyll.Runs.ShouldBe(1);
    }

    [Theory]
    [InlineData(null)]
    // One Sigyll could not make is told as that, and is not new.
    [InlineData("expired")]
    public async Task ASetThatLacksNothingNewHasNothingToAdd(string? failed)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.FailingEntries.UnionWith(failed == null ? [] : [failed]);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        set.Failed.Select(entry => entry.Label).ShouldBe(_sigyll.FailingEntries);
        _sigyll.FailingEntries.Clear();
        ForgetTheRecipes();

        (await OnlySet(person)).NewEntries.ShouldBeEmpty();
        (await RefusedToAddNew(person, set, HttpStatusCode.BadRequest)).ShouldContain(NothingNew);

        _sigyll.Runs.ShouldBe(1);
        await ShouldHaveOnly(person, set);
    }

    [Fact]
    public async Task OnlyItsOwnerAddsToASet()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var another = server.SignedIn(Person());
        using var visitor = server.Visitor();
        var set = await MakeSet(person);
        Gains(recipe, new FakeRecipeEntry("second"));

        (await AskToAddNew(person, Guid.NewGuid())).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await AskToAddNew(another, set.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await AskToAddNew(visitor, set.Id)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        _sigyll.Runs.ShouldBe(1);
        await ShouldHaveOnly(person, set);
    }

    /// <summary>
    /// A set keeps the names it was asked for with, so it needs none of its certificates to know them. A set
    /// from before the names were kept reads them from a certificate meant to work, as long as it has one.
    /// </summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task TheNamesAreTheOnesTheSetWasAskedForWith(bool namesKept, bool deleted)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        var valid = Entry(set, "valid");
        (await person.PostAsync($"{Mine}/{valid.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        Gains(recipe, new FakeRecipeEntry("second"));

        if (!namesKept)
        {
            await using var forget = fixture.Database.Source.CreateCommand("UPDATE udaped.account_certificate_set SET subject_alt_names = NULL");
            await forget.ExecuteNonQueryAsync();
        }

        if (deleted)
        {
            (await person.DeleteAsync($"{Mine}/{valid.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        }

        if (namesKept || !deleted)
        {
            // One that no longer works still says what the names are, for a set that did not keep them.
            Entry(await AddNew(person, set), "second").SubjectAltName.ShouldBe(MyName);
            return;
        }

        var before = await OnlySet(person);

        (await RefusedToAddNew(person, set)).ShouldContain("The set has no certificate that is meant to work left");

        _sigyll.Runs.ShouldBe(1);
        await ShouldHaveOnly(person, before);
    }

    [Fact]
    public async Task ACertificateMendedSinceDoesNotGiveItsChangedNamesToANewOne()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new FakeRecipeEntry("mended", FakeRecipeEntry.Expired));
        var faulted = Entry(await AddNew(person, set), "mended");
        _sigyll.EditRecipe(recipe, "mended", entry => entry with { Fault = null });
        (await Renew(person, faulted)).ExpectedToWork.ShouldBeTrue();
        Gains(recipe, new FakeRecipeEntry("second"));

        var after = await AddNew(person, set);

        Entry(after, "second").SubjectAltName.ShouldBe(MyName);
    }

    [Theory]
    [InlineData(400, "recipe-failed", "could not make any certificate of the set")]
    [InlineData(400, "issuance-refused", "Sigyll refused while making the set")]
    [InlineData(403, "name-not-allowed", "does not take one of the names")]
    [InlineData(429, "rate-limited", "not taking more requests from UdapEd for now")]
    public async Task WhenSigyllRefusesTheSetStaysAsItWasAndThePersonIsToldWhy(int status, string code, string sentence)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new FakeRecipeEntry("second"));
        RunsAnswer(() => _sigyll.Problem(status, code, "Sigyll's title for it.", "Sigyll's own reason.", status == 429 ? 120 : null));

        var said = await RefusedToAddNew(person, set);

        said.ShouldContain(sentence);
        said.ShouldContain("Sigyll's own reason.");
        _sigyll.Revoked.ShouldBeEmpty();
        await ShouldHaveOnly(person, set);
        // It can be asked for again.
        NewIn(await OnlySet(person)).ShouldBe(["second"]);
    }

    [Theory]
    [InlineData("missing", "holds no file for it")]
    [InlineData("vault", "could not store its keys")]
    // A Sigyll from before entry ids answers the run, after a newer one gave the ids.
    [InlineData("all of it", "Sigyll made certificates that were not asked for.")]
    public async Task WhatCannotBeKeptWholeIsTakenBackWhole(string what, string sentence)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new("second"), new("third"));

        switch (what)
        {
            case "missing": _sigyll.ChangeFile = (label, file) => label == "third" ? null : file; break;
            case "vault": _certificateKeys.TakesOnly = 1; break;
            default:
                RunsAnswer(() =>
                {
                    _sigyll.GivesEntryIds = false;
                    return null;
                });
                break;
        }

        var said = await RefusedToAddNew(person, set);

        said.ShouldContain("Sigyll made the certificates, and UdapEd could not keep them.");
        said.ShouldContain(sentence);
        said.ShouldContain("nothing is left over");

        // All the run issued is revoked, but for what Sigyll revoked itself; nothing of the set is touched.
        var made = _sigyll.MadeByRuns.Skip(4).ToList();
        made.Count.ShouldBe(what == "all of it" ? 6 : 2);
        made.ShouldAllBe(serial => (string)_sigyll.Remembered(serial)["status"]! == "revoked");
        _sigyll.Revoked.ShouldBeSubsetOf(made);
        _sigyll.Revoked.Count.ShouldBe(what == "all of it" ? 5 : 2);
        await ShouldHaveOnly(person, set);
    }

    [Fact]
    public async Task OneSigyllCouldNotMakeIsStillOfferedAndTheOthersAreKept()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new("second"), new("third"));
        _sigyll.FailingEntries.Add("third");

        var after = await AddNew(person, set);

        after.Certificates.Count.ShouldBe(5);
        Entry(after, "second").State.ShouldBe(MyCertificate.Issued);
        NewIn(after).ShouldBe(["third"]);
        _sigyll.FailingEntries.Clear();
        (await AddNew(person, set)).Certificates.Count.ShouldBe(6);
        EntryIdsAsked().ShouldBe([IdOf(recipe, "third")]);
    }

    [Fact]
    public async Task ASetWhoseRecipeIsNoLongerGrantedGainsNothing()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        Gains(recipe, new FakeRecipeEntry("second"));
        _sigyll.Recipes.Clear();

        (await OnlySet(person)).NewEntries.ShouldBeEmpty();
        (await RefusedToAddNew(person, set)).ShouldContain("no longer offers this set's recipe");

        _sigyll.Runs.ShouldBe(1);
        await ShouldHaveOnly(person, set);
    }

    [Fact]
    public async Task OfTwoRequestsAtOnceOnlyOneAddsToTheSet()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        var subject = Person();
        using var laptop = server.SignedIn(subject);
        using var phone = server.SignedIn(subject);
        var set = await MakeSet(laptop);
        Gains(recipe, new FakeRecipeEntry("second"));
        LetTwoMeet("/recipes/run", TimeSpan.FromSeconds(3));

        await Task.WhenAll(AskToAddNew(laptop, set.Id), AskToAddNew(phone, set.Id));

        (await OnlySet(laptop)).Certificates.Select(certificate => certificate.Label).ShouldBe(["second", "valid", "expired", "revoked", "wrong-name"]);
    }
}
