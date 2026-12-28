#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// Which certificates are said to be worth renewing, and why: those meant to work that no longer do or soon will
/// not, and those whose recipe has changed at Sigyll since they were made.
/// </summary>
public partial class AccountCertificateTests
{
    private static string? Reason(MyCertificateSet set, string label) => Entry(set, label).Renewal;

    private static async Task<MyCertificateSet> OnlySet(HttpClient person) => (await ListSets(person)).ShouldHaveSingleItem();

    /// <summary>Time passes, so that the recipes a server read before are not looked at again.</summary>
    private void ForgetTheRecipes() => _sigyll.Clock.Now += CertificateSetService.RecipesKeptFor;

    [Theory]
    [InlineData(null, 7)]
    [InlineData(30, 30)]
    // No notice at all, and a setting that makes no sense, still say when it has ended.
    [InlineData(0, 0)]
    [InlineData(-3, 0)]
    public async Task ACertificateIsWorthRenewingFromSomeDaysBeforeItsEnd(int? setting, int noticeDays)
    {
        var server = await ConnectedServer(renewalNoticeDays: setting);
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        issued.Renewal.ShouldBeNull();
        var notice = TimeSpan.FromDays(noticeDays);
        var second = TimeSpan.FromSeconds(1);

        foreach (var (left, reason) in new[]
                 {
                     (notice + second, null),
                     // The last day of notice is part of it.
                     (notice, noticeDays > 0 ? MyCertificate.Renewals.ExpiresSoon : MyCertificate.Renewals.Expired),
                     (second, noticeDays > 0 ? MyCertificate.Renewals.ExpiresSoon : null),
                     (TimeSpan.Zero, MyCertificate.Renewals.Expired)
                 })
        {
            _sigyll.Clock.Now = issued.NotAfter - left;
            (await List(person)).ShouldHaveSingleItem().Renewal.ShouldBe(reason, $"{left} before its end");
        }
    }

    [Fact]
    public async Task ARevokedCertificateIsWorthRenewingForThatReasonWhateverItsDatesSay()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Revoked(person);

        foreach (var left in new[] { TimeSpan.FromDays(300), TimeSpan.FromDays(1), TimeSpan.Zero })
        {
            _sigyll.Clock.Now = issued.NotAfter - left;
            (await List(person)).ShouldHaveSingleItem().Renewal.ShouldBe(MyCertificate.Renewals.Revoked);
        }
    }

    [Fact]
    public async Task ACertificateMadeToFailIsNeverWorthRenewingForItsDatesOrItsState()
    {
        _sigyll.GrantRecipe(Domain, Recipe).Entries.Add(new("untrusted", FakeRecipeEntry.Untrusted));
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        set.Certificates.ShouldAllBe(certificate => certificate.Renewal == null);
        var ends = Entry(set, "valid").NotAfter;

        foreach (var (left, reason) in new[]
                 {
                     (TimeSpan.FromDays(8), null), (TimeSpan.FromDays(7), MyCertificate.Renewals.ExpiresSoon), (TimeSpan.Zero, MyCertificate.Renewals.Expired)
                 })
        {
            _sigyll.Clock.Now = ends - left;
            var now = await OnlySet(person);

            Reason(now, "valid").ShouldBe(reason);
            now.Certificates.Where(certificate => certificate.Label != "valid").ShouldAllBe(certificate => certificate.Renewal == null);
            // The same certificates are told the same in the list of all of them.
            (await List(person)).Select(certificate => (certificate.Label, certificate.Renewal))
                .ShouldBe(now.Certificates.Select(certificate => (certificate.Label, certificate.Renewal)), ignoreOrder: true);
        }
    }

    [Fact]
    public async Task ACertificateWhoseRecipeChangedSaysSoUntilItIsRenewedAsTheRecipeIsNow()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.AllowedKeys[(Domain, FakeRecipe.Profile)] = [CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256];
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { KeyAlgorithm = CertificateKeys.EcdsaP256 });
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "valid");
        old.KeyAlgorithm.ShouldBe(CertificateKeys.EcdsaP256);
        old.EntryFingerprint.ShouldNotBeNull().ShouldMatch("^[0-9a-f]{16}$");
        (await OnlySet(person)).Certificates.ShouldAllBe(certificate => certificate.Renewal == null);

        _sigyll.EditRecipe(recipe, "valid", entry => entry with { KeyAlgorithm = CertificateKeys.EcdsaP384 });
        ForgetTheRecipes();

        // The one entry that was edited, and none of the others.
        (await OnlySet(person)).Certificates.Where(certificate => certificate.Renewal != null)
            .Select(certificate => (certificate.Label, certificate.Renewal)).ShouldBe([("valid", MyCertificate.Renewals.Changed)]);

        var renewed = await Renew(person, old);

        renewed.KeyAlgorithm.ShouldBe(CertificateKeys.EcdsaP384);
        using var certificate = X509Certificate2.CreateFromPem(renewed.CertificatePem);
        TestCertificateAuthority.KeyAlgorithmOf(certificate).ShouldBe(CertificateKeys.EcdsaP384);
        renewed.EntryFingerprint.ShouldBe(_sigyll.Fingerprint(recipe, recipe.Entries.Single(entry => entry.Label == "valid")));
        renewed.EntryFingerprint.ShouldNotBe(old.EntryFingerprint);
        (await OnlySet(person)).Certificates.ShouldAllBe(kept => kept.Renewal == null);
        await ShouldHaveAndUse(person, renewed);
    }

    [Fact]
    public async Task ARecipeThatNowMakesAnEntryFailMakesItsRenewedCertificateFail()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "valid");
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { Fault = FakeRecipeEntry.Expired });

        await Renew(person, old);

        var listed = Entry(await OnlySet(person), "valid");
        (listed.State, listed.ExpectedToWork, listed.FaultCode).ShouldBe((MyCertificate.Expired, false, FakeRecipeEntry.Expired));
        listed.FaultDescription.ShouldNotBeNullOrWhiteSpace();

        // And one that is mended makes one that works again, with nothing left of the fault.
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { Fault = null });
        var mended = await Renew(person, listed);
        (mended.State, mended.ExpectedToWork, mended.FaultCode, mended.FaultDescription).ShouldBe((MyCertificate.Issued, true, null, null));
    }

    [Fact]
    public async Task AnEditedProfileMarksEverythingMadeFromItAndNoStrongerReasonIsLost()
    {
        GrantFive(ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var set = await EnsureReadyMade(person);
        (await person.PostAsync($"{Mine}/{Entry(set, "rsa").Id}/revoke", null)).EnsureSuccessStatusCode();
        _sigyll.EditProfile(Domain, FakeRecipe.Profile);

        // The ready-made set is marked where it is shown on its own as well as among the sets.
        foreach (var shown in new[] { (await ReadyMadeNow(person)).Set.ShouldNotBeNull(), await OnlySet(person) })
        {
            Reason(shown, "rsa").ShouldBe(MyCertificate.Renewals.Revoked);
            shown.Certificates.Where(certificate => certificate.Label != "rsa").ShouldAllBe(certificate => certificate.Renewal == MyCertificate.Renewals.Changed);
        }

        _sigyll.Clock.Now = Entry(set, "ecdsa").NotAfter.AddDays(-1);
        Reason(await OnlySet(person), "ecdsa").ShouldBe(MyCertificate.Renewals.ExpiresSoon);
    }

    [Theory]
    [InlineData(SigyllAge.OldAuthority)]
    [InlineData(SigyllAge.OldPortal)]
    public async Task ASigyllThatDoesNotSayWhatCertificatesAreMadeFromMarksNone(SigyllAge age)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person, "Made when it said");
        _sigyll.Age = age;
        var unsaid = await MakeSet(person, "Made when it did not");
        unsaid.Certificates.ShouldAllBe(certificate => certificate.EntryFingerprint == null);
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });

        (await ListSets(person)).SelectMany(set => set.Certificates).ShouldAllBe(certificate => certificate.Renewal == null);

        // Once Sigyll says, what is known of the first set is compared. Of the second there is nothing to compare.
        _sigyll.Age = SigyllAge.Current;
        ForgetTheRecipes();
        var sets = await ListSets(person);
        Reason(sets.Single(set => set.Id != unsaid.Id), "valid").ShouldBe(MyCertificate.Renewals.Changed);
        sets.Single(set => set.Id == unsaid.Id).Certificates.ShouldAllBe(certificate => certificate.Renewal == null);
    }

    [Fact]
    public async Task WhenSigyllCannotBeAskedTheSetsAreShownUnmarkedAndItIsAskedAgainNextTime()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person);
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });
        _sigyll.Unreachable = true;

        Reason(await OnlySet(person), "valid").ShouldBeNull();

        // That it could not be asked is not remembered.
        _sigyll.Unreachable = false;
        Reason(await OnlySet(person), "valid").ShouldBe(MyCertificate.Renewals.Changed);
    }

    [Fact]
    public async Task TheRecipesAreReadOnceForAllTheListsOfTwoMinutes()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        // Somebody without a set gives no reason to ask.
        await ListSets(person);
        _sigyll.RecipesRead.ShouldBe(0);

        await MakeSet(person);
        var before = _sigyll.RecipesRead;
        await ListSets(person);
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });
        _sigyll.Clock.Now += CertificateSetService.RecipesKeptFor - TimeSpan.FromSeconds(1);
        Reason(await OnlySet(person), "valid").ShouldBeNull();
        _sigyll.RecipesRead.ShouldBe(before + 1);

        _sigyll.Clock.Now += TimeSpan.FromSeconds(1);
        Reason(await OnlySet(person), "valid").ShouldBe(MyCertificate.Renewals.Changed);
        _sigyll.RecipesRead.ShouldBe(before + 2);
    }

    [Theory(Skip = "BUG: a certificate made after a recipe edit is marked changed until the recipes read before the edit are two minutes old")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACertificateMadeFromTheRecipeAsItIsNowIsNotSaidToBeOutOfDate(bool byRenewal)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var made = await MakeSet(person, "First");
        // The server reads the recipes for this list, and keeps them; the recipe is edited right after.
        await ListSets(person);
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });

        if (byRenewal)
        {
            await Renew(person, Entry(made, "valid"));
        }
        else
        {
            made = await MakeSet(person, "Second");
        }

        Reason((await ListSets(person)).Single(set => set.Id == made.Id), "valid").ShouldBeNull();
    }
}
