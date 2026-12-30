#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// What a certificate whose recipe has changed is said to get from a renewal: each thing the recipe's entry now
/// names that the certificate does not have, and nothing when the entry names the same as before.
/// </summary>
public partial class AccountCertificateTests
{
    /// <summary>For an entry that is edited to have no fault; null leaves the fault as it was.</summary>
    private const string NoFault = "none";

    /// <summary>A set made from the recipe, as it is listed after one entry was edited and the recipes are read again.</summary>
    private async Task<MyCertificateSet> ListedAfter(string label, Func<FakeRecipeEntry, FakeRecipeEntry> edit)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person);

        _sigyll.EditRecipe(recipe, label, edit);
        ForgetTheRecipes();

        return await OnlySet(person);
    }

    [Theory]
    [InlineData("valid", "client-b", null, null, null, "profile client-b (yours: client)")]
    [InlineData("valid", null, CertificateKeys.Rsa4096, null, null, "key RSA-4096 (yours: ECDSA-P384)")]
    [InlineData("valid", null, null, 30, null, "valid for 30 days (yours: 365)")]
    [InlineData("valid", null, null, null, FakeRecipeEntry.Expired, "fault expired (yours: none)")]
    [InlineData("expired", null, null, null, NoFault, "fault none (yours: expired)")]
    [InlineData("wrong-name", null, null, null, FakeRecipeEntry.Revoked, "fault revoked (yours: wrongName)")]
    // Several at once are always told in the same order.
    [InlineData("valid", "client-b", CertificateKeys.Rsa4096, 30, null,
        "profile client-b (yours: client)", "key RSA-4096 (yours: ECDSA-P384)", "valid for 30 days (yours: 365)")]
    // The length is left out when either the old certificate or the new one is made to fail.
    [InlineData("valid", "client-b", CertificateKeys.Rsa4096, 30, FakeRecipeEntry.Expired,
        "profile client-b (yours: client)", "key RSA-4096 (yours: ECDSA-P384)", "fault expired (yours: none)")]
    [InlineData("expired", null, null, 30, NoFault, "fault none (yours: expired)")]
    [InlineData("expired", null, null, 30, null)]
    [InlineData("wrong-name", null, null, 30, null)]
    public async Task ACertificateWhoseRecipeChangedSaysWhatANewOneWouldHave(
        string label, string? profile, string? key, int? days, string? fault, params string[] changes)
    {
        var set = await ListedAfter(label, entry => entry with
        {
            Profile = profile ?? entry.Profile,
            KeyAlgorithm = key ?? entry.KeyAlgorithm,
            ValidityDays = days ?? entry.ValidityDays,
            Fault = fault switch { null => entry.Fault, NoFault => null, _ => fault }
        });

        var changed = Entry(set, label);
        changed.Renewal.ShouldBe(MyCertificate.Renewals.Changed);
        changed.RenewalChanges.ShouldBe(changes);
        ShouldBeUpToDate(set.Certificates.Where(certificate => certificate.Label != label));
    }

    [Fact]
    public async Task AnEditedProfileLeavesNothingToSayOfWhatANewCertificateWouldHave()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person);

        _sigyll.EditProfile(Domain, FakeRecipe.Profile);
        ForgetTheRecipes();

        var certificates = (await OnlySet(person)).Certificates;
        certificates.ShouldAllBe(certificate => certificate.Renewal == MyCertificate.Renewals.Changed);
        certificates.ShouldAllBe(certificate => certificate.RenewalChanges.Count == 0);
    }

    [Fact]
    public async Task ACertificateWhoseRecipeIsTheSameWhenItIsReadAgainHasNoChanges()
    {
        // The recipe is saved again, and its version goes up, with nothing in the entry different.
        var set = await ListedAfter("valid", entry => entry);

        set.Certificates.ShouldAllBe(certificate => certificate.EntryFingerprint != null);
        ShouldBeUpToDate(set.Certificates);
    }

    private static void ShouldBeUpToDate(IEnumerable<MyCertificate> certificates) =>
        certificates.ShouldAllBe(certificate => certificate.Renewal == null && certificate.RenewalChanges.Count == 0);
}
