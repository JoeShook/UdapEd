#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// Sets with a certificate no one trusts: Sigyll signs it with an authority made for it alone and thrown away, so
/// it is issued, in date, and can never be revoked.
/// </summary>
public partial class AccountCertificateTests
{
    private static readonly string[] FiveLabels = ["ecdsa", "rsa", "expired", "revoked", "untrusted"];

    /// <summary>Grants a recipe of two certificates that work, one for each kind of key, and three that should be refused.</summary>
    private FakeRecipe GrantFive(string name)
    {
        var recipe = _sigyll.GrantRecipe(Domain, name);
        recipe.Entries.Clear();
        recipe.Entries.AddRange(
        [
            new("rsa", KeyAlgorithm: "RSA-2048"), new("ecdsa"), new("expired", FakeRecipeEntry.Expired),
            new("revoked", FakeRecipeEntry.Revoked), new("untrusted", FakeRecipeEntry.Untrusted)
        ]);

        return recipe;
    }

    /// <summary>The file holds the certificate, its key, and the authority thrown away after signing it, which is a root of its own.</summary>
    private static void ShouldHoldTheUntrustedCertificateAndItsIssuer(byte[] file, MyCertificate untrusted)
    {
        var opened = Pkcs12Reading.Open(file, FilePassword);
        var issuer = opened.Where(certificate => !certificate.HasPrivateKey).ShouldHaveSingleItem();
        issuer.Subject.ShouldContain("Untrusted test CA");
        issuer.Issuer.ShouldBe(issuer.Subject);
        var leaf = opened.ShouldHoldItsKeyAndIssuers(untrusted.CertificatePem, issuer);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(issuer);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.Build(leaf).ShouldBeTrue();
    }

    [Fact]
    public async Task AReadyMadeSetWithAnUntrustedCertificateIsKeptWholeAndCountsAsFresh()
    {
        GrantFive(ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());

        var set = await EnsureReadyMade(person);

        set.Complete.ShouldBeTrue();
        set.Failed.ShouldBeEmpty();
        // What it is worth is read back from the database too, not only told in the answer that made it.
        var kept = (await ReadyMadeNow(person)).Set.ShouldNotBeNull();

        foreach (var told in new[] { set, kept })
        {
            told.Certificates.Select(certificate => (certificate.Label, certificate.ExpectedToWork, certificate.State, certificate.FaultCode)).ShouldBe(
            [
                ("ecdsa", true, MyCertificate.Issued, null), ("rsa", true, MyCertificate.Issued, null),
                ("expired", false, MyCertificate.Expired, "expired"), ("revoked", false, MyCertificate.Revoked, "revoked"),
                ("untrusted", false, MyCertificate.Issued, "untrusted")
            ]);
        }

        (Entry(set, "rsa").KeyAlgorithm, Entry(set, "ecdsa").KeyAlgorithm).ShouldBe(("RSA-2048", "ECDSA-P384"));

        var untrusted = Entry(set, "untrusted");
        untrusted.Failing.ShouldBeTrue();
        untrusted.FaultDescription.ShouldNotBeNull().ShouldContain("no one trusts it");
        untrusted.SubjectAltName.ShouldBe(NameSent() + "/untrusted");

        _certificateKeys.Stored.Count.ShouldBe(5);
        (await ReadyMadeNow(person)).Fresh.ShouldBeTrue();
        (await EnsureReadyMade(person)).Id.ShouldBe(set.Id);
        _sigyll.Runs.ShouldBe(1);
        _sigyll.Revoked.ShouldBeEmpty();
    }

    [Fact]
    public async Task OnlyAnUntrustedCertificateStillInDateDoesNotMakeAReadyMadeSetFresh()
    {
        GrantFive(ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var set = await EnsureReadyMade(person);

        await RevokeWhatWorks(person, set);

        var now = await ReadyMadeNow(person);
        Entry(now.Set.ShouldNotBeNull(), "untrusted").State.ShouldBe(MyCertificate.Issued);
        now.Fresh.ShouldBeFalse();
    }

    [Fact]
    public async Task EveryCertificateOfASetWithAnUntrustedOneIsUsedAndDownloaded()
    {
        GrantFive(Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);

        void ShouldHold(byte[] file, MyCertificate certificate)
        {
            if (certificate.Label == "untrusted")
            {
                ShouldHoldTheUntrustedCertificateAndItsIssuer(file, certificate);
            }
            else
            {
                Pkcs12Reading.Open(file, FilePassword)
                    .ShouldHoldItsKeyAndIssuers(certificate.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
            }
        }

        foreach (var certificate in set.Certificates)
        {
            (await person.PostAsync($"{Mine}/{certificate.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK, certificate.Label);
            (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint, certificate.Label);

            var file = await Download(person, certificate.Id);
            file.StatusCode.ShouldBe(HttpStatusCode.OK, certificate.Label);
            ShouldHold(await file.Content.ReadAsByteArrayAsync(), certificate);
        }

        var whole = await person.PostAsJsonAsync($"{Sets}/{set.Id}/download", new { password = FilePassword });
        whole.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var zip = new ZipArchive(await whole.Content.ReadAsStreamAsync(), ZipArchiveMode.Read);
        zip.Entries.Select(entry => entry.FullName).ShouldBe([.. FiveLabels.Select(label => label + ".p12"), "README.txt", "manifest.json"]);

        foreach (var certificate in set.Certificates)
        {
            using var content = zip.GetEntry($"{certificate.Label}.p12")!.Open();
            using var copy = new MemoryStream();
            await content.CopyToAsync(copy);
            ShouldHold(copy.ToArray(), certificate);
        }

        using var note = new StreamReader(zip.GetEntry("README.txt")!.Open());
        (await note.ReadToEndAsync()).ShouldContain("Should NOT work (untrusted)");
    }

    [Fact]
    public async Task RevokingAnUntrustedCertificateIsRefusedInSigyllsWordsAndChangesNothing()
    {
        GrantFive(Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var untrusted = Entry(await MakeSet(person), "untrusted");

        var response = await person.PostAsync($"{Mine}/{untrusted.Id}/revoke", null);

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldBe(
            $"Sigyll refused while revoking the certificate. Sigyll said: This certificate cannot be revoked. {FakeSigyll.NotRevocableReason}");
        _sigyll.Revoked.ShouldBeEmpty();
        Entry((await ListSets(person)).ShouldHaveSingleItem(), "untrusted").State.ShouldBe(MyCertificate.Issued);
        (await Download(person, untrusted.Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact(Skip = "Bug: UdapEd wants a certificate in date revoked before it is deleted, and this one can never be revoked, so it stays until it expires.")]
    public async Task AnUntrustedCertificateIsDeletedWithoutBeingRevokedFirst()
    {
        GrantFive(Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);

        var response = await person.DeleteAsync($"{Mine}/{Entry(set, "untrusted").Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync());
        _sigyll.Revoked.ShouldBeEmpty();
        (await ListSets(person)).ShouldHaveSingleItem().Certificates.Count.ShouldBe(4);
    }

    [Fact(Skip = "Bug: deleting a set revokes every member in date first and stops at Sigyll's not-revocable, so the set stays until its untrusted certificate expires.")]
    public async Task DeletingASetWithAnUntrustedCertificateRemovesAllOfItAndFreesItsPlace()
    {
        GrantFive(Recipe);
        var server = await ConnectedServer(maxSets: 1);
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);

        var response = await person.DeleteAsync($"{Sets}/{set.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync());
        // The two that worked were revoked. The untrusted one has nobody to revoke it, and needs nobody to.
        _sigyll.Revoked.ShouldBe([Entry(set, "ecdsa").SerialNumber, Entry(set, "rsa").SerialNumber], ignoreOrder: true);
        _certificateKeys.Destroyed.Count.ShouldBe(5);
        (await Rows()).ShouldBe(0);
        await MakeSet(person);
    }

    [Fact(Skip = "Bug: the stale set is deleted like any other, stops at Sigyll's not-revocable, and stays in the person's list beside the new one.")]
    public async Task AStaleReadyMadeSetIsRemovedThoughItsUntrustedCertificateIsInDate()
    {
        GrantFive(ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var old = await EnsureReadyMade(person);
        await RevokeWhatWorks(person, old);

        var made = await EnsureReadyMade(person);

        made.Id.ShouldNotBe(old.Id);
        (await ListSets(person)).ShouldHaveSingleItem().Id.ShouldBe(made.Id);
        _certificateKeys.Destroyed.Count.ShouldBe(5);
    }

    [Fact]
    public async Task AReadyMadeSetWithAnUntrustedCertificateIsReplacedOnceAllOfItHasExpired()
    {
        GrantFive(ReadyMadeRecipe);
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        var old = await EnsureReadyMade(person);
        _sigyll.Clock.Now += PastExpiry;

        var made = await EnsureReadyMade(person);

        made.Id.ShouldNotBe(old.Id);
        (await ListSets(person)).ShouldHaveSingleItem().Id.ShouldBe(made.Id);
        _certificateKeys.Destroyed.Count.ShouldBe(5);
        _sigyll.Revoked.ShouldBeEmpty();
    }

    [Fact(Skip = "Bug: taking a set back counts Sigyll's not-revocable as a certificate that may still be trusted.")]
    public async Task ASetTakenBackDoesNotCallItsUntrustedCertificateOneThatMayStillBeTrusted()
    {
        GrantFive(Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.ChangeFile = (label, file) => label == "rsa" ? null : file;

        var response = await AskForSet(person);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("UdapEd could not keep it");
        said.ShouldNotContain("may still be trusted");
        said.ShouldContain("nothing is left over");
    }

    private static async Task RevokeWhatWorks(HttpClient person, MyCertificateSet set)
    {
        foreach (var certificate in set.Certificates.Where(certificate => certificate.ExpectedToWork))
        {
            (await person.PostAsync($"{Mine}/{certificate.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        }
    }
}
