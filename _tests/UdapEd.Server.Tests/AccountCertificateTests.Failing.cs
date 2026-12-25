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
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// Certificates a server should refuse, expired and revoked ones, stay in the person's hands: usable and
/// downloadable to show the refusal, until the person deletes them.
/// </summary>
public partial class AccountCertificateTests
{
    private static readonly TimeSpan PastExpiry = TimeSpan.FromDays(366);

    private async Task<MyCertificate> Revoked(HttpClient person, string label = "Revoked")
    {
        var issued = await Order(person, label);
        (await person.PostAsync($"{Mine}/{issued.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        return issued;
    }

    [Fact]
    public async Task ARevokedCertificateIsStillDownloadedAndUsed()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Revoked(person);

        var response = await Download(person, revoked.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        Pkcs12Reading.Open(await response.Content.ReadAsByteArrayAsync(), FilePassword)
            .ShouldHoldItsKeyAndIssuers(revoked.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);

        var used = await person.PostAsync($"{Mine}/{revoked.Id}/use", null);

        used.StatusCode.ShouldBe(HttpStatusCode.OK);
        // The certificate itself does not say it was revoked; only the authority's list does.
        var loaded = await Loaded(person);
        loaded.Thumbprint.ShouldBe(revoked.Thumbprint);
        loaded.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        (await List(person)).ShouldHaveSingleItem().State.ShouldBe(MyCertificate.Revoked);
    }

    [Fact]
    public async Task AnExpiredCertificateIsStillDownloadedAndUsed()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person, "Expiring");
        _sigyll.Clock.Now += PastExpiry;
        (await List(person)).ShouldHaveSingleItem().State.ShouldBe(MyCertificate.Expired);

        var response = await Download(person, issued.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        Pkcs12Reading.Open(await response.Content.ReadAsByteArrayAsync(), FilePassword)
            .ShouldHoldItsKeyAndIssuers(issued.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);

        (await person.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);
    }

    [Fact]
    public async Task SomeoneElsesRevokedCertificateIsStillNotThere()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());
        using var visitor = server.CreateClient();
        var revoked = await Revoked(alice);
        var read = _certificateKeys.Reads;

        (await Download(bob, revoked.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await bob.PostAsync($"{Mine}/{revoked.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await bob.DeleteAsync($"{Mine}/{revoked.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await visitor.DeleteAsync($"{Mine}/{revoked.Id}")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await alice.DeleteAsync($"{Mine}/{Guid.NewGuid()}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        _certificateKeys.Reads.ShouldBe(read);
        _certificateKeys.Destroyed.ShouldBeEmpty();
        (await List(alice)).ShouldHaveSingleItem().Id.ShouldBe(revoked.Id);
    }

    [Fact]
    public async Task ACertificateRevokedWhenRevokingDisabledTheKeyGetsItsKeyBackWhenAskedFor()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Revoked(person);
        var reference = _certificateKeys.Stored.Keys.Single();
        // As it was left by a revoke before the key was kept.
        _certificateKeys.Disabled.Add(reference);

        var response = await Download(person, revoked.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        Pkcs12Reading.Open(await response.Content.ReadAsByteArrayAsync(), FilePassword)
            .ShouldHoldItsKeyAndIssuers(revoked.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        _certificateKeys.Disabled.ShouldBeEmpty();

        // The same on the way into a session.
        _certificateKeys.Disabled.Add(reference);
        (await person.PostAsync($"{Mine}/{revoked.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        _certificateKeys.Disabled.ShouldBeEmpty();
    }

    [Fact]
    public async Task AKeyTheVaultWillNotEnableLeavesTheCertificateWithoutItsKeyAndSaysSo()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Revoked(person);
        _certificateKeys.Disabled.Add(_certificateKeys.Stored.Keys.Single());
        _certificateKeys.RefusesToEnable = true;

        var response = await Download(person, revoked.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldContain("could not be read from the key vault");
        (await person.PostAsync($"{Mine}/{revoked.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task OnlyARevokedCertificatesKeyIsEnabledAgain()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        var reference = _certificateKeys.Stored.Keys.Single();
        // Disabled by something other than a revoke; that is not undone by asking for the key.
        _certificateKeys.Disabled.Add(reference);

        (await Download(person, issued.Id)).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        _certificateKeys.Disabled.ShouldBe([reference]);
    }

    [Fact]
    public async Task DeletingARevokedCertificateDestroysItsKeyAndTakesItOutOfTheListAndTheSession()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var kept = await Order(person, "Kept");
        var revoked = await Revoked(person);
        (await person.PostAsync($"{Mine}/{revoked.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        var revocations = _sigyll.Revoked.Count;

        var response = await person.DeleteAsync($"{Mine}/{revoked.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync());
        (await List(person)).ShouldHaveSingleItem().Id.ShouldBe(kept.Id);
        (await Rows()).ShouldBe(1);
        _certificateKeys.Destroyed.Count.ShouldBe(1);
        _certificateKeys.Disabled.ShouldBeEmpty();
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        _sigyll.Revoked.Count.ShouldBe(revocations);

        // It is gone for every purpose, and the other certificate's key is untouched.
        (await Download(person, revoked.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await person.PostAsync($"{Mine}/{revoked.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await person.DeleteAsync($"{Mine}/{revoked.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(person, kept.Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task DeletingAnotherCertificateLeavesTheSessionsCertificateAlone()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var used = await Order(person, "In use");
        var revoked = await Revoked(person);
        (await person.PostAsync($"{Mine}/{used.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await person.DeleteAsync($"{Mine}/{revoked.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await Loaded(person)).Thumbprint.ShouldBe(used.Thumbprint);
    }

    [Fact]
    public async Task AnExpiredCertificateIsDeletedWithoutAskingSigyll()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        _sigyll.Clock.Now += PastExpiry;
        var calls = _sigyll.ApiCalls;

        (await person.DeleteAsync($"{Mine}/{issued.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await List(person)).ShouldBeEmpty();
        _certificateKeys.Destroyed.Count.ShouldBe(1);
        _sigyll.Revoked.ShouldBeEmpty();
        _sigyll.ApiCalls.ShouldBe(calls);
    }

    [Fact]
    public async Task ACertificateThatIsStillGoodIsNotDeleted()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);

        var response = await person.DeleteAsync($"{Mine}/{issued.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldContain("Revoke it first");
        (await List(person)).ShouldHaveSingleItem().State.ShouldBe(MyCertificate.Issued);
        _certificateKeys.Destroyed.ShouldBeEmpty();
        (await Download(person, issued.Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AVaultThatWillNotDestroyDisablesTheKeyInsteadAndTheCertificateIsStillDeleted()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Revoked(person);
        _certificateKeys.RefusesToDestroy = true;

        (await person.DeleteAsync($"{Mine}/{revoked.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await List(person)).ShouldBeEmpty();
        _certificateKeys.Disabled.ShouldBe([_certificateKeys.Stored.Keys.Single()]);
    }

    [Fact]
    public async Task AKeyThatCanBeNeitherDestroyedNorDisabledKeepsItsCertificate()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Revoked(person);
        _certificateKeys.RefusesToDestroy = true;
        _certificateKeys.RefusesToDisable = true;

        var response = await person.DeleteAsync($"{Mine}/{revoked.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldContain("was not deleted");
        (await List(person)).ShouldHaveSingleItem().Id.ShouldBe(revoked.Id);
        (await Download(person, revoked.Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task DeletedCertificatesMakeNoRoomThatRevokingHadNotAlreadyMade()
    {
        var server = await ConnectedServer(maxPerAccount: 1);
        using var person = server.SignedIn(Person());
        var first = await Revoked(person, "First");

        // Revoked, it no longer counts; it is still in the list until it is deleted.
        var second = await Order(person, "Second");
        (await List(person)).Count.ShouldBe(2);
        (await Ask(person, "Third")).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        (await person.DeleteAsync($"{Mine}/{first.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await List(person)).ShouldHaveSingleItem().Id.ShouldBe(second.Id);
        (await Ask(person, "Third")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }
}
