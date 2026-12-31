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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>
/// What changes at Sigyll under a person's feet: the keys a profile allows, the profile itself when it is merged
/// into another, and how much UdapEd may ask for.
/// </summary>
public partial class AccountCertificateTests
{
    private const string MergedProfile = "Client (all keys)";

    /// <summary>Changes something at Sigyll after UdapEd read the profiles, just as its order arrives.</summary>
    private void JustBeforeAnOrder(Action change) => _sigyll.InFront = request =>
    {
        if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/api/v1/certificates")
        {
            change();
        }

        return null;
    };

    private static async Task<MyCertificateOffer> Offered(HttpClient person) =>
        (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles", Web))!;

    [Theory]
    [InlineData(CertificateKeys.Rsa2048)]
    [InlineData(CertificateKeys.EcdsaP256)]
    [InlineData(CertificateKeys.EcdsaP384)]
    [MlDsaInlineData(CertificateKeys.MlDsa87)]
    [MlDsaInlineData(CertificateKeys.MlDsa65)]
    [MlDsaInlineData(CertificateKeys.MlDsa44)]
    public async Task AProfileNarrowedToOneKeyIsOfferedAndOrderedWithThatKey(string only)
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [only];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await Offered(person)).Profiles.ShouldHaveSingleItem().KeyAlgorithm.ShouldBe(only);
        var issued = await Order(person);

        issued.KeyAlgorithm.ShouldBe(only);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem);
        TestCertificateAuthority.KeyAlgorithmOf(certificate).ShouldBe(only);
        _sigyll.Refusals.ShouldBeEmpty();
    }

    [Fact]
    public async Task AKeyTheProfileStoppedAllowingIsRefusedInTheAuthoritysWordsAndTheNextOrderFits()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        JustBeforeAnOrder(() => _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.Rsa2048]);

        var refused = await Ask(person);

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldBe(
            "Sigyll refused while ordering the certificate. Sigyll said: The CA did not issue the certificate. " +
            $"Certificate Profile '{Profile}' does not allow a ECDSA-P384 key. It allows: RSA-2048.");
        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.ShouldBe([_certificateKeys.Stored.Keys.Single()]);

        (await Order(person)).KeyAlgorithm.ShouldBe(CertificateKeys.Rsa2048);
    }

    [Fact]
    public async Task AnOrderRefusedAsKeyNotAllowedNamesTheKeysTheProfileAllows()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Instead = request => request.Method == HttpMethod.Post
            ? _sigyll.Problem(400, "key-not-allowed", "The profile does not allow that key.",
                $"Profile '{Profile}' allows: RSA-2048. GET /api/v1/profiles lists each profile's keyAlgorithms.")
            : null;

        var refused = await Ask(person);

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldStartWith(
            $"Sigyll refused while ordering the certificate. Sigyll said: The profile does not allow that key. Profile '{Profile}' allows: RSA-2048.");
        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.Count.ShouldBe(1);
    }

    [Fact]
    public async Task AProfileThatTakesOnlySigningRequestsIsOrderedWithAKeyItAllows()
    {
        // No key is made at Sigyll here, so keyAlgorithms is empty; what the profile allows is in allowedKeys alone.
        _sigyll.MakesKeys = false;
        _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.Rsa2048];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await Offered(person)).Profiles.ShouldHaveSingleItem().KeyAlgorithm.ShouldBe(CertificateKeys.Rsa2048);
        (await Order(person)).KeyAlgorithm.ShouldBe(CertificateKeys.Rsa2048);
    }

    [Fact]
    public async Task AProfileThatAllowsNoKeyUdapEdMakesIsNotOffered()
    {
        const string other = "Client with another key";
        _sigyll.Grants.Add((Domain, other));
        _sigyll.AllowedKeys[(Domain, other)] = [NotMadeKey];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await Offered(person)).Profiles.Select(profile => profile.Profile).ShouldBe([Profile]);
    }

    [Fact]
    public async Task AProfileThatAllowsOnlyAPostQuantumKeyIsOfferedExactlyWhereThePlatformMakesOne()
    {
        const string postQuantum = "Post-quantum client";
        _sigyll.Grants.Add((Domain, postQuantum));
        _sigyll.AllowedKeys[(Domain, postQuantum)] = [CertificateKeys.MlDsa87];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await Offered(person)).Profiles.Select(profile => profile.Profile)
            .ShouldBe(MLDsa.IsSupported ? [Profile, postQuantum] : [Profile], ignoreOrder: true);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASetThatAsksForAKeyItsProfileNoLongerAllowsIsRefusedSayingWhichAndMakesNothing(bool readyMade)
    {
        GrantFive(readyMade ? ReadyMadeRecipe : Recipe);
        _sigyll.AllowedKeys[(Domain, FakeRecipe.Profile)] = [CertificateKeys.EcdsaP384];
        var server = await ConnectedServer(readyMade: readyMade ? ReadyMadeRecipe : null);
        using var person = server.SignedIn(Person());

        var refused = readyMade ? await AskForReadyMade(person) : await AskForSet(person);

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldBe(
            "Sigyll could not make any certificate of the set, so there is nothing to keep. Sigyll said: The CA did not run the recipe. Nothing was issued. " +
            $"Recipe '{(readyMade ? ReadyMadeRecipe : Recipe)}' can't be run: 'rsa' asks for a key its profile no longer allows. " +
            $"Certificate Profile '{FakeRecipe.Profile}' does not allow a RSA-2048 key. It allows: ECDSA-P384.");
        _sigyll.Runs.ShouldBe(0);
        _certificateKeys.Stored.ShouldBeEmpty();
        (await SetRows()).ShouldBe(0);
    }

    [Fact]
    public async Task WhatWasIssuedFromAProfileGoesOnWorkingAfterTheProfileIsMerged()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var single = await Order(person);
        var set = await MakeSet(person);

        _sigyll.Merged[(Domain, MergedProfile)] = [Profile, FakeRecipe.Profile];

        // The grant was of the profile that went away; the one shown now is the one that stayed.
        (await Offered(person)).Profiles.ShouldHaveSingleItem().Profile.ShouldBe(MergedProfile);
        var next = JsonSerializer.Deserialize<MyCertificate>(
            await (await Ask(person, "After", MergedProfile)).Content.ReadAsStringAsync(), Web)!;
        next.Profile.ShouldBe(MergedProfile);

        // What is kept says the name it was issued under, and nothing that is done with it asks for the profile.
        var listed = await List(person);
        listed.Single(certificate => certificate.Id == single.Id).Profile.ShouldBe(Profile);
        listed.Where(certificate => certificate.SetId == set.Id).ShouldAllBe(certificate => certificate.Profile == FakeRecipe.Profile);

        foreach (var kept in new[] { single, Entry(set, "valid") })
        {
            (await person.PostAsync($"{Mine}/{kept.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
            (await Download(person, kept.Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
            (await person.PostAsync($"{Mine}/{kept.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
            (await person.DeleteAsync($"{Mine}/{kept.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        }

        (await person.DeleteAsync($"{Sets}/{set.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await List(person)).ShouldHaveSingleItem().Id.ShouldBe(next.Id);
    }

    [Fact]
    public async Task AnOrderFromAPageThatStillShowsAMergedProfileIsToldToChooseAgain()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Merged[(Domain, MergedProfile)] = [Profile];

        // Sigyll lists only the profile that stayed and does not say which went into it, so the old id is not one that is offered.
        var refused = await Ask(person);

        refused.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await refused.Content.ReadAsStringAsync()).ShouldContain("Choose one from the list.");
        _sigyll.LastOrder.ShouldBeNull();
        _certificateKeys.Stored.ShouldBeEmpty();
        (await Ask(person, profile: MergedProfile)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task WhenUdapEdHasReachedItsOwnLimitThePersonIsToldTheNumberAndWhenToTryAgain()
    {
        GrantFive(ReadyMadeRecipe);
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.CertificatesPerHour = 2;
        var server = await ConnectedServer(readyMade: ReadyMadeRecipe);
        using var person = server.SignedIn(Person());
        await Order(person);
        // Five certificates, and one request.
        await EnsureReadyMade(person);
        _sigyll.Clock.Now += TimeSpan.FromMinutes(20);

        foreach (var refused in new[] { await Ask(person, "One too many"), await AskForSet(person) })
        {
            refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
            (await refused.Content.ReadAsStringAsync()).ShouldBe(
                "Sigyll is not taking more requests from UdapEd for now. Try again in 40 minutes. Sigyll said: The client has reached its limit. " +
                "At most 2 requests for certificates in any hour. A run of a recipe counts as one.");
        }

        (await SetRows()).ShouldBe(1);

        // The ready-made set they have is not touched by it, and the hour passes.
        (await EnsureReadyMade(person)).Certificates.Count.ShouldBe(5);
        _sigyll.Clock.Now += TimeSpan.FromMinutes(41);
        await Order(person, "Later");
    }
}
