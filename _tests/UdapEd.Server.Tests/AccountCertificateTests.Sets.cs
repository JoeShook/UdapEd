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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A person asking for a whole set of certificates: the stand-in for Sigyll runs a recipe, makes the keys and
/// hands over real certificates as PKCS #12 files, some wrong on purpose, and the server keeps each key in the
/// vault and each certificate like one asked for on its own.
/// </summary>
public partial class AccountCertificateTests
{
    private const string Sets = "api/my-certificate-sets";
    private const string Recipe = "client-test-set";
    private const string MyName = "https://client.example/app";

    private static Task<HttpResponseMessage> AskForSet(
        HttpClient person, string name = "My test set", bool showMechanics = false, string recipe = Recipe, params CertificateName[] names) =>
        person.PostAsJsonAsync(Sets, new CertificateSetRequest
        {
            TrustDomainId = FakeSigyll.TrustDomainId(Domain), RecipeId = FakeSigyll.RecipeId(recipe), Name = name, ShowMechanics = showMechanics,
            SubjectAltNames = names.Length > 0 ? [.. names] : [new CertificateName("uri", MyName)]
        });

    private static async Task<MyCertificateSet> MakeSet(HttpClient person, string name = "My test set", params CertificateName[] names)
    {
        var response = await AskForSet(person, name, names: names);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<MyCertificateSet>(body, Web)!;
    }

    private static async Task<List<MyCertificateSet>> ListSets(HttpClient person) =>
        (await person.GetFromJsonAsync<List<MyCertificateSet>>(Sets, Web))!;

    private async Task<long> SetRows()
    {
        await using var command = fixture.Database.Source.CreateCommand("SELECT count(*) FROM udaped.account_certificate_set");

        return (long)(await command.ExecuteScalarAsync())!;
    }

    private static MyCertificate Entry(MyCertificateSet set, string label) => set.Certificates.Single(certificate => certificate.Label == label);

    /// <summary>Answers the next runs of a recipe the way <paramref name="answer"/> says (null: as usual), and everything else as usual.</summary>
    private void RunsAnswer(Func<HttpResponseMessage?> answer) => Answers("/recipes/run", answer);

    /// <summary>The same for the calls to any address that ends in <paramref name="path"/>.</summary>
    private void Answers(string path, Func<HttpResponseMessage?> answer) =>
        _sigyll.Instead = request => request.RequestUri!.AbsolutePath.EndsWith(path, StringComparison.Ordinal) ? answer() : null;

    [Fact]
    public async Task UntilSigyllGrantsARecipeThereIsNoSetToAskFor()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var offer = (await person.GetFromJsonAsync<CertificateSetOffer>($"{Sets}/kinds", Web))!;

        offer.Available.ShouldBeTrue();
        offer.Connected.ShouldBeTrue();
        offer.Problem.ShouldBeNull();
        offer.Kinds.ShouldBeEmpty();
        offer.MaxSetsPerAccount.ShouldBe(3);
        (await ListSets(person)).ShouldBeEmpty();

        // Asking all the same is refused here, and Sigyll is not asked to run anything.
        var response = await AskForSet(person);
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldContain("not offered here");
        _sigyll.LastRun.ShouldBeNull();
    }

    [Fact]
    public async Task TheOfferSaysWhatASetHoldsAndHowItsNamesAreMade()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.UriPrefixes.Add("https://client.example/");
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var kind = (await person.GetFromJsonAsync<CertificateSetOffer>($"{Sets}/kinds", Web))!.Kinds.ShouldHaveSingleItem();

        (kind.TrustDomainId, kind.TrustDomain).ShouldBe((FakeSigyll.TrustDomainId(Domain), Domain));
        (kind.RecipeId, kind.Recipe).ShouldBe((FakeSigyll.RecipeId(Recipe), Recipe));
        kind.Description.ShouldNotBeNullOrWhiteSpace();
        kind.UriPrefixes.ShouldBe(["https://client.example/"]);
        (kind.MinNames, kind.MaxNames).ShouldBe((1, 50));
        kind.NameTypes.ShouldBe(["uri", "dns", "email"]);
        kind.RequiredNameTypes.ShouldBe(["uri"]);
        kind.Entries.Select(entry => (entry.Label, entry.ExpectedToWork, entry.FaultCode))
            .ShouldBe([("valid", true, null), ("expired", false, "expired"), ("revoked", false, "revoked"), ("wrong-name", false, "wrongName")]);
        kind.Entries[0].NamePatterns.ShouldBeNull();
        var expired = kind.Entries[1];
        expired.FaultDescription.ShouldNotBeNullOrWhiteSpace();
        expired.KeyAlgorithm.ShouldBe("ECDSA-P384");
        expired.ValidityDays.ShouldBe(365);

        // The page shows the names with these patterns before asking; they give what Sigyll then makes.
        CertificateSetNames.Preview(expired.NamePatterns, new CertificateName("uri", MyName)).ShouldBe(FakeSigyll.Renamed("expired", "uri", MyName));
        CertificateSetNames.Preview(expired.NamePatterns, new CertificateName("dns", "client.example")).ShouldBe("expired.client.example");
        CertificateSetNames.Preview(expired.NamePatterns, new CertificateName("email", "me@client.example")).ShouldBe("me+expired@client.example");
    }

    [Fact]
    public async Task ASetIsMadeWithTheNamesThePersonGaveAndKeptLikeAnyOtherCertificate()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        var subject = Person();
        using var person = server.SignedIn(subject);

        var set = await MakeSet(person, "Connectathon", new CertificateName("uri", MyName), new CertificateName("dns", "client.example"));

        set.Name.ShouldBe("Connectathon");
        set.Recipe.ShouldBe(Recipe);
        set.TrustDomain.ShouldBe(Domain);
        set.Complete.ShouldBeTrue();
        set.Failed.ShouldBeEmpty();
        set.RunId.ShouldNotBeNullOrWhiteSpace();

        // The one meant to work comes first, with the names as given; the others carry names made from them.
        set.Certificates.Select(certificate => certificate.Label).ShouldBe(["valid", "expired", "revoked", "wrong-name"]);
        var valid = Entry(set, "valid");
        valid.ExpectedToWork.ShouldBeTrue();
        valid.Failing.ShouldBeFalse();
        valid.State.ShouldBe(MyCertificate.Issued);
        valid.SubjectAltName.ShouldBe(MyName);
        valid.SubjectAltNames.ShouldBe([new CertificateName("uri", MyName), new CertificateName("dns", "client.example")]);
        valid.SetId.ShouldBe(set.Id);
        valid.SetName.ShouldBe("Connectathon");

        var expired = Entry(set, "expired");
        expired.State.ShouldBe(MyCertificate.Expired);
        expired.FaultCode.ShouldBe("expired");
        expired.SubjectAltNames.ShouldBe([new CertificateName("uri", MyName + "/expired"), new CertificateName("dns", "expired.client.example")]);

        var revoked = Entry(set, "revoked");
        revoked.State.ShouldBe(MyCertificate.Revoked);
        revoked.RevokedAt.ShouldNotBeNull();

        // Good in every way but its names: issued and not expired, and still not one to pick without meaning to.
        var wrongName = Entry(set, "wrong-name");
        wrongName.State.ShouldBe(MyCertificate.Issued);
        wrongName.ExpectedToWork.ShouldBeFalse();
        wrongName.Failing.ShouldBeTrue();
        wrongName.Deletable.ShouldBeFalse();
        wrongName.FaultDescription.ShouldNotBeNullOrWhiteSpace();
        wrongName.SubjectAltName.ShouldBe(MyName + "/wrong-name");

        // What Sigyll was asked: the recipe, the names, who asks, a password of the server's own, a key for a retry.
        var run = _sigyll.LastRun.ShouldNotBeNull();
        run.GetProperty("trustDomainId").GetString().ShouldBe(FakeSigyll.TrustDomainId(Domain));
        run.GetProperty("recipeId").GetString().ShouldBe(FakeSigyll.RecipeId(Recipe));
        run.GetProperty("requester").GetString().ShouldBe($"{subject}@example.org");
        run.GetProperty("subjectAltNames").EnumerateArray().Select(name => (name.GetProperty("type").GetString(), name.GetProperty("value").GetString()))
            .ShouldBe([("uri", MyName), ("dns", "client.example")]);
        _sigyll.RunPasswords.ShouldHaveSingleItem().Length.ShouldBeGreaterThanOrEqualTo(32);
        _sigyll.LastIdempotencyKey.ShouldBe(CertificateSetService.IdempotencyKey(set.Id));

        // Sigyll revoked the one that is revoked; the server did not ask for it again.
        _sigyll.Revoked.ShouldBeEmpty();

        // Each key is in the vault for these keys, and is the key of its certificate.
        _certificateKeys.Stored.Count.ShouldBe(4);
        var keys = _certificateKeys.Stored.Values.Select(pem =>
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(pem);
            return Convert.ToHexString(key.ExportSubjectPublicKeyInfo());
        }).ToList();

        foreach (var kept in set.Certificates)
        {
            using var certificate = X509Certificate2.CreateFromPem(kept.CertificatePem);
            certificate.SerialNumber.ShouldBe(kept.SerialNumber);
            certificate.Issuer.ShouldBe(_sigyll.Authority.Intermediate.Subject);
            keys.ShouldContain(Convert.ToHexString(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
        }

        // They are the person's certificates like any other, and are told apart by their set.
        (await Rows()).ShouldBe(4);
        (await SetRows()).ShouldBe(1);
        var listed = await List(person);
        listed.Count.ShouldBe(4);
        listed.ShouldAllBe(certificate => certificate.SetId == set.Id && certificate.SetName == "Connectathon");
        var again = (await ListSets(person)).ShouldHaveSingleItem();
        again.Id.ShouldBe(set.Id);
        again.Certificates.Select(certificate => certificate.Label).ShouldBe(["valid", "expired", "revoked", "wrong-name"]);
    }

    [Fact]
    public async Task TheCertificatesOfASetAreListedWithItsNameAndTheNameOfItsRecipe()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person, "Connectathon");

        var listed = await List(person);

        listed.Count.ShouldBe(4);
        listed.ShouldAllBe(certificate => certificate.SetName == "Connectathon" && certificate.SetRecipe == Recipe);
    }

    [Fact]
    public async Task ACertificateOrderedOnItsOwnIsListedWithNoRecipeAlsoNextToASet()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        await MakeSet(person);
        var ordered = await Order(person);

        var alone = (await List(person)).Single(certificate => certificate.Id == ordered.Id);

        alone.SetId.ShouldBeNull();
        alone.SetName.ShouldBeNull();
        alone.SetRecipe.ShouldBeNull();
    }

    [Theory]
    [InlineData(null, 120)]
    [InlineData("300", 300)]
    public async Task MakingASetIsGivenLongerThanAnyOtherCallAndOnlyThatCallIs(string? setting, int seconds)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();

        if (setting != null)
        {
            server = server.WithWebHostBuilder(builder => builder.UseSetting("SigyllApi:RecipeRunTimeoutSeconds", setting));
            _factories.Add(server);
        }

        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        (await person.PostAsync($"{Mine}/{Entry(set, "valid").Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        await Order(person);

        // Sigyll makes several keys and certificates before it answers a run; giving up on it at the usual thirty
        // seconds would leave certificates nobody knows of.
        _sigyll.TimeAllowed["recipes/run"].ShouldBe(TimeSpan.FromSeconds(seconds));
        SigyllClient.CallTimeout.ShouldBe(TimeSpan.FromSeconds(30));
        _sigyll.TimeAllowed.Where(call => call.Key != "recipes/run").ShouldNotBeEmpty();
        _sigyll.TimeAllowed.Where(call => call.Key != "recipes/run").ShouldAllBe(call => call.Value == SigyllClient.CallTimeout);
        _sigyll.TimeAllowed.Keys.ShouldContain("recipes");
        _sigyll.TimeAllowed.Keys.ShouldContain("certificates");

        // The client itself sets no limit that would cut the longer call short.
        server.Services.GetRequiredService<IHttpClientFactory>().CreateClient(SigyllClient.HttpClientName).Timeout.ShouldBe(Timeout.InfiniteTimeSpan);
    }

    [Fact]
    public async Task EveryCertificateOfASetIsUsedDownloadedRevokedAndDeletedOnItsOwn()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);

        foreach (var certificate in set.Certificates)
        {
            // Failing ones too: a server refusing one can only be shown by signing with it.
            (await person.PostAsync($"{Mine}/{certificate.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK, certificate.Label);

            var file = await Download(person, certificate.Id);
            file.StatusCode.ShouldBe(HttpStatusCode.OK, certificate.Label);
            file.Content.Headers.ContentDisposition!.FileName.ShouldBe($"{certificate.Label}.p12");
            var opened = Pkcs12Reading.Open(await file.Content.ReadAsByteArrayAsync(), FilePassword);
            opened.ShouldHoldItsKeyAndIssuers(certificate.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        }

        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Positive);

        // Revoking the good one asks Sigyll, once; the one Sigyll revoked itself is not sent there again.
        var valid = Entry(set, "valid");
        (await person.PostAsync($"{Mine}/{valid.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await person.PostAsync($"{Mine}/{Entry(set, "revoked").Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        _sigyll.Revoked.ShouldBe([valid.SerialNumber]);

        // One that is good but for its names has to be revoked before it can go, like any good certificate.
        var wrongName = Entry(set, "wrong-name");
        (await person.DeleteAsync($"{Mine}/{wrongName.Id}")).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        // Deleting them one at a time takes the set along with the last.
        (await person.PostAsync($"{Mine}/{wrongName.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        foreach (var certificate in set.Certificates)
        {
            (await SetRows()).ShouldBe(1);
            (await person.DeleteAsync($"{Mine}/{certificate.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent, certificate.Label);
        }

        (await Rows()).ShouldBe(0);
        (await SetRows()).ShouldBe(0);
        _certificateKeys.Destroyed.Count.ShouldBe(4);
        (await ListSets(person)).ShouldBeEmpty();
    }

    [Fact]
    public async Task NamesThatDoNotFitAreRefusedBeforeSigyllIsAsked()
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        recipe.Max = 2;
        recipe.Types.Remove("email");
        _sigyll.UriPrefixes.Add("https://client.example/");
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        async Task Refused(string because, params CertificateName[] names)
        {
            var response = await AskForSet(person, names: names);
            var said = await response.Content.ReadAsStringAsync();
            response.StatusCode.ShouldBe(HttpStatusCode.BadRequest, said);
            said.ShouldContain(because);
        }

        await Refused("does not start with https://client.example/", new CertificateName("uri", "https://elsewhere.example/app"));
        await Refused("is not a URI", new CertificateName("uri", "client.example"));
        await Refused("takes no names of the kind \"email\"", new CertificateName("uri", MyName), new CertificateName("email", "me@client.example"));
        await Refused("at least one name of the kind \"uri\"", new CertificateName("dns", "client.example"));
        await Refused("Give 1 to 2", new CertificateName("uri", MyName), new CertificateName("uri", MyName + "2"), new CertificateName("dns", "client.example"));
        await Refused("is given twice", new CertificateName("uri", MyName), new CertificateName("uri", MyName));
        await Refused("without spaces", new CertificateName("uri", "https://client.example/my app"));

        var unnamed = await AskForSet(person, name: " ");
        unnamed.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await AskForSet(person, name: new string('x', CertificateSetRequest.MaxNameLength + 1))).StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        _sigyll.LastRun.ShouldBeNull();
        _sigyll.Runs.ShouldBe(0);
        _certificateKeys.Stored.ShouldBeEmpty();
        (await SetRows()).ShouldBe(0);

        // One that fits goes through.
        (await AskForSet(person, names: [new CertificateName("uri", MyName), new CertificateName("dns", "client.example")])).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Theory]
    [InlineData(400, "recipe-failed", "could not make any certificate of the set")]
    [InlineData(403, "client-not-approved", "Sigyll refused while making the set")]
    [InlineData(403, "not-granted", "not offered to UdapEd any more")]
    [InlineData(403, "recipe-not-offered", "not offered to UdapEd any more")]
    [InlineData(403, "recipe-refused", "The certificate authority behind Sigyll refused the set")]
    [InlineData(403, "server-made-key-not-allowed", "does not let UdapEd have keys made for it")]
    [InlineData(403, "name-not-allowed", "does not take one of the names")]
    [InlineData(409, "request-in-progress", "still working on this very request")]
    [InlineData(422, "idempotency-key-reused", "Sigyll refused while making the set")]
    [InlineData(429, "rate-limited", "not taking more requests from UdapEd for now")]
    [InlineData(502, "ca-unavailable", "could not say what was made")]
    public async Task ARefusedSetIsExplainedInASentenceAndLeavesNothingBehind(int status, string code, string sentence)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        RunsAnswer(() => _sigyll.Problem(status, code, "Sigyll's title for it.", "Sigyll's own reason.", status == 429 ? 120 : null));

        var response = await AskForSet(person);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict, said);
        said.ShouldContain(sentence);
        said.ShouldContain("Sigyll's own reason.");

        if (status == 429)
        {
            said.ShouldContain("2 minutes");
        }

        _certificateKeys.Stored.ShouldBeEmpty();
        (await Rows()).ShouldBe(0);
        (await SetRows()).ShouldBe(0);
        _sigyll.Revoked.ShouldBeEmpty();
    }

    [Fact]
    public async Task WhenSigyllCannotSayWhatWasMadeThePersonIsToldExactlyThat()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        // The certificates exist by now; Sigyll lost its authority before it could write them down.
        _sigyll.AfterRun = () => _sigyll.Problem(502, "ca-unavailable", "The certificate authority could not be reached.", "The authority stopped answering part-way.");

        var response = await AskForSet(person);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("could not say what was made");
        said.ShouldContain("neither Sigyll nor UdapEd has a record of");
        // Nothing is known here to revoke, and nothing is kept.
        _sigyll.Revoked.ShouldBeEmpty();
        _certificateKeys.Stored.ShouldBeEmpty();
        (await Rows()).ShouldBe(0);
    }

    [Fact]
    public async Task ASetWhoseFilesAreGoneIsRevokedSoThatNothingIsOrphaned()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        // A set was made once and its answer never arrived; this is the same request arriving again.
        var first = await MakeSet(person, "First");
        var lost = first.Certificates.Where(certificate => certificate.State != MyCertificate.Revoked).Select(certificate => certificate.SerialNumber).ToList();
        RunsAnswer(() => _sigyll.NotRetained(lost));

        var response = await AskForSet(person, "Again");
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("had already made this set");
        said.ShouldContain("only once, so they are gone");
        said.ShouldContain("revoked again");
        _sigyll.Revoked.ShouldBe(lost, ignoreOrder: true);
        (await SetRows()).ShouldBe(1);
    }

    [Fact]
    public async Task AnAnswerThatIsNotASetIsNotKeptAndSaidToBeUnknown()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        RunsAnswer(() =>
        {
            var answer = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(RandomNumberGenerator.GetBytes(300)) };
            answer.Content.Headers.ContentType = new("application/zip");
            return answer;
        });

        var response = await AskForSet(person, showMechanics: true);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("does not know what was made");
        said.ShouldContain("said to be a zip file, and is not one");
        (await Rows()).ShouldBe(0);
    }

    [Fact]
    public async Task ASetThatIsNotAllItShouldBeSaysSoAndKeepsWhatWasMade()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.FailingEntries.Add("expired");
        _sigyll.RevokingFails = true;
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var set = await MakeSet(person);

        set.Complete.ShouldBeFalse();
        var failed = set.Failed.ShouldHaveSingleItem();
        failed.Label.ShouldBe("expired");
        failed.Error.ShouldBe("The certificate authority did not answer in time.");
        set.Certificates.Select(certificate => certificate.Label).ShouldBe(["valid", "revoked", "wrong-name"]);

        // The manifest is believed: it calls this one issued, so it is recorded as issued, with what Sigyll said about it.
        var notRevoked = Entry(set, "revoked");
        notRevoked.State.ShouldBe(MyCertificate.Issued);
        notRevoked.Warning.ShouldNotBeNull().ShouldContain("could not be");
        notRevoked.ExpectedToWork.ShouldBeFalse();
        _sigyll.Revoked.ShouldBeEmpty();

        // And it is told the same when read again.
        var again = (await ListSets(person)).ShouldHaveSingleItem();
        again.Complete.ShouldBeFalse();
        again.Failed.ShouldHaveSingleItem().Error.ShouldBe(failed.Error);
        Entry(again, "revoked").Warning.ShouldBe(notRevoked.Warning);
        _certificateKeys.Stored.Count.ShouldBe(3);
    }

    [Theory]
    [InlineData("missing", "holds no file for it")]
    [InlineData("garbled", "did not open")]
    [InlineData("vault", "could not store its keys")]
    public async Task ASetThatCannotBeKeptWholeIsTakenBackWhole(string what, string sentence)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        switch (what)
        {
            case "missing": _sigyll.ChangeFile = (label, file) => label == "wrong-name" ? null : file; break;
            case "garbled": _sigyll.ChangeFile = (label, file) => label == "wrong-name" ? RandomNumberGenerator.GetBytes(file.Length) : file; break;
            default: _certificateKeys.TakesOnly = 2; break;
        }

        var response = await AskForSet(person);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict, said);
        said.ShouldContain("Sigyll made the set, and UdapEd could not keep it.");
        said.ShouldContain(sentence);
        said.ShouldContain("nothing is left over");

        // Everything Sigyll issued is revoked (the one it revoked itself is not sent again), and no key stays usable.
        _sigyll.MadeByRuns.Count.ShouldBe(4);
        _sigyll.Revoked.Count.ShouldBe(3);
        _sigyll.Revoked.ShouldBeSubsetOf(_sigyll.MadeByRuns);
        _certificateKeys.Stored.Count.ShouldBeGreaterThan(0);
        _certificateKeys.Destroyed.ShouldBe(_certificateKeys.Stored.Keys, ignoreOrder: true);
        (await Rows()).ShouldBe(0);
        (await SetRows()).ShouldBe(0);
        (await ListSets(person)).ShouldBeEmpty();
    }

    [Fact]
    public async Task WhatCouldNotBeTakenBackIsNamed()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.ChangeFile = (label, file) => label == "valid" ? null : file;
        _sigyll.Instead = request => request.RequestUri!.AbsolutePath.EndsWith("/revoke", StringComparison.Ordinal)
            ? _sigyll.Problem(502, "ca-unavailable", "The certificate authority could not be reached.", null)
            : null;

        var response = await AskForSet(person);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("may still be trusted");
        _sigyll.MadeByRuns.Count(serial => said.Contains(serial)).ShouldBe(3);
        (await Rows()).ShouldBe(0);
    }

    /// <summary>A connected server that writes everything it logs, down to the smallest thing, to <paramref name="logged"/>.</summary>
    private async Task<WebApplicationFactory<Program>> LoggedServer(Logged logged)
    {
        var server = (await ConnectedServer()).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<ILoggerFactory>();
                services.AddSingleton<ILoggerFactory>(new LoggerFactory([logged], new LoggerFilterOptions { MinLevel = LogLevel.Trace }));
            }));
        _factories.Add(server);

        return server;
    }

    [Fact]
    public async Task ThePasswordTheFilesAndTheKeysOfASetGoNowhereButTheVault()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var logged = new Logged();
        var server = await LoggedServer(logged);
        using var person = server.SignedIn(Person());

        var made = await AskForSet(person, showMechanics: true);
        var said = await made.Content.ReadAsStringAsync();
        made.StatusCode.ShouldBe(HttpStatusCode.OK, said);
        var set = JsonSerializer.Deserialize<MyCertificateSet>(said, Web)!;

        // A set that could not be kept is told and logged too.
        _sigyll.ChangeFile = (label, file) => label == "valid" ? null : file;
        var refused = await AskForSet(person, "Second", showMechanics: true);
        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        _sigyll.ChangeFile = null;

        // How it went is shown: the calls, the request without its password, and the manifest in place of the zip.
        var mechanics = set.Mechanics.ShouldNotBeNull();
        mechanics.Exchanges.Select(exchange => exchange.Step).ShouldBe(["token", "api", "api"]);
        mechanics.SigningRequest.ShouldBeNull();
        mechanics.Key.ShouldContain(field => field.Name == "Made by" && field.Value.StartsWith("Sigyll"));
        var run = mechanics.Exchanges[^1];
        run.Address.ShouldEndWith("/api/v1/recipes/run");
        run.RequestBody.ShouldNotBeNull().ShouldContain("\"p12Password\"");
        run.RequestBody.ShouldContain(MyName);
        run.ResponseHeaders.ShouldContain(header => header.Name == "Recipe-Run-Id" && header.Value == set.RunId);
        run.ResponseHeaders.ShouldContain(header => header.Name == "Recipe-Complete" && header.Value == "true");
        var answer = run.ResponseBody.ShouldNotBeNull();
        answer.ShouldContain("manifest.json");
        answer.ShouldContain("valid.p12");
        answer.ShouldContain(set.RunId);
        answer.ShouldContain("\"expectedToWork\"");

        var everything = said + await refused.Content.ReadAsStringAsync() + await person.GetStringAsync(Sets) + await person.GetStringAsync(Mine);

        await using var command = fixture.Database.Source.CreateCommand(
            "SELECT (SELECT string_agg(row_to_json(c)::text, ' ') FROM udaped.account_certificate c) || (SELECT string_agg(row_to_json(s)::text, ' ') FROM udaped.account_certificate_set s)");
        var rows = (string)(await command.ExecuteScalarAsync())!;
        var log = logged.Text;
        log.ShouldContain(set.RunId);

        _sigyll.RunPasswords.Count.ShouldBe(2);

        foreach (var written in new[] { everything, rows, log })
        {
            _sigyll.RunPasswords.ShouldAllBe(password => !written.Contains(password, StringComparison.OrdinalIgnoreCase));
            ShouldHoldNothingToUseAgain(written);
        }
    }

    [Fact]
    public async Task SetsHaveALimitOfTheirOwnAndDoNotCountAsSingleCertificates()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer(maxPerAccount: 1, maxSets: 1);
        using var person = server.SignedIn(Person());
        using var another = server.SignedIn(Person());

        var set = await MakeSet(person);

        // Four certificates of a set, and the one certificate the account may ask for on its own is still to be had.
        await Order(person, "On its own");
        (await Ask(person, "One too many")).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        var second = await AskForSet(person, "Second");
        second.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await second.Content.ReadAsStringAsync()).ShouldContain("You already have 1 sets");
        _sigyll.Runs.ShouldBe(1);

        // The limit is each person's own.
        await MakeSet(another);

        // A set with nothing good left in it no longer counts.
        foreach (var good in set.Certificates.Where(certificate => certificate.State == MyCertificate.Issued))
        {
            (await person.PostAsync($"{Mine}/{good.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        }

        await MakeSet(person, "Second");
        (await ListSets(person)).Count.ShouldBe(2);
    }

    [Fact]
    public async Task DeletingASetRevokesWhatIsStillGoodAndRemovesAllOfIt()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var gone = await MakeSet(person, "Going");
        var kept = await MakeSet(person, "Staying");
        var single = await Order(person);
        (await person.PostAsync($"{Mine}/{Entry(gone, "wrong-name").Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await person.DeleteAsync($"{Sets}/{gone.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        // Revoked at Sigyll: the two that were still trusted. Not the expired one, and not the one already revoked.
        _sigyll.Revoked.ShouldBe([Entry(gone, "valid").SerialNumber, Entry(gone, "wrong-name").SerialNumber], ignoreOrder: true);
        _certificateKeys.Destroyed.Count.ShouldBe(4);
        (await Rows()).ShouldBe(5);
        (await SetRows()).ShouldBe(1);
        (await ListSets(person)).ShouldHaveSingleItem().Id.ShouldBe(kept.Id);
        (await List(person)).Select(certificate => certificate.Id).ShouldContain(single.Id);

        // The session signed with one of them, and its key is gone.
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await person.DeleteAsync($"{Sets}/{gone.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(person, Entry(gone, "valid").Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(person, Entry(kept, "valid").Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ASetSigyllWillNotRevokeStaysAndSaysWhy()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        _sigyll.Instead = request => request.RequestUri!.AbsolutePath.EndsWith("/revoke", StringComparison.Ordinal)
            ? _sigyll.Problem(502, "ca-unavailable", "The certificate authority could not be reached.", "Try again later.")
            : null;

        var response = await person.DeleteAsync($"{Sets}/{set.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await response.Content.ReadAsStringAsync()).ShouldContain("revoking the certificate");
        (await Rows()).ShouldBe(4);
        _certificateKeys.Destroyed.ShouldBeEmpty();

        // Asked again once Sigyll answers, it goes.
        _sigyll.Instead = null;
        (await person.DeleteAsync($"{Sets}/{set.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await Rows()).ShouldBe(0);
        (await SetRows()).ShouldBe(0);
    }

    [Fact]
    public async Task ASetIsItsOwnersAlone()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var another = server.SignedIn(Person());
        using var visitor = server.Visitor();
        var set = await MakeSet(person);
        var valid = Entry(set, "valid");

        (await ListSets(another)).ShouldBeEmpty();
        (await List(another)).ShouldBeEmpty();
        (await another.PostAsJsonAsync($"{Sets}/{set.Id}/download", new { password = FilePassword })).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await another.DeleteAsync($"{Sets}/{set.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await another.PostAsync($"{Mine}/{valid.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(another, valid.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await another.DeleteAsync($"{Mine}/{valid.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        (await visitor.GetAsync($"{Sets}/kinds")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.GetAsync(Sets)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await AskForSet(visitor)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.PostAsJsonAsync($"{Sets}/{set.Id}/download", new { password = FilePassword })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.DeleteAsync($"{Sets}/{set.Id}")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // Nothing was touched.
        _sigyll.Revoked.ShouldBeEmpty();
        _certificateKeys.Destroyed.ShouldBeEmpty();
        (await ListSets(person)).ShouldHaveSingleItem().Certificates.Count.ShouldBe(4);
    }

    [Fact]
    public async Task ServersWithoutADatabaseKeepNoSets()
    {
        using var server = ServerFactory.Create();
        using var person = server.SignedIn(Person());

        (await person.GetAsync($"{Sets}/kinds")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await person.GetAsync(Sets)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task TheWholeSetIsDownloadedAsOneZipThatSaysWhatEachFileIs()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        _sigyll.FailingEntries.Add("revoked");
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person, "Connectathon / 2027");

        (await person.PostAsJsonAsync($"{Sets}/{set.Id}/download", new { password = "short" })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await person.PostAsync($"{Sets}/{set.Id}/download", JsonContent.Create<object?>(null))).StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        var response = await person.PostAsJsonAsync($"{Sets}/{set.Id}/download", new { password = FilePassword });

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/zip");
        response.Content.Headers.ContentDisposition!.FileName.ShouldBe("Connectathon-2027.zip");
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();

        using var zip = new ZipArchive(new MemoryStream(await response.Content.ReadAsByteArrayAsync()), ZipArchiveMode.Read);
        zip.Entries.Select(entry => entry.FullName).ShouldBe(["valid.p12", "expired.p12", "wrong-name.p12", "README.txt", "manifest.json"]);

        byte[] Bytes(string name)
        {
            using var entry = zip.GetEntry(name)!.Open();
            using var copy = new MemoryStream();
            entry.CopyTo(copy);
            return copy.ToArray();
        }

        foreach (var certificate in set.Certificates)
        {
            var file = Bytes($"{certificate.Label}.p12");
            Pkcs12Reading.ShouldBeProtectedWithAes256AndSha256(file, FilePassword);
            Pkcs12Reading.Open(file, FilePassword).ShouldHoldItsKeyAndIssuers(certificate.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        }

        var note = Encoding.UTF8.GetString(Bytes("README.txt"));
        note.ShouldContain("Certificate set \"Connectathon / 2027\"");
        note.ShouldContain("NOT complete");
        note.ShouldContain("valid.p12");
        note.ShouldContain("Should work");
        note.ShouldContain("Should NOT work (expired)");
        note.ShouldContain("Should NOT work (wrongName)");
        note.ShouldContain(MyName + "/wrong-name");
        note.ShouldContain("revoked (no file)");
        note.ShouldContain("The certificate authority did not answer in time.");
        note.ShouldNotContain(FilePassword);

        var manifest = JsonDocument.Parse(Bytes("manifest.json")).RootElement;
        manifest.GetProperty("complete").GetBoolean().ShouldBeFalse();
        manifest.GetProperty("runId").GetString().ShouldBe(set.RunId);
        var listed = manifest.GetProperty("certificates").EnumerateArray().ToList();
        listed.Select(entry => entry.GetProperty("file").GetString()).ShouldBe(["valid.p12", "expired.p12", "wrong-name.p12"]);
        listed[0].GetProperty("expectedToWork").GetBoolean().ShouldBeTrue();
        listed[1].GetProperty("fault").GetProperty("code").GetString().ShouldBe("expired");
        listed[1].GetProperty("state").GetString().ShouldBe(MyCertificate.Expired);
        listed[2].GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(MyName + "/wrong-name");
        manifest.GetProperty("notMade")[0].GetProperty("label").GetString().ShouldBe("revoked");
        manifest.GetRawText().ShouldNotContain("PRIVATE KEY");
    }
}
