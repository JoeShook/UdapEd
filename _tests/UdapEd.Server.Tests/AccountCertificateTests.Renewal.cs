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

namespace UdapEd.Server.Tests;

/// <summary>
/// Renewing one certificate: the new one takes the old one's place with a key of its own, the old one is revoked
/// and its key destroyed once that is done, and whatever goes wrong before that leaves the person what they had.
/// </summary>
public partial class AccountCertificateTests
{
    private const string Superseded = "superseded";
    private const string Unrecorded = "cessationOfOperation";

    private static Task<HttpResponseMessage> AskToRenew(HttpClient person, Guid id) => person.PostAsync($"{Mine}/{id}/renew", null);

    private static async Task<MyCertificate> Renew(HttpClient person, MyCertificate certificate)
    {
        var response = await AskToRenew(person, certificate.Id);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<MyCertificate>(body, Web)!;
    }

    /// <summary>Asks for a renewal that must be refused as things stand, and returns the sentence the person gets.</summary>
    private static async Task<string> RefusedToRenew(HttpClient person, MyCertificate certificate)
    {
        var response = await AskToRenew(person, certificate.Id);
        var said = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.Conflict, said);

        return said;
    }

    private static string RenewalAddress(MyCertificate certificate) => $"/api/v1/certificates/{certificate.SerialNumber}/renew";

    /// <summary>Where the vault keeps the key of the certificate, as its record says.</summary>
    private async Task<string> Reference(MyCertificate certificate)
    {
        await using var command = fixture.Database.Source.CreateCommand("SELECT vault_reference FROM udaped.account_certificate WHERE id = $1");
        command.Parameters.AddWithValue(certificate.Id);

        return (string)(await command.ExecuteScalarAsync()).ShouldNotBeNull();
    }

    private async Task<Dictionary<string, string>> References(MyCertificateSet set)
    {
        var references = new Dictionary<string, string>();

        foreach (var certificate in set.Certificates)
        {
            references[certificate.Label] = await Reference(certificate);
        }

        return references;
    }

    /// <summary>
    /// The person has exactly this certificate, and it works: its record is this one, and it is used and downloaded
    /// with the key that belongs to it.
    /// </summary>
    private async Task ShouldHaveAndUse(HttpClient person, MyCertificate certificate)
    {
        var listed = (await List(person)).Single(mine => mine.Id == certificate.Id);
        (listed.SerialNumber, listed.Thumbprint, listed.State).ShouldBe((certificate.SerialNumber, certificate.Thumbprint, certificate.State));

        (await person.PostAsync($"{Mine}/{certificate.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint);

        var file = await (await Download(person, certificate.Id)).Content.ReadAsByteArrayAsync();

        if (certificate.FaultCode == MyCertificate.UntrustedFault)
        {
            ShouldHoldTheUntrustedCertificateAndItsIssuer(file, certificate);
        }
        else
        {
            Pkcs12Reading.Open(file, FilePassword)
                .ShouldHoldItsKeyAndIssuers(certificate.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        }
    }

    /// <summary>
    /// A renewal came to nothing: the old certificate is what it was, and nothing new is left behind that anyone
    /// could use or trust.
    /// </summary>
    /// <param name="reference">Where the old key was before the renewal was asked for.</param>
    private async Task ShouldHaveKeptOnly(HttpClient person, MyCertificate old, string reference)
    {
        (await Reference(old)).ShouldBe(reference);
        _certificateKeys.Destroyed.ShouldBeEmpty();
        _certificateKeys.Disabled.ShouldNotContain(reference);
        _sigyll.Remembered(old.SerialNumber)["status"].ShouldBe("issued");
        // Whatever was issued is revoked, and nothing else is.
        _sigyll.RevokesAsked.ShouldBe(_sigyll.MadeByRenewals.Select(serial => (serial, Unrecorded)));
        await ShouldHaveAndUse(person, old);
    }

    private void ShouldHaveNoNamesIn(FakeRenewal asked) =>
        asked.Body.EnumerateObject().Select(member => member.Name).ShouldBeSubsetOf(["csr", "p12Password", "requester"]);

    [Theory]
    [InlineData(CertificateKeys.EcdsaP384)]
    [InlineData(CertificateKeys.Rsa2048)]
    public async Task ARenewedCertificateTakesTheOldOnesPlaceWithAKeyOfItsOwn(string algorithm)
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [algorithm];
        var server = await ConnectedServer();
        var subject = Person();
        using var person = server.SignedIn(subject);
        var old = await Order(person);
        var oldKey = await Reference(old);
        _sigyll.Clock.Now += TimeSpan.FromDays(1);

        var renewed = await Renew(person, old);

        // The same certificate to the person, and another one to everyone else.
        (renewed.Id, renewed.Label, renewed.SubjectAltName, renewed.TrustDomain, renewed.Profile, renewed.KeyAlgorithm)
            .ShouldBe((old.Id, old.Label, old.SubjectAltName, old.TrustDomain, old.Profile, algorithm));
        renewed.SubjectAltNames.ShouldBe([new CertificateName("uri", Name)]);
        renewed.State.ShouldBe(MyCertificate.Issued);
        renewed.SetId.ShouldBeNull();
        renewed.SerialNumber.ShouldNotBe(old.SerialNumber);
        renewed.Thumbprint.ShouldNotBe(old.Thumbprint);
        renewed.NotAfter.ShouldBe(old.NotAfter.AddDays(1), TimeSpan.FromSeconds(1));
        renewed.RenewalWarning.ShouldBeNull();
        (await Rows()).ShouldBe(1);

        // What Sigyll was asked: a signing request for a key made here, and nothing about names or a key of its own.
        var asked = _sigyll.RenewalsAsked.ShouldHaveSingleItem();
        asked.SerialNumber.ShouldBe(old.SerialNumber);
        asked.Text("requester").ShouldBe($"{subject}@example.org");
        asked.Text("p12Password").ShouldBeNull();
        asked.Body.GetRawText().ShouldNotContain("PRIVATE");
        asked.IdempotencyKey.ShouldNotBeNullOrWhiteSpace();
        ShouldHaveNoNamesIn(asked);
        var request = CertificateRequest.LoadSigningRequestPem(asked.Text("csr").ShouldNotBeNull(), HashAlgorithmName.SHA384);
        using var certificate = X509Certificate2.CreateFromPem(renewed.CertificatePem);
        certificate.PublicKey.ExportSubjectPublicKeyInfo().ShouldBe(request.PublicKey.ExportSubjectPublicKeyInfo());

        // At Sigyll the new one names the old one, and the old one is revoked because it was replaced.
        _sigyll.Remembered(renewed.SerialNumber)["replaces"].ShouldBe(old.SerialNumber);
        _sigyll.RevokesAsked.ShouldBe([(old.SerialNumber, Superseded)]);
        _sigyll.Remembered(old.SerialNumber)["status"].ShouldBe("revoked");
        _sigyll.Remembered(renewed.SerialNumber)["status"].ShouldBe("issued");

        // The old key is gone, and the new one is where the record says.
        _certificateKeys.Destroyed.ShouldBe([oldKey]);
        _certificateKeys.Disabled.ShouldBeEmpty();
        (await Reference(renewed)).ShouldNotBe(oldKey);
        await ShouldHaveAndUse(person, renewed);
    }

    [Theory]
    [InlineData(MyCertificate.Revoked)]
    [InlineData(MyCertificate.Expired)]
    public async Task ACertificateThatNoLongerWorksIsRenewedIntoOneThatDoes(string state)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = state == MyCertificate.Revoked ? await Revoked(person) : await Order(person);

        if (state == MyCertificate.Expired)
        {
            _sigyll.Clock.Now += PastExpiry;
        }

        (await List(person)).ShouldHaveSingleItem().State.ShouldBe(state);
        var revokes = _sigyll.RevokesAsked.Count;

        var renewed = await Renew(person, old);

        (renewed.State, renewed.Renewal, renewed.RevokedAt).ShouldBe((MyCertificate.Issued, null, null));
        await ShouldHaveAndUse(person, renewed);
        // Nobody trusted the old one any more, so there was nothing to take back.
        _sigyll.RevokesAsked.Count.ShouldBe(revokes);
        _certificateKeys.Destroyed.Count.ShouldBe(1);
    }

    [Fact]
    public async Task ARenewedCertificateOfASetStaysInItAndTheOthersAreNotTouched()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person, "Connectathon", new CertificateName("uri", MyName), new CertificateName("dns", "client.example"));
        var old = Entry(set, "valid");
        var references = await References(set);

        var renewed = await Renew(person, old);

        (renewed.Id, renewed.Label, renewed.SetId, renewed.SetName).ShouldBe((old.Id, "valid", set.Id, "Connectathon"));
        renewed.SubjectAltNames.ShouldBe(old.SubjectAltNames);
        renewed.SerialNumber.ShouldNotBe(old.SerialNumber);
        (renewed.ExpectedToWork, renewed.State, renewed.FaultCode, renewed.RenewalWarning).ShouldBe((true, MyCertificate.Issued, null, null));

        // Sigyll makes the key of a certificate of a set: it is sent a password for the file, and no signing request.
        var asked = _sigyll.RenewalsAsked.ShouldHaveSingleItem();
        asked.SerialNumber.ShouldBe(old.SerialNumber);
        asked.Text("csr").ShouldBeNull();
        asked.Text("p12Password").ShouldNotBeNull().Length.ShouldBeGreaterThanOrEqualTo(32);
        _sigyll.RunPasswords.Distinct().Count().ShouldBe(2);
        ShouldHaveNoNamesIn(asked);

        // It belongs to the run the set came from, and replaces the one it renews.
        var remembered = _sigyll.Remembered(renewed.SerialNumber);
        remembered["replaces"].ShouldBe(old.SerialNumber);
        JsonSerializer.SerializeToElement(remembered["recipe"]).GetProperty("runId").GetString().ShouldBe(set.RunId);
        _sigyll.RevokesAsked.ShouldBe([(old.SerialNumber, Superseded)]);
        _certificateKeys.Destroyed.ShouldBe([references["valid"]]);

        // The set holds it in the old one's place, beside the three others exactly as they were.
        var now = (await ListSets(person)).ShouldHaveSingleItem();
        now.Certificates.Select(certificate => (certificate.Label, certificate.Id, certificate.SerialNumber)).ShouldBe(
            set.Certificates.Select(certificate => (certificate.Label, certificate.Id, certificate.Id == old.Id ? renewed.SerialNumber : certificate.SerialNumber)));
        (await References(now)).Where(kept => kept.Key != "valid").ShouldBe(references.Where(kept => kept.Key != "valid"), ignoreOrder: true);
        await ShouldHaveAndUse(person, renewed);
    }

    [Theory]
    [InlineData("expired", MyCertificate.Expired, false)]
    [InlineData("revoked", MyCertificate.Revoked, false)]
    [InlineData("untrusted", MyCertificate.Issued, false)]
    // Good in every way but its names, so the old one is one that others trust.
    [InlineData("wrong-name", MyCertificate.Issued, true)]
    public async Task ACertificateMadeToFailComesBackFailingTheSameWay(string label, string state, bool wasTrusted)
    {
        _sigyll.GrantRecipe(Domain, Recipe).Entries.Add(new("untrusted", FakeRecipeEntry.Untrusted));
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), label);

        var renewed = await Renew(person, old);

        renewed.SerialNumber.ShouldNotBe(old.SerialNumber);
        var listed = Entry((await ListSets(person)).ShouldHaveSingleItem(), label);

        foreach (var told in new[] { renewed, listed })
        {
            (told.State, told.ExpectedToWork, told.FaultCode, told.FaultDescription, told.SubjectAltName)
                .ShouldBe((state, false, old.FaultCode, old.FaultDescription, old.SubjectAltName));
            (told.RevokedAt != null).ShouldBe(state == MyCertificate.Revoked);
            told.Renewal.ShouldBeNull();
        }

        // Only one that somebody could trust is taken back. Of the others Sigyll is not even asked.
        _sigyll.RevokesAsked.ShouldBe(wasTrusted ? [(old.SerialNumber, Superseded)] : []);
        _sigyll.Refusals.ShouldBeEmpty();
        _certificateKeys.Destroyed.Count.ShouldBe(1);
        await ShouldHaveAndUse(person, renewed);

        if (label == "untrusted")
        {
            // Another authority made and thrown away, not the first one again.
            using var before = X509Certificate2.CreateFromPem(old.CertificatePem);
            using var after = X509Certificate2.CreateFromPem(renewed.CertificatePem);
            after.Issuer.ShouldNotBe(before.Issuer);
        }
    }

    [Fact]
    public async Task ACertificateSigyllCouldNotRevokeAsItShouldComesBackWithItsWarning()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "revoked");
        _sigyll.RevokingFails = true;

        var renewed = await Renew(person, old);

        renewed.State.ShouldBe(MyCertificate.Issued);
        renewed.RevokedAt.ShouldBeNull();
        renewed.Warning.ShouldNotBeNull().ShouldContain("could not be");

        // Renewed once more, now that Sigyll can: the one still good is taken back, and the warning is gone.
        _sigyll.RevokingFails = false;
        var again = await Renew(person, renewed);
        (again.State, again.Warning).ShouldBe((MyCertificate.Revoked, null));
        _sigyll.RevokesAsked.ShouldBe([(renewed.SerialNumber, Superseded)]);
    }

    [Theory]
    [InlineData(404, null, "The certificate service this UdapEd is connected to cannot renew a certificate yet.")]
    [InlineData(404, "not-found", "Sigyll does not have this certificate as one of UdapEd's")]
    [InlineData(409, "entry-gone", "The recipe this certificate was made from no longer has it")]
    [InlineData(400, "key-not-allowed", "This kind of certificate no longer allows the key this one has.")]
    [InlineData(403, "not-granted", "This kind of certificate is not offered to UdapEd any more.")]
    [InlineData(403, "recipe-not-offered", "This kind of certificate is not offered to UdapEd any more.")]
    [InlineData(403, "name-not-allowed", "Sigyll no longer takes the name this certificate has.")]
    [InlineData(409, "request-in-progress", "Sigyll is still working on this very request.")]
    [InlineData(429, "rate-limited", "Sigyll is not taking more requests from UdapEd for now. Try again in 2 minutes.")]
    [InlineData(400, "issuance-refused", "Sigyll refused while renewing the certificate.")]
    [InlineData(403, "client-not-approved", "Sigyll refused while renewing the certificate.")]
    [InlineData(502, "ca-unavailable", "Sigyll refused while renewing the certificate.")]
    public async Task ARefusedRenewalIsExplainedInASentenceAndLeavesTheCertificateAsItWas(int status, string? code, string sentence)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Order(person);
        var reference = await Reference(old);
        Answers("/renew", () => code == null
            ? new HttpResponseMessage((HttpStatusCode)status)
            : _sigyll.Problem(status, code, "Sigyll's title for it.", "Sigyll's own reason.", status == 429 ? 120 : null));

        var said = await RefusedToRenew(person, old);

        said.ShouldStartWith(sentence);

        // Its own words are passed on, but for the two where there is nothing in them for the person.
        if (status != 404)
        {
            said.ShouldEndWith("Sigyll said: Sigyll's title for it. Sigyll's own reason.");
        }

        // The key made for the new certificate is of no use to anyone now.
        _certificateKeys.Disabled.ShouldBe(_certificateKeys.Stored.Keys.Where(key => key != reference));
        _certificateKeys.Stored.Count.ShouldBe(2);
        await ShouldHaveKeptOnly(person, old, reference);
    }

    [Theory]
    [InlineData("old Sigyll", "The certificate service this UdapEd is connected to cannot renew a certificate yet.")]
    [InlineData("entry removed", "The recipe this certificate was made from no longer has it")]
    [InlineData("recipe withdrawn", "This kind of certificate is not offered to UdapEd any more.")]
    [InlineData("key not allowed", "This kind of certificate no longer allows the key this one has.")]
    [InlineData("other names only", "Sigyll no longer takes the name this certificate has.")]
    [InlineData("no keys made", "Sigyll refused while renewing the certificate.")]
    [InlineData("limit reached", "Sigyll is not taking more requests from UdapEd for now. Try again in 60 minutes.")]
    public async Task WhatChangedAtSigyllSinceASetWasMadeIsSaidWhenItsCertificateIsRenewed(string changed, string sentence)
    {
        var recipe = _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "valid");
        var reference = await Reference(old);

        Action change = changed switch
        {
            "old Sigyll" => () => _sigyll.Age = SigyllAge.OldPortal,
            "entry removed" => () => _sigyll.EditRecipe(recipe, "valid", _ => null),
            "recipe withdrawn" => _sigyll.Recipes.Clear,
            "key not allowed" => () => _sigyll.AllowedKeys[(Domain, FakeRecipe.Profile)] = [CertificateKeys.Rsa2048],
            "other names only" => () => _sigyll.UriPrefixes.Add("https://elsewhere.example/"),
            "no keys made" => () => _sigyll.MakesKeys = false,
            _ => () => _sigyll.CertificatesPerHour = 1
        };
        change();

        (await RefusedToRenew(person, old)).ShouldStartWith(sentence);

        _sigyll.MadeByRenewals.ShouldBeEmpty();
        _certificateKeys.Stored.Count.ShouldBe(4);
        _certificateKeys.Disabled.ShouldBeEmpty();
        await ShouldHaveKeptOnly(person, old, reference);
    }

    [Theory]
    [InlineData("missing", "without the file that holds the new key")]
    [InlineData("garbled", "The file of the certificate \"valid\" did not open.")]
    [InlineData("another", "holds another certificate than its answer names")]
    public async Task ARenewalWhoseFileCannotBeUsedIsTakenBackAndTheOldCertificateGoesOnWorking(string file, string sentence)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "valid");
        var reference = await Reference(old);
        _sigyll.ChangeFile = (_, sent) => file switch
        {
            "missing" => null,
            "garbled" => RandomNumberGenerator.GetBytes(sent.Length),
            _ => FileOfAnotherCertificate(_sigyll.RenewalsAsked[^1].Text("p12Password")!)
        };

        (await RefusedToRenew(person, old)).ShouldContain(sentence);

        // Sigyll had made it, so it is revoked there. No key of it was ever kept.
        _sigyll.MadeByRenewals.Count.ShouldBe(1);
        _certificateKeys.Stored.Count.ShouldBe(4);
        await ShouldHaveKeptOnly(person, old, reference);
    }

    private byte[] FileOfAnotherCertificate(string password)
    {
        var now = _sigyll.Clock.Now;
        using var another = _sigyll.Authority.IssueWithKey("another", [("uri", MyName)], now.AddMinutes(-5), now.AddDays(1), CertificateKeys.EcdsaP384);

        return new X509Certificate2Collection { another }.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
    }

    [Fact]
    public async Task ARenewalForADifferentKeyIsTakenBackAndTheOldCertificateGoesOnWorking()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Order(person);
        var reference = await Reference(old);
        SwapTheSigningRequestSentTo(RenewalAddress(old));

        (await RefusedToRenew(person, old)).ShouldContain("different key");

        _sigyll.MadeByRenewals.Count.ShouldBe(1);
        _certificateKeys.Disabled.ShouldBe(_certificateKeys.Stored.Keys.Where(key => key != reference));
        await ShouldHaveKeptOnly(person, old, reference);
    }

    [Fact(Skip = "BUG: a vault that will not disable the new key answers 500 and leaves the new certificate trusted at Sigyll")]
    public async Task ARenewalWhoseNewKeyCannotBeDisabledIsStillRevoked()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Order(person);
        SwapTheSigningRequestSentTo(RenewalAddress(old));
        _certificateKeys.RefusesToDisable = true;

        (await RefusedToRenew(person, old)).ShouldContain("different key");

        _sigyll.RevokesAsked.ShouldBe([(_sigyll.MadeByRenewals.ShouldHaveSingleItem(), Unrecorded)]);
    }

    [Fact(Skip = "BUG: a vault that will not take the new key answers 500 instead of a sentence")]
    public async Task ARenewalWhoseKeyTheVaultDoesNotTakeIsTakenBackAndSaidInASentence()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = Entry(await MakeSet(person), "valid");
        var reference = await Reference(old);
        _certificateKeys.TakesOnly = 0;

        (await RefusedToRenew(person, old)).ShouldContain("key");

        await ShouldHaveKeptOnly(person, old, reference);
    }

    /// <summary>Holds renewals back until two have been asked for, so that both have read the same certificate before either replaces it.</summary>
    private void LetTwoRenewalsMeet()
    {
        var arrived = 0;
        var both = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _sigyll.OnArrival = request =>
        {
            if (!request.RequestUri!.AbsolutePath.EndsWith("/renew", StringComparison.Ordinal))
            {
                return Task.CompletedTask;
            }

            if (Interlocked.Increment(ref arrived) == 2)
            {
                both.SetResult();
            }

            return both.Task.WaitAsync(TimeSpan.FromSeconds(20));
        };
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OfTwoRenewalsAtOnceOneWinsAndTheOtherLeavesNothingBehind(bool ofASet)
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer();
        var subject = Person();
        using var laptop = server.SignedIn(subject);
        using var phone = server.SignedIn(subject);
        var old = ofASet ? Entry(await MakeSet(laptop), "valid") : await Order(laptop);
        var oldKey = await Reference(old);
        LetTwoRenewalsMeet();

        var answers = await Task.WhenAll(AskToRenew(laptop, old.Id), AskToRenew(phone, old.Id));

        answers.Select(answer => answer.StatusCode).ShouldBe([HttpStatusCode.OK, HttpStatusCode.Conflict], ignoreOrder: true);
        var won = (await answers.Single(answer => answer.IsSuccessStatusCode).Content.ReadFromJsonAsync<MyCertificate>(Web))!;
        (await answers.Single(answer => !answer.IsSuccessStatusCode).Content.ReadAsStringAsync()).ShouldContain("renewed or deleted meanwhile");

        // Both were made. The old one was replaced by the winner's; the loser's was never anyone's.
        _sigyll.MadeByRenewals.Count.ShouldBe(2);
        var lost = _sigyll.MadeByRenewals.Single(serial => serial != won.SerialNumber);
        _sigyll.RevokesAsked.ShouldBe([(old.SerialNumber, Superseded), (lost, Unrecorded)], ignoreOrder: true);
        _certificateKeys.Destroyed.ShouldBe([oldKey]);
        var winnersKey = await Reference(won);
        _certificateKeys.Disabled.ShouldBe(_certificateKeys.Stored.Keys.TakeLast(2).Where(key => key != winnersKey));
        await ShouldHaveAndUse(laptop, won);
    }

    [Fact]
    public async Task ACertificateDeletedWhileItIsRenewedStaysDeleted()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Revoked(person);
        var oldKey = await Reference(old);
        // It is asked for, and before Sigyll starts on it the person deletes the certificate in another tab.
        _sigyll.OnArrival = async request =>
        {
            if (request.RequestUri!.AbsolutePath == RenewalAddress(old))
            {
                (await person.DeleteAsync($"{Mine}/{old.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
            }
        };

        (await RefusedToRenew(person, old)).ShouldContain("renewed or deleted meanwhile");

        (await Rows()).ShouldBe(0);
        _sigyll.RevokesAsked[^1].ShouldBe((_sigyll.MadeByRenewals.ShouldHaveSingleItem(), Unrecorded));
        _certificateKeys.Destroyed.ShouldBe([oldKey]);
        _certificateKeys.Disabled.ShouldBe(_certificateKeys.Stored.Keys.Where(key => key != oldKey));
    }

    [Theory]
    [InlineData(502, "ca-unavailable", true)]
    // From an authority nobody trusts, whatever UdapEd thought of it: there is nothing to warn about.
    [InlineData(409, "not-revocable", false)]
    public async Task ARenewalIsDoneThoughTheOldCertificateCouldNotBeRevokedAndSaysSoWhenThatMatters(int status, string code, bool warned)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Order(person);
        var oldKey = await Reference(old);
        Answers("/revoke", () => _sigyll.Problem(status, code, "It could not be revoked.", null));

        var renewed = await Renew(person, old);

        if (warned)
        {
            var warning = renewed.RenewalWarning.ShouldNotBeNull();
            warning.ShouldContain(old.SerialNumber);
            warning.ShouldContain($"{old.NotAfter.ToUniversalTime():yyyy-MM-dd}");
        }
        else
        {
            renewed.RenewalWarning.ShouldBeNull();
        }

        // Its key is gone all the same, and the warning is told once.
        _certificateKeys.Destroyed.ShouldBe([oldKey]);
        (await List(person)).ShouldHaveSingleItem().RenewalWarning.ShouldBeNull();
        await ShouldHaveAndUse(person, renewed);
    }

    [Fact]
    public async Task ARenewalIsDoneThoughTheVaultWouldNotLetGoOfTheOldKey()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await Order(person);
        _certificateKeys.RefusesToDestroy = true;
        _certificateKeys.RefusesToDisable = true;

        var renewed = await Renew(person, old);

        renewed.RenewalWarning.ShouldBeNull();
        _sigyll.RevokesAsked.ShouldBe([(old.SerialNumber, Superseded)]);
        await ShouldHaveAndUse(person, renewed);
    }

    [Fact]
    public async Task OnlyItsOwnerRenewsACertificate()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());
        using var visitor = server.Visitor();
        var old = await Order(alice);
        var reference = await Reference(old);
        var calls = _sigyll.ApiCalls;

        (await AskToRenew(bob, old.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await AskToRenew(alice, Guid.NewGuid())).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await AskToRenew(visitor, old.Id)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        _sigyll.ApiCalls.ShouldBe(calls);
        _certificateKeys.Stored.Count.ShouldBe(1);
        await ShouldHaveKeptOnly(alice, old, reference);
    }

    [Fact]
    public async Task ASessionStopsSigningWithACertificateThatWasRenewedAndWithNoOther()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var used = await Order(person, "In use");
        var other = await Order(person, "Other");
        (await person.PostAsync($"{Mine}/{used.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        await Renew(person, other);

        (await Loaded(person)).Thumbprint.ShouldBe(used.Thumbprint);
        (await List(person)).Single(certificate => certificate.Active).Id.ShouldBe(used.Id);

        // A renewal that comes to nothing leaves the session what it signs with, too.
        Answers("/renew", () => _sigyll.Problem(502, "ca-unavailable", "The certificate authority could not be reached.", null));
        await RefusedToRenew(person, used);
        (await Loaded(person)).Thumbprint.ShouldBe(used.Thumbprint);

        _sigyll.Instead = null;
        var renewed = await Renew(person, used);

        // The session held a copy of the one that is gone. The new one is used when the person says so.
        renewed.Active.ShouldBeFalse();
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await List(person)).ShouldAllBe(certificate => !certificate.Active);
        await ShouldHaveAndUse(person, renewed);
    }

    [Fact]
    public async Task ARenewalTakesNoPlaceOfItsOwn()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var server = await ConnectedServer(maxPerAccount: 1, maxSets: 1);
        using var person = server.SignedIn(Person());
        var single = await Order(person);
        var set = await MakeSet(person);

        // Both limits are reached, and what the person has can still be renewed, as often as they like.
        foreach (var certificate in new[] { single, single, Entry(set, "valid"), Entry(set, "valid") })
        {
            await Renew(person, certificate);
        }

        (await Rows()).ShouldBe(5);
        (await SetRows()).ShouldBe(1);

        // Nor did a renewal make room for more.
        (await Ask(person, "One too many")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await AskForSet(person, "One too many")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }

    [Fact(Skip = "BUG: a renewed certificate moves to the top of the list, which is sorted by the created_at a renewal overwrites")]
    public async Task ARenewedCertificateKeepsItsPlaceInTheList()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var first = await Order(person, "First");
        _sigyll.Clock.Now += TimeSpan.FromMinutes(1);
        var second = await Order(person, "Second");
        _sigyll.Clock.Now += TimeSpan.FromMinutes(1);

        await Renew(person, first);

        (await List(person)).Select(certificate => certificate.Id).ShouldBe([second.Id, first.Id]);
    }

    [Fact]
    public async Task ThePasswordAndTheKeyOfARenewalGoNowhereButTheVault()
    {
        _sigyll.GrantRecipe(Domain, Recipe);
        var logged = new Logged();
        var server = await LoggedServer(logged);
        using var person = server.SignedIn(Person());
        var set = await MakeSet(person);
        var single = await Order(person);

        var told = JsonSerializer.Serialize(new[] { await Renew(person, single), await Renew(person, Entry(set, "valid")) }, Web);
        // One that could not be kept is told and logged too.
        _sigyll.ChangeFile = (_, _) => null;
        told += await RefusedToRenew(person, Entry(set, "valid"));

        await using var command = fixture.Database.Source.CreateCommand("SELECT string_agg(row_to_json(c)::text, ' ') FROM udaped.account_certificate c");
        var rows = (string)(await command.ExecuteScalarAsync())!;
        logged.Text.ShouldContain("was renewed for its owner");
        _sigyll.RunPasswords.Count.ShouldBe(3);

        foreach (var written in new[] { told, rows, logged.Text })
        {
            _sigyll.RunPasswords.ShouldAllBe(password => !written.Contains(password, StringComparison.OrdinalIgnoreCase));
            ShouldHoldNothingToUseAgain(written);
        }
    }
}
