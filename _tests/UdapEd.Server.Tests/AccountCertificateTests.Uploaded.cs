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
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A person having the certificate file they uploaded kept among their own: its key goes to the vault, it is
/// used, downloaded and deleted like the others, and Sigyll, which did not issue it here, is never asked about it.
/// </summary>
public partial class AccountCertificateTests
{
    private const string UploadPassword = "file-password";
    private const string UploadedName = "https://client.example/uploaded";

    /// <summary>A certificate with its key from the stand-in's authority, which UdapEd never ordered.</summary>
    private X509Certificate2 MadeElsewhere(string commonName = "uploaded", string keyAlgorithm = CertificateKeys.EcdsaP256, int daysLeft = 30) =>
        _sigyll.Authority.IssueWithKey(
            commonName, [("uri", UploadedName), ("dns", "client.example"), ("uri", UploadedName + "/second")],
            DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddDays(daysLeft), keyAlgorithm);

    /// <summary>A certificate that signed itself, with no name but its common name.</summary>
    private static X509Certificate2 SelfSigned(string commonName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(commonName);

        return new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static byte[] FileOf(params X509Certificate2[] certificates) =>
        new X509Certificate2Collection(certificates).Export(X509ContentType.Pkcs12, UploadPassword)!;

    /// <summary>The certificate's file as a person has it, with the authorities above it inside.</summary>
    private byte[] FileWithIssuers(X509Certificate2 certificate) =>
        FileOf(certificate, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);

    private static async Task Upload(HttpClient person, byte[] file) =>
        (await person.PostAsJsonAsync("Register/UploadClientCertificate", Convert.ToBase64String(file))).StatusCode.ShouldBe(HttpStatusCode.OK);

    private static Task<HttpResponseMessage> AskToKeep(HttpClient person, string password = UploadPassword) =>
        person.PostAsJsonAsync($"{Mine}/keep-uploaded", new MyCertificateKeep { Password = password });

    private static async Task<HttpResponseMessage> UploadAndAskToKeep(HttpClient person, byte[] file)
    {
        await Upload(person, file);

        return await AskToKeep(person);
    }

    private static async Task<MyCertificate> Keep(HttpClient person, byte[] file)
    {
        var response = await UploadAndAskToKeep(person, file);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        body.ShouldNotContain("PRIVATE");

        return JsonSerializer.Deserialize<MyCertificate>(body, Web)!;
    }

    private static async Task Use(HttpClient person, MyCertificate certificate) =>
        (await person.PostAsync($"{Mine}/{certificate.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

    private async Task NothingShouldBeKept()
    {
        (await Rows()).ShouldBe(0);
        _certificateKeys.Stored.ShouldBeEmpty();
    }

    /// <summary>
    /// Until this is disposed the table can be read and nothing can be written to it, so a request stops between
    /// storing its key and recording its certificate.
    /// </summary>
    private async Task<NpgsqlConnection> HoldRecording()
    {
        var connection = new NpgsqlConnection(fixture.OwnerConnectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "BEGIN; LOCK TABLE udaped.account_certificate IN SHARE ROW EXCLUSIVE MODE";
        await command.ExecuteNonQueryAsync();

        return connection;
    }

    private async Task UntilKeysAreStored(int count)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        while (_certificateKeys.Stored.Count < count)
        {
            await Task.Delay(20, patience.Token);
        }
    }

    [Theory]
    [InlineData(CertificateKeys.Rsa2048)]
    [InlineData(CertificateKeys.EcdsaP256)]
    [InlineData(CertificateKeys.EcdsaP384)]
    [MlDsaInlineData(CertificateKeys.MlDsa87)]
    public async Task AnUploadedCertificateIsKeptThenUsedAndDownloadedLikeTheOthers(string keyAlgorithm)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        using var certificate = MadeElsewhere("My own file", keyAlgorithm);

        var kept = await Keep(person, FileWithIssuers(certificate));

        kept.Active.ShouldBeTrue();
        var listed = (await List(person)).Single(mine => mine.Id == kept.Id);

        foreach (var told in new[] { kept, listed })
        {
            told.Uploaded.ShouldBeTrue();
            told.Active.ShouldBeTrue();
            told.Label.ShouldBe("My own file");
            told.Thumbprint.ShouldBe(certificate.Thumbprint);
            told.SerialNumber.ShouldBe(certificate.SerialNumber);
            told.KeyAlgorithm.ShouldBe(keyAlgorithm);
            told.Profile.ShouldBeEmpty();
            told.State.ShouldBe(MyCertificate.Issued);
            told.Renewal.ShouldBeNull();
            told.SubjectAltName.ShouldBe(UploadedName);
            // Only the URI names: they are what a UDAP client goes by.
            told.SubjectAltNames.ShouldBe([new CertificateName("uri", UploadedName), new CertificateName("uri", UploadedName + "/second")]);
        }

        (await List(person)).Single(mine => mine.Id == issued.Id).Uploaded.ShouldBeFalse();
        (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint);

        // Another certificate takes its place in the session, and it comes back without the file.
        await Use(person, issued);
        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);
        await Use(person, kept);
        (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint);
        (await person.GetFromJsonAsync<List<string>>("Infrastructure/ResolveAiaIntermediates"))!
            .ShouldBe([Convert.ToBase64String(_sigyll.Authority.Intermediate.RawData)]);

        var download = await Download(person, kept.Id);
        download.StatusCode.ShouldBe(HttpStatusCode.OK);
        Pkcs12Reading.Open(await download.Content.ReadAsByteArrayAsync(), FilePassword)
            .ShouldHoldItsKeyAndIssuers(certificate.ExportCertificatePem(), _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
    }

    [Fact]
    public async Task AWrongPasswordKeepsNothingAndLeavesTheSessionsCertificate()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        await Use(person, issued);
        using var certificate = MadeElsewhere();
        await Upload(person, FileWithIssuers(certificate));

        (await AskToKeep(person, "not-the-password")).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        (await List(person)).ShouldHaveSingleItem().Id.ShouldBe(issued.Id);
        _certificateKeys.Stored.ShouldHaveSingleItem();
        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);
    }

    [Fact]
    public async Task OnlyAFileThePersonUploadedIsKept()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await AskToKeep(person)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        // A packaged test certificate is everyone's: loading it is not uploading it.
        using var packaged = SelfSigned("packaged");
        var name = PrePackagedClientCerts.Entries[0].CertificateName;
        await File.WriteAllBytesAsync(Path.Combine(_packaged, Path.GetFileName(name)), packaged.Export(X509ContentType.Pkcs12, "udap-test"));
        (await person.PutAsJsonAsync("Register/UploadTestClientCertificate", name)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).Thumbprint.ShouldBe(packaged.Thumbprint);

        (await AskToKeep(person, "udap-test")).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        await NothingShouldBeKept();
    }

    [Fact]
    public async Task AFileThatIsTooLargeOrHoldsNoKeyIsNotKept()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await UploadAndAskToKeep(person, new byte[AccountCertificateService.MaxUploadedBytes + 1])).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await UploadAndAskToKeep(person, FileOf(_sigyll.Authority.Intermediate))).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        await NothingShouldBeKept();
    }

    [Fact]
    public async Task AVisitorHasNowhereToKeepACertificate()
    {
        var server = await ConnectedServer();
        using var visitor = server.Visitor();
        using var certificate = MadeElsewhere();

        (await UploadAndAskToKeep(visitor, FileWithIssuers(certificate))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        await NothingShouldBeKept();
    }

    [Fact]
    public async Task KeepingTheSameFileAgainGivesBackTheOneThatIsKept()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        var file = FileWithIssuers(certificate);

        var first = await Keep(person, file);
        var second = await Keep(person, file);

        second.Id.ShouldBe(first.Id);
        second.Active.ShouldBeTrue();
        (await Rows()).ShouldBe(1);
        _certificateKeys.Stored.ShouldHaveSingleItem();
        _certificateKeys.Disabled.ShouldBeEmpty();
    }

    [Fact]
    public async Task TheSameFileKeptFromTwoTabsAtOnceIsKeptOnceAndTheSpareKeyIsDisabled()
    {
        var server = await ConnectedServer();
        var subject = Person();
        using var oneTab = server.SignedIn(subject);
        using var otherTab = server.SignedIn(subject);
        using var certificate = MadeElsewhere();
        var file = FileWithIssuers(certificate);
        Task<MyCertificate> one, other;

        await using (await HoldRecording())
        {
            // Both have looked, found nothing kept, and stored a key before either is recorded.
            one = Keep(oneTab, file);
            await UntilKeysAreStored(1);
            other = Keep(otherTab, file);
            await UntilKeysAreStored(2);
        }

        (await one).Id.ShouldBe((await other).Id);
        (await Rows()).ShouldBe(1);
        _certificateKeys.Disabled.ShouldHaveSingleItem();
        // The key that was left is the one the record names.
        (await Download(oneTab, (await one).Id)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TwoPeopleMayKeepTheSameFileAndEachHasTheirOwn()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        var file = FileWithIssuers(certificate);

        var alices = await Keep(alice, file);
        var bobs = await Keep(bob, file);

        bobs.Id.ShouldNotBe(alices.Id);
        _certificateKeys.Stored.Count.ShouldBe(2);
        (await bob.PostAsync($"{Mine}/{alices.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await bob.DeleteAsync($"{Mine}/{alices.Id}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        // One of them deleting theirs takes nothing from the other.
        (await alice.DeleteAsync($"{Mine}/{alices.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        await Use(bob, bobs);
        (await Loaded(bob)).Thumbprint.ShouldBe(certificate.Thumbprint);
    }

    [Fact]
    public async Task UploadedAndIssuedCertificatesEachHaveALimitOfTheirOwn()
    {
        var server = await ConnectedServer(maxPerAccount: 1, maxUploadedPerAccount: 1);
        using var person = server.SignedIn(Person());
        // An expired one counts like any other: what is limited is how many keys are kept.
        using var first = MadeElsewhere("first", daysLeft: -2);
        using var second = MadeElsewhere("second");

        var kept = await Keep(person, FileWithIssuers(first));
        await Order(person);

        (await Ask(person, "One too many")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var refused = await UploadAndAskToKeep(person, FileWithIssuers(second));
        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldContain("already keep 1 uploaded");
        (await Rows()).ShouldBe(2);
        _certificateKeys.Stored.Count.ShouldBe(2);

        // The one that is kept is still found, and deleting it makes room.
        (await Keep(person, FileWithIssuers(first))).Id.ShouldBe(kept.Id);
        (await person.DeleteAsync($"{Mine}/{kept.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await Keep(person, FileWithIssuers(second))).Thumbprint.ShouldBe(second.Thumbprint);
    }

    [Theory]
    [InlineData("revoke")]
    [InlineData("renew")]
    public async Task AnUploadedCertificateIsNotSigyllsToRevokeOrRenew(string action)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        var kept = await Keep(person, FileWithIssuers(certificate));
        var calls = _sigyll.ApiCalls;

        var response = await person.PostAsync($"{Mine}/{kept.Id}/{action}", null);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldContain($"cannot {action} it");
        _sigyll.ApiCalls.ShouldBe(calls);
        _sigyll.RevokesAsked.ShouldBeEmpty();

        var after = (await List(person)).ShouldHaveSingleItem();
        after.State.ShouldBe(MyCertificate.Issued);
        after.Thumbprint.ShouldBe(certificate.Thumbprint);
        after.Active.ShouldBeTrue();
        _certificateKeys.Stored.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task AnUploadedCertificateStillInDateIsDeletedWithItsKeyAndLeavesTheSession()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        var kept = await Keep(person, FileWithIssuers(certificate));
        kept.State.ShouldBe(MyCertificate.Issued);

        (await person.DeleteAsync($"{Mine}/{kept.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await List(person)).ShouldBeEmpty();
        _certificateKeys.Destroyed.ShouldBe(_certificateKeys.Stored.Keys);
        _sigyll.RevokesAsked.ShouldBeEmpty();
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        // The uploaded file went from the session too: it is not there to be kept again.
        (await AskToKeep(person)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task DeletingAnUploadedCertificateThatIsNotInUseLeavesTheSessionAlone()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        using var certificate = MadeElsewhere();
        var kept = await Keep(person, FileWithIssuers(certificate));
        await Use(person, issued);

        (await person.DeleteAsync($"{Mine}/{kept.Id}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);
        (await List(person)).ShouldHaveSingleItem().Active.ShouldBeTrue();
    }

    [Fact]
    public async Task AnUploadIsFiledUnderTheTrustDomainOfThePersonsCertificatesFromTheSameIssuer()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var newcomer = server.SignedIn(Person());
        await Order(person);
        using var sameIssuer = MadeElsewhere();
        using var stranger = SelfSigned("stranger");

        (await Keep(person, FileWithIssuers(sameIssuer))).TrustDomain.ShouldBe(Domain);
        (await Keep(person, FileOf(stranger))).TrustDomain.ShouldBeEmpty();
        // It is told from the person's own certificates, never from someone else's.
        (await Keep(newcomer, FileWithIssuers(sameIssuer))).TrustDomain.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnExpiredUploadIsKeptAndShownAsExpiredWithNothingSaidAboutRenewingIt()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere(daysLeft: -2);

        var kept = await Keep(person, FileWithIssuers(certificate));

        foreach (var told in new[] { kept, (await List(person)).ShouldHaveSingleItem() })
        {
            told.State.ShouldBe(MyCertificate.Expired);
            told.Renewal.ShouldBeNull();
            told.Active.ShouldBeTrue();
        }

        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Expired);
    }

    [Fact]
    public async Task AKeptCertificateLeavesTheSessionAtSignOutAndStaysInTheAccount()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        var kept = await Keep(person, FileWithIssuers(certificate));

        // The provider is not there to sign out at in a test; the session is cleared before it is asked.
        try
        {
            await person.GetAsync("account/sign-out");
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or IOException)
        {
        }

        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await List(person)).ShouldHaveSingleItem().Active.ShouldBeFalse();
        await Use(person, kept);
        (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint);
    }

    [Fact]
    public async Task AnotherPersonInTheSameBrowserInheritsNeitherAKeptCertificateNorItsFile()
    {
        var server = await ConnectedServer();
        using var browser = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        await Keep(browser, FileWithIssuers(certificate));

        BecomeInTheSameBrowser(browser, Person());

        (await AskToKeep(browser)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Loaded(browser)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await List(browser)).ShouldBeEmpty();
    }

    [Fact]
    public async Task ACertificateWithoutAUriNameIsKeptWithoutOne()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = SelfSigned("no names");

        var kept = await Keep(person, FileOf(certificate));

        foreach (var told in new[] { kept, (await List(person)).ShouldHaveSingleItem() })
        {
            told.SubjectAltName.ShouldBeEmpty();
            told.SubjectAltNames.ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task ACommonNameLongerThanALabelIsCutWithoutSplittingACharacter()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        // The last character that would fit is written as two UTF-16 units, and only the first of them fits.
        var fits = new string('a', MyCertificateRequest.MaxLabelLength - 1);
        using var certificate = SelfSigned(fits + "\U0001F511");

        var response = await UploadAndAskToKeep(person, FileOf(certificate));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await List(person)).ShouldHaveSingleItem().Label.ShouldBe(fits);
    }

    [Fact]
    public async Task AFileWithTwoKeysIsKeptAsTheCertificateTheSessionSignsWith()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var one = MadeElsewhere("one");
        using var two = MadeElsewhere("two");

        var kept = await Keep(person, FileOf(one, two));

        (await Loaded(person)).Thumbprint.ShouldBe(kept.Thumbprint);
    }

    [Fact]
    public async Task WhenTheVaultTakesNoKeyNothingIsKeptAndTheFileStaysLoaded()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        using var certificate = MadeElsewhere();
        await Upload(person, FileWithIssuers(certificate));
        await person.PostAsJsonAsync("Register/ValidateCertificate", UploadPassword);
        _certificateKeys.TakesOnly = 0;

        (await AskToKeep(person)).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        await NothingShouldBeKept();
        (await Loaded(person)).Thumbprint.ShouldBe(certificate.Thumbprint);
    }

    [Fact]
    public async Task WhenThePersonLeavesBeforeTheCertificateIsRecordedItsKeyIsDisabled()
    {
        var server = await ConnectedServer();
        var subject = Person();
        using var certificate = MadeElsewhere();
        using var gone = new CancellationTokenSource();
        var certificates = server.Services.GetRequiredService<AccountCertificateService>();

        await using (await HoldRecording())
        {
            var keeping = certificates.KeepUploadedAsync(
                new CertificateOwner(TestSignIn.Issuer, subject, subject), FileWithIssuers(certificate), UploadPassword, gone.Token);
            await UntilKeysAreStored(1);
            await gone.CancelAsync();
            await Should.ThrowAsync<Exception>(keeping);
        }

        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.ShouldBe(_certificateKeys.Stored.Keys);
    }

    [Fact]
    public async Task TheDatabaseHoldsASerialNumberOnceAmongIssuedAndAnUploadOncePerPerson()
    {
        var server = await ConnectedServer();
        var (alice, bob) = (Person(), Person());
        using var person = server.SignedIn(alice);
        var store = new AccountCertificateStore(fixture.Database);
        var issued = (await store.GetAsync(TestSignIn.Issuer, alice, (await Order(person)).Id)).ShouldNotBeNull();

        Task Record(string subject, bool uploaded) =>
            store.InsertAsync(TestSignIn.Issuer, subject, issued with { Id = Guid.NewGuid(), Uploaded = uploaded });

        async Task ShouldBreak(string index, Task recording)
        {
            var refused = await Should.ThrowAsync<PostgresException>(recording);
            refused.SqlState.ShouldBe(PostgresErrorCodes.UniqueViolation);
            refused.ConstraintName.ShouldBe(index);
        }

        await ShouldBreak("account_certificate_serial_number", Record(bob, uploaded: false));

        // An upload may have a serial number that was issued here, and two people may have the same upload.
        await Record(alice, uploaded: true);
        await Record(bob, uploaded: true);
        await ShouldBreak("account_certificate_uploaded", Record(alice, uploaded: true));
        (await Rows()).ShouldBe(3);
    }
}
