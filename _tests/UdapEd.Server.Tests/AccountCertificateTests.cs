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
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Npgsql;
using Shouldly;
using UdapEd.Server.Admin;
using UdapEd.Server.Certificates;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>
/// A signed-in person's own client certificates, end to end: the server makes the key, a stand-in for Sigyll
/// signs a real certificate for the signing request it is sent, and the certificate becomes the client
/// certificate of the browser session the same way an uploaded file does.
/// </summary>
[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public partial class AccountCertificateTests(DatabaseFixture fixture) : IAsyncLifetime
{
    private const string Mine = "api/my-certificates";
    private const string Domain = "udap://test-community";
    private const string Profile = "UDAP client";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private readonly MemoryVault _certificateKeys = new();
    private readonly MemoryVault _sigyllKeys = new();
    private readonly FakeSigyll _sigyll = new();
    private readonly List<WebApplicationFactory<Program>> _factories = [];
    private readonly string _packaged = Directory.CreateTempSubdirectory("udaped-packaged-").FullName;

    public async Task InitializeAsync()
    {
        // Each test starts with no certificates, no client key and no saved connection; the tables are shared by the collection.
        await using var owner = NpgsqlDataSource.Create(fixture.OwnerConnectionString);
        await using var command = owner.CreateCommand(
            "DELETE FROM udaped.account_certificate; DELETE FROM udaped.account_certificate_set; DELETE FROM udaped.api_client_key; DELETE FROM udaped.sigyll_connection");
        await command.ExecuteNonQueryAsync();

        _sigyll.Grants.Add((Domain, Profile));
    }

    public async Task DisposeAsync()
    {
        foreach (var factory in _factories)
        {
            await factory.DisposeAsync();
        }

        _sigyll.Authority.Dispose();
        Directory.Delete(_packaged, recursive: true);
    }

    private static string Person() => "person-" + Guid.NewGuid().ToString("N");

    /// <summary>A server that calls the stand-in for Sigyll, with an administrator's key already registered there.</summary>
    /// <param name="readyMade">The recipe a person's ready-made certificates are made from; null for a server that is not set up for them.</param>
    private async Task<WebApplicationFactory<Program>> ConnectedServer(
        int? maxPerAccount = null, bool connect = true, int? maxSets = null, string? readyMade = null, int? renewalNoticeDays = null,
        int? validityDays = null, int? maxUploadedPerAccount = null)
    {
        var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SigyllApi:BaseAddress", FakeSigyll.Address);
            builder.UseSetting("SigyllApi:ClientId", _sigyll.ClientId);

            if (maxPerAccount is { } max)
            {
                builder.UseSetting("AccountCertificates:MaxPerAccount", max.ToString());
            }

            if (maxUploadedPerAccount is { } maxUploaded)
            {
                builder.UseSetting("AccountCertificates:MaxUploadedPerAccount", maxUploaded.ToString());
            }

            if (maxSets is { } sets)
            {
                builder.UseSetting("AccountCertificates:MaxSetsPerAccount", sets.ToString());
            }

            if (renewalNoticeDays is { } days)
            {
                builder.UseSetting("AccountCertificates:RenewalNoticeDays", days.ToString());
            }

            if (validityDays is { } lifetime)
            {
                builder.UseSetting("AccountCertificates:ValidityDays", lifetime.ToString());
            }

            // Always set, to nothing when there is no ready-made set: the server under test also reads the
            // developer's own user secrets, and what is set there must not decide a test.
            builder.UseSetting("AccountCertificates:ReadyMade:TrustDomainId", readyMade == null ? string.Empty : FakeSigyll.TrustDomainId(Domain));
            builder.UseSetting("AccountCertificates:ReadyMade:RecipeId", readyMade == null ? string.Empty : FakeSigyll.RecipeId(readyMade));

            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<PrivateKeyVaults>();
                services.AddSingleton(new PrivateKeyVaults(new Dictionary<string, IPrivateKeyVault>
                {
                    [ApiClientKeyService.Sigyll] = _sigyllKeys,
                    [ApiClientKeyService.Accounts] = new MemoryVault(),
                    [AccountCertificateService.VaultPurpose] = _certificateKeys
                }));
                services.AddSingleton<TimeProvider>(_sigyll.Clock);
                services.AddHttpClient(SigyllClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _sigyll);
                services.RemoveAll<PackagedCertificates>();
                services.AddSingleton(new PackagedCertificates(_packaged));
            });
        });
        _factories.Add(factory);

        if (connect)
        {
            using var admin = factory.SignedIn("admin-" + Guid.NewGuid().ToString("N"), "admin");
            var key = (await (await admin.PostAsync("api/admin/sigyll-keys", null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
            (await admin.PostAsync($"api/admin/sigyll-keys/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
            _sigyll.RegisteredKeys.Add(key.PublicJwk);
        }

        return factory;
    }

    /// <summary>The name a person would get by pressing Tab at udaped.fhirlabs.net after calling the certificate "My laptop".</summary>
    private const string Name = "https://udaped.fhirlabs.net/client/my-laptop";

    private static Task<HttpResponseMessage> Ask(
        HttpClient person, string label = "My laptop", string profile = Profile, bool showMechanics = false,
        IReadOnlyList<string>? names = null, int? validityDays = null, string? keyAlgorithm = null) =>
        person.PostAsJsonAsync(Mine, new MyCertificateRequest
        {
            TrustDomainId = FakeSigyll.TrustDomainId(Domain), ProfileId = FakeSigyll.ProfileId(profile), Label = label,
            SubjectAltNames = [.. names ?? [Name]], ValidityDays = validityDays, KeyAlgorithm = keyAlgorithm, ShowMechanics = showMechanics
        });

    /// <summary>
    /// Nothing that could be used again is in what goes to the page: no access token, no whole JWT (so no
    /// signature of an assertion or a proof), and no private key in any form the vault holds it in.
    /// </summary>
    private void ShouldHoldNothingToUseAgain(string said)
    {
        _sigyll.TokensGiven.ShouldNotBeEmpty();
        _sigyll.TokensGiven.ShouldAllBe(token => !said.Contains(token));
        // Every assertion, proof and token is a JWT, and a JWT's header starts like this.
        said.ShouldNotMatch(JwtShape.Pattern);
        said.ShouldNotContain("PRIVATE KEY", Case.Sensitive);

        foreach (var pem in _certificateKeys.Stored.Values.Concat(_sigyllKeys.Stored.Values))
        {
            // The key itself, whatever is written around it: the first line of its base64 is enough to know it by.
            var firstLine = pem.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[1];
            said.ShouldNotContain(firstLine);
        }
    }

    private static async Task<MyCertificate> Order(
        HttpClient person, string label = "My laptop", int? validityDays = null, string? keyAlgorithm = null)
    {
        var response = await Ask(person, label, validityDays: validityDays, keyAlgorithm: keyAlgorithm);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<MyCertificate>(body, Web)!;
    }

    private static async Task<List<MyCertificate>> List(HttpClient person) =>
        (await person.GetFromJsonAsync<List<MyCertificate>>(Mine))!;

    private static async Task<CertificateStatusViewModel> Loaded(HttpClient person) =>
        (await person.GetFromJsonAsync<CertificateStatusViewModel>("Register/IsClientCertificateLoaded", Web))!;

    private async Task<long> Rows()
    {
        await using var command = fixture.Database.Source.CreateCommand("SELECT count(*) FROM udaped.account_certificate");

        return (long)(await command.ExecuteScalarAsync())!;
    }

    [Fact]
    public async Task AnOrderMakesTheKeyHereAndSendsSigyllOnlyASigningRequest()
    {
        var server = await ConnectedServer();
        var subject = Person();
        using var person = server.SignedIn(subject);

        var response = await Ask(person, "My laptop");
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        var issued = JsonSerializer.Deserialize<MyCertificate>(body, Web)!;

        // The name is the server's own: this UdapEd's address, then the certificate's id. The person typed none of it.
        issued.SubjectAltName.ShouldBe(Name);
        issued.Label.ShouldBe("My laptop");
        issued.State.ShouldBe(MyCertificate.Issued);
        issued.KeyAlgorithm.ShouldBe(CertificateKeys.EcdsaP384);
        issued.TrustDomain.ShouldBe(Domain);
        issued.Profile.ShouldBe(Profile);

        // What Sigyll was sent: a signing request and no key to make, the generated name, who asked, a key for a retry.
        var order = _sigyll.LastOrder.ShouldNotBeNull();
        order.TryGetProperty("keyAlgorithm", out _).ShouldBeFalse();
        order.TryGetProperty("p12Password", out _).ShouldBeFalse();
        order.GetRawText().ShouldNotContain("PRIVATE");
        order.GetProperty("requester").GetString().ShouldBe($"{subject}@example.org");
        var sent = order.GetProperty("subjectAltNames").EnumerateArray().ShouldHaveSingleItem();
        sent.GetProperty("type").GetString().ShouldBe("uri");
        sent.GetProperty("value").GetString().ShouldBe(issued.SubjectAltName);
        _sigyll.LastIdempotencyKey.ShouldBe(AccountCertificateService.IdempotencyKey(issued.Id));

        var request = CertificateRequest.LoadSigningRequestPem(
            order.GetProperty("csr").GetString()!, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        request.SubjectName.Name.ShouldBe("CN=My laptop");
        var asked = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().ShouldHaveSingleItem();
        asked.Format(false).ShouldContain(issued.SubjectAltName);

        // The certificate is a real one for that request's key, with the name, under the stand-in's intermediate.
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem);
        certificate.Thumbprint.ShouldBe(issued.Thumbprint);
        certificate.SerialNumber.ShouldBe(issued.SerialNumber);
        certificate.Issuer.ShouldBe(_sigyll.Authority.Intermediate.Subject);
        certificate.PublicKey.ExportSubjectPublicKeyInfo().ShouldBe(request.PublicKey.ExportSubjectPublicKeyInfo());

        // The private key is in the vault for these keys and nowhere in the answer; the database has only the reference.
        body.ShouldNotContain("PRIVATE");
        var stored = _certificateKeys.Stored.ShouldHaveSingleItem();
        _certificateKeys.Disabled.ShouldBeEmpty();
        _sigyllKeys.Stored.Keys.ShouldNotContain(stored.Key);
        using var key = ECDsa.Create();
        key.ImportFromPem(stored.Value);
        key.ExportSubjectPublicKeyInfo().ShouldBe(certificate.PublicKey.ExportSubjectPublicKeyInfo());

        await using var command = fixture.Database.Source.CreateCommand(
            "SELECT issuer, subject, vault_reference, serial_number, state, chain_pem FROM udaped.account_certificate WHERE id = $1");
        command.Parameters.AddWithValue(issued.Id);
        await using var reader = await command.ExecuteReaderAsync();
        (await reader.ReadAsync()).ShouldBeTrue();
        reader.GetString(0).ShouldBe(TestSignIn.Issuer);
        reader.GetString(1).ShouldBe(subject);
        reader.GetString(2).ShouldBe(stored.Key);
        reader.GetString(3).ShouldBe(issued.SerialNumber);
        reader.GetString(4).ShouldBe("issued");
        reader.GetString(5).ShouldBe(_sigyll.Authority.ChainPem);
    }

    [Fact]
    public async Task AnOrderThatAsksIsShownHowItWentWithoutAnythingThatCouldBeUsedAgain()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        // Whatever token the server holds has run out, so this order has to ask for one.
        _sigyll.Clock.Now += TimeSpan.FromHours(1);

        var response = await Ask(person, "My laptop", showMechanics: true);
        var said = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, said);
        var issued = JsonSerializer.Deserialize<MyCertificate>(said, Web)!;
        var mechanics = issued.Mechanics.ShouldNotBeNull();

        // The key pair: which kind, and where the private key went. Never the key.
        mechanics.Key.Single(f => f.Name == "Algorithm").Value.ShouldBe(CertificateKeys.EcdsaP384);
        mechanics.Key.Single(f => f.Name == "Private key").Value.ShouldContain("key vault");

        // The signing request, read apart, and as it was sent.
        var request = mechanics.SigningRequest.ShouldNotBeNull();
        request.Pem.ShouldBe(_sigyll.LastOrder!.Value.GetProperty("csr").GetString()!.Trim());
        request.Fields.Single(f => f.Name == "Subject").Value.ShouldBe("CN=My laptop");
        request.Fields.Single(f => f.Name == "Subject alternative name").Value.ShouldBe("URI: " + issued.SubjectAltName);
        request.Fields.Single(f => f.Name == "Public key").Value.ShouldBe("ECDSA, curve P-384");
        request.Fields.Single(f => f.Name == "Signature algorithm").Value.ShouldBe("ECDSA with SHA-384");

        // What went to Sigyll, in order: a token because none was held, the check of what may be asked for, the order.
        mechanics.Exchanges.Select(e => $"{e.Step} {e.Method} {new Uri(e.Address).AbsolutePath}")
            .ShouldBe(["token POST /connect/token", "api GET /api/v1/profiles", "api POST /api/v1/certificates"]);
        mechanics.Exchanges.Select(e => e.Status).ShouldBe([200, 200, 201]);
        mechanics.Exchanges[0].Jwts.Select(j => j.Kind).Take(2).ShouldBe([SigyllShownJwt.Assertion, SigyllShownJwt.Proof]);
        mechanics.Exchanges[0].ResponseBody.ShouldNotBeNull().ShouldContain("(not shown)");

        var order = mechanics.Exchanges[2];
        order.RequestHeaders.Single(h => h.Name == "Idempotency-Key").Value.ShouldBe(AccountCertificateService.IdempotencyKey(issued.Id));
        order.RequestHeaders.Single(h => h.Name == "Authorization").Value.ShouldStartWith("DPoP (");
        order.RequestHeaders.Single(h => h.Name == "DPoP").Value.ShouldNotContain(".");
        order.Jwts.ShouldHaveSingleItem().Claims.ShouldContain("\"ath\"");
        var sent = JsonDocument.Parse(order.RequestBody.ShouldNotBeNull()).RootElement;
        sent.GetProperty("trustDomainId").GetString().ShouldBe(FakeSigyll.TrustDomainId(Domain));
        sent.GetProperty("profileId").GetString().ShouldBe(FakeSigyll.ProfileId(Profile));
        sent.GetProperty("csr").GetString()!.Trim().ShouldBe(request.Pem);
        order.ResponseBody.ShouldNotBeNull().ShouldContain("BEGIN CERTIFICATE");

        // The certificate that came back, and the two authorities above it, the issuer first.
        var certificate = mechanics.Certificate.ShouldNotBeNull();
        certificate.Fields.Single(f => f.Name == "Serial number").Value.ShouldBe(issued.SerialNumber);
        certificate.Fields.Single(f => f.Name == "Subject alternative name").Value.ShouldBe("URI: " + issued.SubjectAltName);
        certificate.Fields.Single(f => f.Name == "Issuer").Value.ShouldBe(_sigyll.Authority.Intermediate.Subject);
        certificate.Chain.Select(c => c.Subject).ShouldBe([_sigyll.Authority.Intermediate.Subject, _sigyll.Authority.Root.Subject]);
        certificate.Chain.ShouldAllBe(c => c.Linked);
        certificate.Chain.Select(c => c.Root).ShouldBe([false, true]);

        ShouldHoldNothingToUseAgain(said);

        // The next order uses the token the server now holds, and says so by showing no token request.
        var second = JsonSerializer.Deserialize<MyCertificate>(await (await Ask(person, "Second", showMechanics: true)).Content.ReadAsStringAsync(), Web)!;
        second.Mechanics.ShouldNotBeNull().Exchanges.Select(e => e.Step).ShouldBe(["api", "api"]);

        // It is given once, with the order that asked. An order that does not ask gets none, and none is kept.
        (await (await Ask(person, "Third")).Content.ReadAsStringAsync()).ShouldNotContain("mechanics");
        (await person.GetStringAsync(Mine)).ShouldNotContain("mechanics");
        mechanics.Exchanges.Count.ShouldBe(3);
    }

    [Fact]
    public async Task ARefusedOrderThatAsksIsShownHowFarItGot()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Clock.Now += TimeSpan.FromHours(1);
        _sigyll.Instead = request => request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/api/v1/certificates"
            ? _sigyll.Problem(403, "not-granted", "The client may not use this trust domain and profile.", null)
            : null;

        var response = await Ask(person, showMechanics: true);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var refusal = JsonSerializer.Deserialize<MyCertificateRefusal>(said, Web)!;
        refusal.Message.ShouldContain("may not use this trust domain and profile");
        var mechanics = refusal.Mechanics.ShouldNotBeNull();
        mechanics.Key.ShouldNotBeEmpty();
        mechanics.SigningRequest.ShouldNotBeNull();
        mechanics.Exchanges.Select(e => e.Status).ShouldBe([200, 200, 403]);
        mechanics.Exchanges[2].ResponseBody.ShouldNotBeNull().ShouldContain("not-granted");
        mechanics.Certificate.ShouldBeNull();
        ShouldHoldNothingToUseAgain(said);

        // An order refused before anything was made or sent has nothing to show, and is answered with the sentence alone.
        var unnamed = await Ask(person, label: " ", showMechanics: true);
        unnamed.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await unnamed.Content.ReadAsStringAsync()).ShouldNotContain("mechanics");

        // When Sigyll does not let UdapEd sign in, that is as far as it got: no key was made.
        _sigyll.Instead = null;
        _sigyll.RegisteredKeys.Clear();
        _sigyll.Clock.Now += TimeSpan.FromHours(1);
        var notSignedIn = await Ask(person, showMechanics: true);
        var why = await notSignedIn.Content.ReadAsStringAsync();
        var stopped = JsonSerializer.Deserialize<MyCertificateRefusal>(why, Web)!.Mechanics.ShouldNotBeNull();
        stopped.Exchanges.ShouldHaveSingleItem().Status.ShouldBe(401);
        stopped.Key.ShouldBeEmpty();
        stopped.SigningRequest.ShouldBeNull();
        ShouldHoldNothingToUseAgain(why);
    }

    [Fact]
    public async Task ACertificatesDetailsAreReadFromWhatWasRecordedAndOnlyForItsOwner()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());
        using var visitor = server.CreateClient();
        _sigyll.Authority.NamesAddresses = true;
        var issued = await Order(alice);
        var calls = _sigyll.ApiCalls;

        var details = (await alice.GetFromJsonAsync<CertificateDetails>($"{Mine}/{issued.Id}/details", Web))!;

        string Value(string name) => details.Fields.Single(f => f.Name == name).Value;
        Value("Subject").ShouldBe("CN=My laptop");
        Value("Serial number").ShouldBe(issued.SerialNumber);
        Value("Subject alternative name").ShouldBe("URI: " + issued.SubjectAltName);
        Value("Key usage").ShouldBe("digital signature");
        Value("Extended key usage").ShouldBe("client authentication (1.3.6.1.5.5.7.3.2)");
        Value("Basic constraints").ShouldStartWith("Not a certificate authority");
        Value("Revocation list (CRL)").ShouldBe(TestCertificateAuthority.CrlAddress);
        Value("Issuer's certificate (AIA)").ShouldBe(TestCertificateAuthority.IssuerAddress);
        Value("Thumbprint (SHA-1)").ShouldBe(issued.Thumbprint);
        details.Chain.Select(c => c.Issued).ShouldBe(["CN=My laptop", _sigyll.Authority.Intermediate.Subject]);
        // Read from the database, not asked of Sigyll again.
        _sigyll.ApiCalls.ShouldBe(calls);

        // To anyone else the certificate is not there, and so is one that never was.
        (await bob.GetAsync($"{Mine}/{issued.Id}/details")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await alice.GetAsync($"{Mine}/{Guid.NewGuid()}/details")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await visitor.GetAsync($"{Mine}/{issued.Id}/details")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // A revoked certificate can still be read.
        (await alice.PostAsync($"{Mine}/{issued.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await alice.GetAsync($"{Mine}/{issued.Id}/details")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task APersonSeesOnlyTheirOwnCertificatesNewestFirst()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());

        var first = await Order(alice, "First");
        _sigyll.Clock.Now += TimeSpan.FromMinutes(1);
        var second = await Order(alice, "Second");
        var bobs = await Order(bob, "Bob's");

        (await List(alice)).Select(c => c.Id).ShouldBe([second.Id, first.Id]);
        (await List(bob)).Select(c => c.Id).ShouldBe([bobs.Id]);

        // Someone else's certificate is, to this person, not there: not to use, not to revoke.
        (await bob.PostAsync($"{Mine}/{first.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await bob.PostAsync($"{Mine}/{first.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await bob.PostAsync($"{Mine}/{Guid.NewGuid()}/use", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Loaded(bob)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        _sigyll.Revoked.ShouldBeEmpty();
        _certificateKeys.Disabled.ShouldBeEmpty();
        (await List(alice)).ShouldAllBe(c => c.State == MyCertificate.Issued);
    }

    [Fact]
    public async Task UsingACertificateMakesItTheSessionsClientCertificateWithItsKeyAndIssuer()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);

        var response = await person.PostAsync($"{Mine}/{issued.Id}/use", null);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        body.ShouldNotContain("PRIVATE");
        var status = JsonSerializer.Deserialize<CertificateStatusViewModel>(body, Web)!;

        status.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        status.Thumbprint.ShouldBe(issued.Thumbprint);
        status.SubjectAltNames.ShouldBe([issued.SubjectAltName]);
        status.DistinguishedName.ShouldBe("CN=My laptop");
        status.Issuer.ShouldBe("Fake Sigyll Intermediate");
        status.UserSuppliedCertificate.ShouldBeFalse();

        // The endpoint every page asks opens the session's certificate with its key: it is the one just used.
        var loaded = await Loaded(person);
        loaded.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        loaded.Thumbprint.ShouldBe(issued.Thumbprint);
        (await List(person)).ShouldHaveSingleItem().Active.ShouldBeTrue();

        // The chain Sigyll returned is what the session can put in x5c: the intermediate, and never the root.
        var included = (await person.GetFromJsonAsync<List<string>>("Infrastructure/ResolveAiaIntermediates"))!;
        included.ShouldBe([Convert.ToBase64String(_sigyll.Authority.Intermediate.RawData)]);

        // The code that signs finds it: a software statement is signed, with the certificate and its issuer in x5c.
        var statement = await person.PostAsJsonAsync("Register/BuildSoftwareStatement/ClientCredentials?alg=ES384", new
        {
            client_name = "test", grant_types = new[] { "client_credentials" }, token_endpoint_auth_method = "private_key_jwt",
            scope = "system/*.read", iss = issued.SubjectAltName, sub = issued.SubjectAltName, aud = "https://server.example/register"
        });
        statement.StatusCode.ShouldBe(HttpStatusCode.OK, await statement.Content.ReadAsStringAsync());
        using var header = JsonDocument.Parse((await statement.Content.ReadFromJsonAsync<RawSoftwareStatementAndHeader>(Web))!.Header);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem);
        header.RootElement.GetProperty("alg").GetString().ShouldBe("ES384");
        header.RootElement.GetProperty("x5c").EnumerateArray().Select(c => c.GetString()).ShouldBe(
            [Convert.ToBase64String(certificate.RawData), Convert.ToBase64String(_sigyll.Authority.Intermediate.RawData)]);
    }

    [Fact]
    public async Task RevokingTellsSigyllAndKeepsTheKeyAndTheSessionsCertificate()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        (await person.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Positive);

        var response = await person.PostAsync($"{Mine}/{issued.Id}/revoke", null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        var revoked = (await response.Content.ReadFromJsonAsync<MyCertificate>())!;

        revoked.State.ShouldBe(MyCertificate.Revoked);
        revoked.RevokedAt.ShouldNotBeNull();
        _sigyll.Revoked.ShouldBe([issued.SerialNumber]);
        // The key stays, and the session goes on signing with the certificate: a server refusing a revoked
        // certificate can only be shown with the key in hand.
        _certificateKeys.Disabled.ShouldBeEmpty();
        _certificateKeys.Destroyed.ShouldBeEmpty();
        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);
        var listed = (await List(person)).ShouldHaveSingleItem();
        listed.State.ShouldBe(MyCertificate.Revoked);
        listed.Active.ShouldBeTrue();

        // It can be put in a session again, and revoking it again asks Sigyll nothing.
        var again = await person.PostAsync($"{Mine}/{issued.Id}/use", null);
        again.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await again.Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web))!.Thumbprint.ShouldBe(issued.Thumbprint);
        (await person.PostAsync($"{Mine}/{issued.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        _sigyll.Revoked.Count.ShouldBe(1);
    }

    [Fact]
    public async Task RevokingAnotherCertificateLeavesTheSessionsCertificateAlone()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var used = await Order(person, "In use");
        var other = await Order(person, "Spare");
        (await person.PostAsync($"{Mine}/{used.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await person.PostAsync($"{Mine}/{other.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await Loaded(person)).Thumbprint.ShouldBe(used.Thumbprint);
    }

    [Fact]
    public async Task APersonMayHoldOnlySoManyCertificatesThatAreIssuedAndNotExpired()
    {
        var server = await ConnectedServer(maxPerAccount: 2);
        using var person = server.SignedIn(Person());
        using var someoneElse = server.SignedIn(Person());
        var first = await Order(person, "One");
        await Order(person, "Two");

        var refused = await Ask(person, "Three");
        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldContain("already have 2 certificates");
        _certificateKeys.Stored.Count.ShouldBe(2);

        // The limit is each person's own, and a revoked certificate no longer counts.
        await Order(someoneElse, "Theirs");
        (await person.PostAsync($"{Mine}/{first.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        await Order(person, "Three");

        // Nor does an expired one: the stand-in's certificates last a year.
        (await Ask(person, "Four")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        _sigyll.Clock.Now += TimeSpan.FromDays(366);
        (await List(person)).Where(c => c.State == MyCertificate.Expired).Count().ShouldBe(2);
        await Order(person, "Four");
    }

    [Fact]
    public async Task WhenSigyllRefusesAnOrderNothingIsRecordedAndTheKeyIsDisabled()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Instead = request => request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/api/v1/certificates"
            ? _sigyll.Problem(429, "rate-limited", "Too many certificates.", "This client has had 20 certificates in the last hour.", retryAfterSeconds: 120)
            : null;

        var refused = await Ask(person);
        var said = await refused.Content.ReadAsStringAsync();

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        said.ShouldContain("Try again in 2 minutes");
        // Which limit it was is said in Sigyll's words, the detail included.
        said.ShouldContain("Too many certificates. This client has had 20 certificates in the last hour.");
        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.ShouldBe([_certificateKeys.Stored.Keys.Single()]);
        (await List(person)).ShouldBeEmpty();

        // Any other refusal is passed on in Sigyll's words, with the step that failed, and no token.
        _sigyll.Instead = request => request.Method == HttpMethod.Post
            ? _sigyll.Problem(403, "not-granted", "The client may not use this trust domain and profile.", null)
            : null;
        var notGranted = await Ask(person);
        var why = await notGranted.Content.ReadAsStringAsync();

        notGranted.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        why.ShouldContain("ordering the certificate");
        why.ShouldContain("may not use this trust domain and profile");
        _sigyll.TokensGiven.ShouldAllBe(token => !why.Contains(token) && !said.Contains(token));
        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.Count.ShouldBe(2);
    }

    /// <summary>Something between UdapEd and Sigyll swaps the next signing request sent to this address for one of its own.</summary>
    private void SwapTheSigningRequestSentTo(string path)
    {
        var swapped = false;

        _sigyll.InFront = request =>
        {
            if (!swapped && request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == path)
            {
                swapped = true;
                using var another = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                var order = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(request.Content!.ReadAsStream())!;
                var csr = new CertificateRequest("CN=someone else", another, HashAlgorithmName.SHA384).CreateSigningRequestPem();
                order["csr"] = JsonSerializer.SerializeToElement(csr);
                request.Content = JsonContent.Create(order);
            }

            return null;
        };
    }

    [Fact]
    public async Task ACertificateForADifferentKeyIsNotRecordedAndIsRevokedAtSigyll()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        SwapTheSigningRequestSentTo("/api/v1/certificates");

        var refused = await Ask(person);

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldContain("different key");
        (await Rows()).ShouldBe(0);
        _certificateKeys.Disabled.Count.ShouldBe(1);
        _sigyll.Revoked.Count.ShouldBe(1);
    }

    [Fact]
    public async Task TheCertificateNamesExactlyWhatThePersonTyped()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        // A trailing slash, upper case, another host: none of it is tidied, so a person can make any case they want to test.
        foreach (var name in new[] { "https://Client.Example/Apps/One/", "urn:oid:2.999.1#T-TREAT", Name })
        {
            var response = await Ask(person, names: [name]);
            var body = await response.Content.ReadAsStringAsync();
            response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

            JsonSerializer.Deserialize<MyCertificate>(body, Web)!.SubjectAltName.ShouldBe(name);
            var sent = _sigyll.LastOrder!.Value.GetProperty("subjectAltNames").EnumerateArray().ShouldHaveSingleItem();
            sent.GetProperty("type").GetString().ShouldBe("uri");
            sent.GetProperty("value").GetString().ShouldBe(name);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("client/my-laptop")]
    [InlineData("https://client.example/my laptop")]
    public async Task ANameThatIsNoUriIsRefusedBeforeAKeyIsMadeOrSigyllIsAsked(string name)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var response = await Ask(person, names: [name]);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldContain(SubjectAltNameRules.Problem(name)!);
        _sigyll.LastOrder.ShouldBeNull();
        (await Rows()).ShouldBe(0);
    }

    [Fact]
    public async Task ThePageIsToldWhatToSuggestAndWhatSigyllRequires()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        // Without a prefix from Sigyll the suggestion starts at this UdapEd's own address, and nothing is required.
        var before = (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles"))!;
        before.NamePrefix.ShouldBe("https://localhost/client/");
        before.RequiredPrefixes.ShouldBeEmpty();

        _sigyll.UriPrefixes.Add("https://udaped.fhirlabs.net/client/");
        _sigyll.UriPrefixes.Add("https://second.example/");

        var offer = (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles"))!;
        offer.NamePrefix.ShouldBe("https://udaped.fhirlabs.net/client/");
        offer.RequiredPrefixes.ShouldBe(["https://udaped.fhirlabs.net/client/", "https://second.example/"]);
    }

    [Fact]
    public async Task ANameSigyllDoesNotAllowIsRefusedInSigyllsWordsAndShownInTheMechanics()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.UriPrefixes.Add("https://elsewhere.example/apps/");

        // UdapEd does not judge the name against the prefixes: the person may type anything, and Sigyll says no.
        var response = await Ask(person, showMechanics: true);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var refusal = JsonSerializer.Deserialize<MyCertificateRefusal>(said, Web)!;
        refusal.Message.ShouldStartWith("Sigyll refused while ordering the certificate. Sigyll said: The client may not ask for that name. " +
            "This app may ask only for uri names that start with https://elsewhere.example/apps/. Not allowed: uri 'https://udaped.fhirlabs.net/client/my-laptop'");
        var answer = refusal.Mechanics.ShouldNotBeNull().Exchanges[^1];
        answer.Status.ShouldBe(403);
        answer.ResponseBody.ShouldNotBeNull().ShouldContain("name-not-allowed");
        answer.ResponseBody.ShouldContain("This app may ask only for uri names that start with https://elsewhere.example/apps/");
        (await Rows()).ShouldBe(0);
        ShouldHoldNothingToUseAgain(said);
    }

    [Fact]
    public async Task AKindTheTrustDomainNoLongerOffersIsLeftOutAndAnOrderForItSaysTheAuthoritysReason()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        const string reason = "The profile 'Client' was removed from this trust domain.";

        // Withdrawn between reading the profiles and the order: Sigyll refuses, and its reason reaches the person.
        _sigyll.InFront = request =>
        {
            if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/api/v1/certificates")
            {
                _sigyll.NoLongerOffered[(Domain, Profile)] = reason;
            }

            return null;
        };

        var response = await Ask(person, showMechanics: true);
        var refusal = JsonSerializer.Deserialize<MyCertificateRefusal>(await response.Content.ReadAsStringAsync(), Web)!;

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        refusal.Message.ShouldBe($"Sigyll refused while ordering the certificate. Sigyll said: The certificate authority refused to issue. {reason}");
        var answer = refusal.Mechanics.ShouldNotBeNull().Exchanges[^1];
        answer.Status.ShouldBe(400);
        answer.ResponseBody.ShouldNotBeNull().ShouldContain("issuance-refused");
        answer.ResponseBody.ShouldContain(reason);

        // From then on the kind is not offered, and naming it anyway never reaches Sigyll's order.
        _sigyll.InFront = null;
        (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles"))!.Profiles.ShouldBeEmpty();
        var orders = _sigyll.ApiCalls;
        (await Ask(person)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        _sigyll.ApiCalls.ShouldBe(orders + 1);
    }

    [Fact]
    public async Task OnlyProfilesThatTakeAUriNameAreOfferedWithTheKeyUdapEdWillMake()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Grants.Add((Domain, "Server"));
        _sigyll.SanTypes[(Domain, "Server")] = ["dns"];
        _sigyll.Grants.Add((Domain, "RSA only"));
        _sigyll.AllowedKeys[(Domain, "RSA only")] = ["RSA-2048"];

        var offer = (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles"))!;

        offer.Available.ShouldBeTrue();
        offer.Connected.ShouldBeTrue();
        offer.MaxPerAccount.ShouldBe(5);
        offer.Profiles.Select(p => (p.Profile, p.KeyAlgorithm, p.ValidityDays)).ShouldBe(
            [(Profile, CertificateKeys.EcdsaP384, 365), ("RSA only", CertificateKeys.Rsa2048, 365)]);

        // A profile that is not offered cannot be ordered by naming it anyway.
        var refused = await Ask(person, profile: "Server");
        refused.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        _sigyll.LastOrder.ShouldBeNull();
        _certificateKeys.Stored.ShouldBeEmpty();

        // An RSA key is made where that is the profile's key, and the certificate still loads with it.
        var rsa = await (await Ask(person, "RSA", "RSA only")).Content.ReadFromJsonAsync<MyCertificate>();
        rsa!.KeyAlgorithm.ShouldBe(CertificateKeys.Rsa2048);
        (await person.PostAsync($"{Mine}/{rsa.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).Thumbprint.ShouldBe(rsa.Thumbprint);
    }

    [Fact]
    public async Task WithoutAConnectionToSigyllThePageIsToldWhyAndNothingIsOrdered()
    {
        var server = await ConnectedServer(connect: false);
        using var person = server.SignedIn(Person());

        var offer = (await person.GetFromJsonAsync<MyCertificateOffer>($"{Mine}/profiles"))!;
        offer.Available.ShouldBeTrue();
        offer.Connected.ShouldBeFalse();
        offer.Problem.ShouldNotBeNull().ShouldContain("not connected to Sigyll");
        offer.Profiles.ShouldBeEmpty();

        var refused = await Ask(person);
        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await refused.Content.ReadAsStringAsync()).ShouldContain("not connected to Sigyll");
        _certificateKeys.Stored.ShouldBeEmpty();
        _sigyll.TokenRequests.ShouldBe(0);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("A name that is much longer than the sixty-four characters a common name may be")]
    public async Task ACertificateNeedsAShortName(string label)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        (await Ask(person, label)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        _certificateKeys.Stored.ShouldBeEmpty();
    }

    [Fact]
    public async Task AVisitorIsRefusedAndAServerWithoutADatabaseHasNoSuchAddress()
    {
        var server = await ConnectedServer();
        using var visitor = server.Visitor();

        (await visitor.GetAsync(Mine)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.GetAsync($"{Mine}/profiles")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Ask(visitor)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.PostAsync($"{Mine}/{Guid.NewGuid()}/use", null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await visitor.PostAsync($"{Mine}/{Guid.NewGuid()}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        _sigyll.ApiCalls.ShouldBe(0);

        await using var withoutDatabase = ServerFactory.Create(accounts: true);
        using var person = withoutDatabase.SignedIn(Person());

        (await person.GetAsync(Mine)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await person.GetAsync($"{Mine}/profiles")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Ask(person)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task SigningOutTakesTheAccountsCertificateOutOfTheSession()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        (await person.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(person)).CertLoaded.ShouldBe(CertLoadedEnum.Positive);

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
    }

    /// <summary>The same browser, with its session cookie, now signed in as someone else or as nobody.</summary>
    private static void BecomeInTheSameBrowser(HttpClient browser, string? subject)
    {
        browser.DefaultRequestHeaders.Remove(TestSignIn.Header);

        if (subject != null)
        {
            browser.DefaultRequestHeaders.Add(TestSignIn.Header, subject);
        }
    }

    [Fact]
    public async Task WhenTheSignInIsGoneTheAccountsCertificateLeavesTheSessionAtTheNextRequest()
    {
        var server = await ConnectedServer();
        var subject = Person();
        using var browser = server.SignedIn(subject);
        var issued = await Order(browser);
        (await browser.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Loaded(browser)).CertLoaded.ShouldBe(CertLoadedEnum.Positive);

        // The account cookie ran out, or the person signed out in another tab: the session cookie is still sent.
        BecomeInTheSameBrowser(browser, null);

        (await Loaded(browser)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);

        // It does not come back when the same person signs in again: they choose it again.
        BecomeInTheSameBrowser(browser, subject);
        (await Loaded(browser)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await List(browser)).ShouldHaveSingleItem().Active.ShouldBeFalse();
    }

    [Fact]
    public async Task AnotherPersonInTheSameBrowserDoesNotInheritTheCertificate()
    {
        var server = await ConnectedServer();
        using var browser = server.SignedIn(Person());
        var issued = await Order(browser);
        (await browser.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        BecomeInTheSameBrowser(browser, Person());

        // The very first request as the other person already finds no certificate to sign with.
        var statement = await browser.PostAsJsonAsync("Register/BuildSoftwareStatement/ClientCredentials?alg=ES384", new
        {
            client_name = "test", grant_types = new[] { "client_credentials" }, iss = issued.SubjectAltName, sub = issued.SubjectAltName
        });
        statement.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Loaded(browser)).CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        (await browser.GetFromJsonAsync<List<string>>("Infrastructure/ResolveAiaIntermediates"))!.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnUploadedCertificateLoadsThroughTheSameCodeAndStaysAtSignOut()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        (await person.PostAsync($"{Mine}/{issued.Id}/use", null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        // The person then uploads a file of their own, with its issuer inside, over the account's certificate.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var names = _sigyll.LastOrder!.Value.GetProperty("subjectAltNames");
        var csr = new CertificateRequest("CN=uploaded", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        using var signed = _sigyll.Authority.Issue(csr, names, DateTimeOffset.UtcNow)!;
        using var withKey = signed.CopyWithPrivateKey(key);
        var file = new X509Certificate2Collection { withKey, _sigyll.Authority.Intermediate, _sigyll.Authority.Root }
            .Export(X509ContentType.Pkcs12, "file-password")!;

        (await person.PostAsJsonAsync("Register/UploadClientCertificate", Convert.ToBase64String(file))).StatusCode.ShouldBe(HttpStatusCode.OK);

        var wrong = await (await person.PostAsJsonAsync("Register/ValidateCertificate", "not-the-password")).Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web);
        wrong!.CertLoaded.ShouldBe(CertLoadedEnum.InvalidPassword);
        wrong.UserSuppliedCertificate.ShouldBeTrue();
        // A wrong password changes nothing: the account's certificate is still the session's.
        (await Loaded(person)).Thumbprint.ShouldBe(issued.Thumbprint);

        var right = await (await person.PostAsJsonAsync("Register/ValidateCertificate", "file-password")).Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web);
        right!.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        right.Thumbprint.ShouldBe(signed.Thumbprint);
        right.DistinguishedName.ShouldBe("CN=uploaded");
        right.UserSuppliedCertificate.ShouldBeTrue();
        (await List(person)).ShouldHaveSingleItem().Active.ShouldBeFalse();
        (await person.GetFromJsonAsync<List<string>>("Infrastructure/ResolveAiaIntermediates"))!
            .ShouldBe([Convert.ToBase64String(_sigyll.Authority.Intermediate.RawData)]);

        // It was never the account's, so signing out leaves it.
        try
        {
            await person.GetAsync("account/sign-out");
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or IOException)
        {
        }

        (await Loaded(person)).Thumbprint.ShouldBe(signed.Thumbprint);

        // Nor does it leave when the browser is nobody's, or someone else's: it belongs to the browser session.
        BecomeInTheSameBrowser(person, null);
        (await Loaded(person)).Thumbprint.ShouldBe(signed.Thumbprint);
        BecomeInTheSameBrowser(person, Person());
        (await Loaded(person)).Thumbprint.ShouldBe(signed.Thumbprint);
    }

    [Fact]
    public async Task APackagedTestCertificateStaysWhoeverIsSignedIn()
    {
        var server = await ConnectedServer();
        using var browser = server.SignedIn(Person());

        // A packaged certificate is a file in the server's own folder with a well-known password; here, one
        // made for the test and put where the first packaged entry is looked for.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packaged = new CertificateRequest("CN=packaged", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var name = PrePackagedClientCerts.Entries[0].CertificateName;
        await File.WriteAllBytesAsync(Path.Combine(_packaged, Path.GetFileName(name)), packaged.Export(X509ContentType.Pkcs12, "udap-test"));

        var loaded = await (await browser.PutAsJsonAsync("Register/UploadTestClientCertificate", name)).Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web);
        loaded!.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        loaded.Thumbprint.ShouldBe(packaged.Thumbprint);
        loaded.UserSuppliedCertificate.ShouldBeFalse();

        BecomeInTheSameBrowser(browser, null);
        (await Loaded(browser)).Thumbprint.ShouldBe(packaged.Thumbprint);
        BecomeInTheSameBrowser(browser, Person());
        (await Loaded(browser)).Thumbprint.ShouldBe(packaged.Thumbprint);
    }
}

/// <summary>The decisions that need no server: which key to make, and what a certificate is named.</summary>
public class AccountCertificateChoiceTests
{
    [Theory]
    [InlineData(new[] { "RSA-2048", "ECDSA-P384" }, CertificateKeys.EcdsaP384)]
    [InlineData(new[] { "RSA-2048", "ECDSA-P256", "ECDSA-P384" }, CertificateKeys.EcdsaP384)]
    [InlineData(new[] { "RSA-2048", "ECDSA-P256" }, CertificateKeys.EcdsaP256)]
    [InlineData(new[] { "ecdsa_p256" }, CertificateKeys.EcdsaP256)]
    [InlineData(new[] { "RSA-2048", "RSA-4096" }, CertificateKeys.Rsa2048)]
    // A profile names the keys Sigyll would make. One that names none, or none UdapEd makes, still takes a signing request.
    [InlineData(new string[0], CertificateKeys.EcdsaP384)]
    [InlineData(new[] { "RSA-4096", "RSA-3072" }, CertificateKeys.Rsa3072)]
    [InlineData(new[] { "SLH-DSA-SHA2-128S", "ECDSA-P521" }, CertificateKeys.EcdsaP384)]
    // A post-quantum key is made only for a profile that allows nothing else UdapEd makes.
    [InlineData(new[] { "ML-DSA-87", "RSA-2048" }, CertificateKeys.Rsa2048)]
    [MlDsaInlineData(new[] { "ML-DSA-65", "ECDSA-P521" }, CertificateKeys.MlDsa65)]
    [MlDsaInlineData(new[] { "ML-DSA-44", "ML-DSA-87" }, CertificateKeys.MlDsa87)]
    [InlineData(null, CertificateKeys.EcdsaP384)]
    public void TheKeyIsTheStrongestTheProfileNamesThatUdapEdMakes(string[]? profileAlgorithms, string expected) =>
        CertificateKeys.Choose(profileAlgorithms).ShouldBe(expected);

    [Theory]
    [InlineData(CertificateKeys.EcdsaP384, 384)]
    [InlineData(CertificateKeys.EcdsaP256, 256)]
    [InlineData(CertificateKeys.Rsa2048, 2048)]
    [InlineData(CertificateKeys.Rsa3072, 3072)]
    [InlineData(CertificateKeys.Rsa4096, 4096)]
    public void EveryKeyThatCanBeChosenCanBeMadeAndAskedFor(string algorithm, int size)
    {
        using var key = CertificateKeys.Create(algorithm);

        // A name without a path stays as written: no slash is added to it.
        var request = CertificateRequest.LoadSigningRequestPem(
            CertificateKeys.SigningRequestPem(key, "A, \"quoted\" name", "https://udaped.example"),
            HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        using var publicKey = (AsymmetricAlgorithm?)request.PublicKey.GetRSAPublicKey() ?? request.PublicKey.GetECDsaPublicKey();
        publicKey.ShouldNotBeNull().KeySize.ShouldBe(size);
        request.SubjectName.EnumerateRelativeDistinguishedNames().ShouldHaveSingleItem().GetSingleElementValue().ShouldBe("A, \"quoted\" name");
        var names = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().ShouldHaveSingleItem();
        System.Text.Encoding.ASCII.GetString(names.RawData).ShouldEndWith("https://udaped.example");
    }

    [Theory]
    [MlDsaInlineData(CertificateKeys.MlDsa87)]
    [MlDsaInlineData(CertificateKeys.MlDsa65)]
    [MlDsaInlineData(CertificateKeys.MlDsa44)]
    public void EveryPostQuantumKeyCanBeMadeKeptAndAskedFor(string algorithm)
    {
        using var key = CertificateKeys.Create(algorithm);

        // Loading the request checks its signature against the public key inside it.
        var request = CertificateRequest.LoadSigningRequestPem(
            CertificateKeys.SigningRequestPem(key, "Mine", "https://udaped.example"), HashAlgorithmName.SHA256);
        using var asked = request.PublicKey.GetMLDsaPublicKey().ShouldNotBeNull();
        using var kept = MLDsa.ImportFromPem(key.Pkcs8Pem());

        asked.Algorithm.Name.ShouldBe(algorithm);
        request.PublicKey.ExportSubjectPublicKeyInfo().ShouldBe(key.SubjectPublicKeyInfo());
        kept.ExportSubjectPublicKeyInfo().ShouldBe(key.SubjectPublicKeyInfo());
    }

    [Theory]
    [InlineData("ECDSA-P521")]
    [InlineData("SLH-DSA-SHA2-128S")]
    public void AKeyUdapEdDoesNotMakeIsRefused(string algorithm) =>
        Should.Throw<ArgumentOutOfRangeException>(() => CertificateKeys.Create(algorithm));

    /// <summary>The same on every platform: the post-quantum keys are the last choices where it makes them, and no choice where it does not.</summary>
    [Fact]
    public void ThePostQuantumKeysAreTheLastChoicesAndOnlyWhereThePlatformMakesThem()
    {
        string[] classical =
            [CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048, CertificateKeys.Rsa3072, CertificateKeys.Rsa4096];
        string[] postQuantum = [CertificateKeys.MlDsa87, CertificateKeys.MlDsa65, CertificateKeys.MlDsa44];

        CertificateKeys.Preferred.ShouldBe(MLDsa.IsSupported ? [.. classical, .. postQuantum] : classical);

        if (!MLDsa.IsSupported)
        {
            postQuantum.ShouldAllBe(algorithm => Record.Exception(() => CertificateKeys.Create(algorithm)) is ArgumentOutOfRangeException);
        }
    }

    [Theory]
    [InlineData("https://udaped.fhirlabs.net/client/", "My laptop", "https://udaped.fhirlabs.net/client/my-laptop")]
    [InlineData("https://udaped.fhirlabs.net/client/", "  Joe's 2nd  App!! ", "https://udaped.fhirlabs.net/client/joes-2nd-app")]
    [InlineData("urn:udaped:", "RSA", "urn:udaped:rsa")]
    [InlineData("https://udaped.fhirlabs.net/client/", "", null)]
    [InlineData("https://udaped.fhirlabs.net/client/", "***", null)]
    [InlineData(null, "My laptop", null)]
    public void TheSuggestedNameIsThePrefixAndTheCertificatesNameInLowerCaseWithHyphens(string? prefix, string label, string? expected) =>
        SubjectAltNameRules.Suggest(prefix, label).ShouldBe(expected);

    [Theory]
    [InlineData("https://udaped.fhirlabs.net/client/my-laptop")]
    [InlineData("https://Client.Example/Apps/One/")]
    [InlineData("urn:oid:2.999.1#T-TREAT")]
    public void AnyUriIsTakenAsAName(string name) => SubjectAltNameRules.Problem(name).ShouldBeNull();

    [Fact]
    public void ANameLongerThanTheLimitIsNotTaken() =>
        SubjectAltNameRules.Problem("https://client.example/" + new string('a', SubjectAltNameRules.MaxLength)).ShouldNotBeNull();

    [Theory]
    [InlineData(null, "projects/p/secrets/udaped-sigyll-key", "projects/p/secrets/udaped-account-certificate-keys")]
    [InlineData("other-name", "projects/p/secrets/udaped-sigyll-key", "projects/p/secrets/other-name")]
    [InlineData("projects/q/secrets/elsewhere", "projects/p/secrets/udaped-sigyll-key", "projects/q/secrets/elsewhere")]
    [InlineData(null, null, null)]
    public void TheCertificateKeysHaveASecretOfTheirOwn(string? configured, string? sigyllSecret, string? expected) =>
        PrivateKeyVaults.SecretName(configured, sigyllSecret, AccountCertificateOptions.DefaultKeySecret).ShouldBe(expected);
}
