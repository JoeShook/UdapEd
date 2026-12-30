#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Server.Sigyll;

namespace UdapEd.Server.Tests;

/// <summary>A client key made for one test, with its public half as UdapEd's key page shows it.</summary>
public sealed class TestSigningKey : ISigyllSigningKey, IDisposable
{
    private readonly ECDsa _key;

    public TestSigningKey(ECCurve? curve = null)
    {
        _key = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP384);
        var point = _key.ExportParameters(false).Q;
        var name = _key.KeySize == 256 ? "P-256" : "P-384";
        var x = WebEncoders.Base64UrlEncode(point.X!);
        var y = WebEncoders.Base64UrlEncode(point.Y!);
        KeyId = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes($$"""{"crv":"{{name}}","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
        PublicJwk = $$"""{"kty":"EC","crv":"{{name}}","x":"{{x}}","y":"{{y}}","kid":"{{KeyId}}","use":"sig"}""";
    }

    public string KeyId { get; }

    public string PublicJwk { get; }

    /// <summary>When set, there is no key in use.</summary>
    public bool Missing { get; set; }

    public int Reads { get; private set; }

    public string Pem => _key.ExportPkcs8PrivateKeyPem();

    public Task<(string KeyId, string Pem)?> CurrentAsync(CancellationToken token = default)
    {
        Reads++;
        return Task.FromResult<(string, string)?>(Missing ? null : (KeyId, Pem));
    }

    public void Dispose() => _key.Dispose();
}

/// <summary>Keeps what was logged, so a test can read it.</summary>
public sealed class ListLogger<T> : ILogger<T>
{
    public List<string> Lines { get; } = [];

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        Lines.Add($"{logLevel}: {formatter(state, exception)} {exception}");
}

public sealed class OneHandlerFactory(HttpMessageHandler handler) : IHttpClientFactory
{
    public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
}

/// <summary>
/// The Sigyll client against a stand-in that checks every assertion and proof as Sigyll does. No database and
/// no network.
/// </summary>
public class SigyllClientTests : IDisposable
{
    private readonly FakeSigyll _sigyll = new();
    private readonly TestSigningKey _key = new();
    private readonly ListLogger<SigyllClient> _log = new();

    public SigyllClientTests()
    {
        _sigyll.RegisteredKeys.Add(_key.PublicJwk);
        _sigyll.Grants.Add(("udap://test-community", "UDAP client"));
    }

    public void Dispose() => _key.Dispose();

    private SigyllClient Client(Action<SigyllConnectionOptions>? change = null, ISigyllSigningKey? key = null)
    {
        var options = new SigyllConnectionOptions { BaseAddress = FakeSigyll.Address, ClientId = _sigyll.ClientId };
        change?.Invoke(options);

        return new SigyllClient(new OneHandlerFactory(_sigyll), Options.Create(options), key ?? _key, _log, _sigyll.Clock);
    }

    [Fact]
    public async Task ItGetsATokenAndCallsTheApi()
    {
        using var client = Client();

        var profiles = await client.GetProfilesAsync();

        var profile = profiles.ShouldHaveSingleItem();
        (profile.TrustDomainId, profile.TrustDomain).ShouldBe((FakeSigyll.TrustDomainId("udap://test-community"), "udap://test-community"));
        (profile.ProfileId, profile.Profile).ShouldBe((FakeSigyll.ProfileId("UDAP client"), "UDAP client"));
        profile.SanTypes.ShouldBe(["uri", "dns"]);
        profile.MaxValidityDays.ShouldBe(365);
        profile.ServerMadeKey.ShouldBeTrue();
        profile.KeyAlgorithms.ShouldContain("ECDSA-P384");
        profile.UriPrefixes.ShouldBeEmpty();
        _sigyll.Refusals.ShouldBeEmpty();
        _sigyll.TokenRequests.ShouldBe(1);
        _sigyll.ApiCalls.ShouldBe(1);

        // What the app's names must start with comes with every profile once Sigyll's staff set it.
        _sigyll.UriPrefixes.Add("https://udaped.example/client/");
        (await client.GetProfilesAsync()).ShouldHaveSingleItem().UriPrefixes.ShouldBe(["https://udaped.example/client/"]);
    }

    [Fact]
    public async Task TheAssertionIsWhatSigyllAsksFor()
    {
        using var client = Client();

        await client.GetProfilesAsync();

        // The stand-in has already checked the signature against the registered public key, and the audience.
        var assertion = _sigyll.Assertions.ShouldHaveSingleItem();
        assertion.Alg.ShouldBe("ES384");
        assertion.Typ.ShouldBe("client-authentication+jwt");
        assertion.Kid.ShouldBe(_key.KeyId);
        assertion.Issuer.ShouldBe(_sigyll.ClientId);
        assertion.Subject.ShouldBe(_sigyll.ClientId);
        assertion.Audiences.ShouldBe([FakeSigyll.Issuer]);
        assertion.Id.ShouldNotBeNullOrEmpty();
        (assertion.ValidTo - _sigyll.Clock.Now.UtcDateTime).ShouldBeInRange(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(5));
    }

    [Fact]
    public async Task EveryRequestCarriesANewProofFromOneKeyThatIsNotTheClientKey()
    {
        using var client = Client();

        await client.GetProfilesAsync();
        await client.ListCertificatesAsync(status: "issued", limit: 10);

        _sigyll.Refusals.ShouldBeEmpty();
        _sigyll.Proofs.Count.ShouldBe(3);
        _sigyll.Proofs.Select(p => p.Id).Distinct().Count().ShouldBe(3);
        _sigyll.Proofs.ShouldAllBe(p => p.Typ == "dpop+jwt" && p.Alg == "ES256");
        _sigyll.Proofs.Select(p => p.GetHeaderValue<System.Text.Json.JsonElement>("jwk").GetProperty("x").GetString()).Distinct().Count().ShouldBe(1);
        _sigyll.Proofs[0].GetHeaderValue<System.Text.Json.JsonElement>("jwk").GetProperty("crv").GetString().ShouldBe("P-256");

        // The proof for the token request has no token to name; the ones for the API do. The address has no query.
        _sigyll.Proofs[0].TryGetPayloadValue<string>("ath", out _).ShouldBeFalse();
        _sigyll.Proofs[0].GetPayloadValue<string>("htu").ShouldBe("https://sigyll.example/connect/token");
        _sigyll.Proofs[0].GetPayloadValue<string>("htm").ShouldBe("POST");
        _sigyll.Proofs[2].GetPayloadValue<string>("ath").ShouldNotBeNullOrEmpty();
        _sigyll.Proofs[2].GetPayloadValue<string>("htu").ShouldBe("https://sigyll.example/api/v1/certificates");
        _sigyll.Proofs[2].GetPayloadValue<string>("htm").ShouldBe("GET");
        _sigyll.LastQuery.ShouldBe("?status=issued&limit=10");
    }

    [Fact]
    public async Task ATokenIsKeptAndAskedForAgainShortlyBeforeItEnds()
    {
        using var client = Client();

        await client.GetProfilesAsync();
        await client.GetProfilesAsync();
        _sigyll.Clock.Now += TimeSpan.FromMinutes(8);
        await client.GetProfilesAsync();
        _sigyll.TokenRequests.ShouldBe(1);

        // A minute before the ten are up, the token is no longer used.
        _sigyll.Clock.Now += TimeSpan.FromSeconds(61);
        await client.GetProfilesAsync();
        _sigyll.TokenRequests.ShouldBe(2);
        _sigyll.ApiCalls.ShouldBe(4);
        _sigyll.Refusals.ShouldBeEmpty();

        await client.GetProfilesAsync();
        _sigyll.TokenRequests.ShouldBe(2);
    }

    [Fact]
    public async Task ManyCallsAtOnceShareOneTokenAndEachSignsItsOwnProof()
    {
        using var client = Client();

        var answers = await Task.WhenAll(Enumerable.Range(0, 40).Select(_ => Task.Run(() => client.GetProfilesAsync())));

        answers.ShouldAllBe(profiles => profiles.Count == 1);
        _sigyll.Refusals.ShouldBeEmpty();
        _sigyll.TokenRequests.ShouldBe(1);
        _sigyll.ApiCalls.ShouldBe(40);
    }

    [Fact]
    public async Task A401GetsANewTokenAndTheCallIsSentOnceMore()
    {
        using var client = Client();
        await client.GetProfilesAsync();

        _sigyll.ForgetTokens();
        var profiles = await client.GetProfilesAsync();

        profiles.Count.ShouldBe(1);
        _sigyll.TokenRequests.ShouldBe(2);
        _sigyll.ApiCalls.ShouldBe(3);
    }

    [Fact]
    public async Task ASecond401IsTheAnswer()
    {
        using var client = Client();
        _sigyll.InFront = request => request.RequestUri!.AbsolutePath.StartsWith("/api/")
            ? _sigyll.Problem(401, "invalid-dpop-proof", "The DPoP proof's htu must be the request's address, https://sigyll.example/api/v1/profiles.", null)
            : null;

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Api);
        failure.Status.ShouldBe(401);
        failure.Error.ShouldBe("invalid-dpop-proof");
        failure.Message.ShouldContain("htu must be the request's address");
        _sigyll.TokenRequests.ShouldBe(2);
    }

    [Fact]
    public async Task AKeyThatIsNotRegisteredFailsAtTheTokenStepWithSigyllsWords()
    {
        using var stranger = new TestSigningKey();
        using var client = Client(key: stranger);

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Status.ShouldBe(401);
        failure.Error.ShouldBe("invalid_client");
        failure.Message.ShouldContain("not registered for the client");
        _sigyll.ApiCalls.ShouldBe(0);
    }

    [Fact]
    public async Task ASignatureFromAnotherKeyUnderTheRegisteredKeyIdIsRefused()
    {
        using var stranger = new TestSigningKey();
        using var client = Client(key: new Borrowed(_key.KeyId, stranger.Pem));

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Error.ShouldBe("invalid_client");
        failure.Message.ShouldContain("SecurityTokenInvalidSignatureException");
    }

    private sealed class Borrowed(string keyId, string pem) : ISigyllSigningKey
    {
        public Task<(string KeyId, string Pem)?> CurrentAsync(CancellationToken token = default) =>
            Task.FromResult<(string, string)?>((keyId, pem));
    }

    [Fact]
    public async Task AnAssertionForTheTokenEndpointInsteadOfTheIssuerIsRefused()
    {
        using var client = Client(options => options.Audience = "https://sigyll.example/connect/token");

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Error.ShouldBe("invalid_client");
    }

    [Fact]
    public async Task AClientIdSigyllDoesNotKnowIsRefused()
    {
        using var client = Client(options => options.ClientId = "api-someone-else");

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Status.ShouldBe(401);
        failure.Message.ShouldBe("The client is not known.");
    }

    [Fact]
    public async Task AP256ClientKeySignsWithES256()
    {
        using var key = new TestSigningKey(ECCurve.NamedCurves.nistP256);
        _sigyll.RegisteredKeys.Add(key.PublicJwk);
        using var client = Client(key: key);

        await client.GetProfilesAsync();

        _sigyll.Assertions.Single().Alg.ShouldBe("ES256");
    }

    [Fact]
    public async Task ARefusalFromTheApiIsReadFromItsProblem()
    {
        using var client = Client();

        var failure = await Should.ThrowAsync<SigyllException>(() => client.OrderCertificateAsync(new SigyllCertificateOrder
        {
            TrustDomainId = FakeSigyll.TrustDomainId("udap://another-community"),
            ProfileId = FakeSigyll.ProfileId("UDAP client"),
            SubjectAltNames = [new("uri", "https://udaped.example/someone")],
            KeyAlgorithm = "ECDSA-P384",
            P12Password = "for-the-test-only"
        }));

        failure.Step.ShouldBe(SigyllSteps.Api);
        failure.Status.ShouldBe(403);
        failure.Error.ShouldBe("not-granted");
        failure.Message.ShouldBe("The client may not use this trust domain and profile. " +
                                 "GET /api/v1/profiles lists what the client may ask for, with the trustDomainId and profileId to send.");
        // A refusal that is not a 401 is not tried again.
        _sigyll.ApiCalls.ShouldBe(1);
    }

    [Fact]
    public async Task AnOrderAndARunReferToWhatTheyAskForByIdAndSendNoName()
    {
        using var client = Client();
        _sigyll.GrantRecipe("udap://test-community", "set");
        var run = new SigyllRecipeRunRequest { P12Password = "for-the-run", SubjectAltNames = [new("uri", "https://udaped.example/someone")] };

        // Without the ids Sigyll takes neither.
        foreach (var asked in new Func<Task>[]
                 {
                     () => client.OrderCertificateAsync(new SigyllCertificateOrder { SubjectAltNames = [new("uri", "https://udaped.example/someone")] }),
                     () => client.RunRecipeAsync(run)
                 })
        {
            var incomplete = await Should.ThrowAsync<SigyllException>(asked);
            (incomplete.Status, incomplete.Error).ShouldBe((400, "invalid-request"));
        }

        run.TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community");
        run.RecipeId = FakeSigyll.RecipeId("another set");
        var unknown = await Should.ThrowAsync<SigyllException>(() => client.RunRecipeAsync(run));
        (unknown.Status, unknown.Error).ShouldBe((403, "not-granted"));

        run.RecipeId = FakeSigyll.RecipeId("set");
        var made = await client.RunRecipeAsync(run);
        await client.OrderCertificateAsync(OrderForAKey("UDAP client", "ECDSA-P384"));

        var ran = _sigyll.LastRun!.Value;
        ran.EnumerateObject().Select(member => member.Name).ShouldBe(["trustDomainId", "recipeId", "subjectAltNames", "p12Password"], ignoreOrder: true);
        (ran.GetProperty("trustDomainId").GetString(), ran.GetProperty("recipeId").GetString()).ShouldBe((run.TrustDomainId, run.RecipeId));
        (made.Manifest.TrustDomainId, made.Manifest.TrustDomain).ShouldBe((run.TrustDomainId, "udap://test-community"));
        (made.Manifest.RecipeId, made.Manifest.Recipe).ShouldBe((run.RecipeId, "set"));

        var ordered = _sigyll.LastOrder!.Value;
        ordered.EnumerateObject().Select(member => member.Name)
            .ShouldBe(["trustDomainId", "profileId", "subjectAltNames", "keyAlgorithm", "p12Password"], ignoreOrder: true);
        (ordered.GetProperty("trustDomainId").GetString(), ordered.GetProperty("profileId").GetString())
            .ShouldBe((run.TrustDomainId, FakeSigyll.ProfileId("UDAP client")));
    }

    [Fact]
    public async Task ARunMakesOnlyTheEntriesItNamesInTheOrderOfTheRecipe()
    {
        using var client = Client();
        var recipe = _sigyll.GrantRecipe("udap://test-community", "set");
        var entries = (await client.GetRecipesAsync()).ShouldHaveSingleItem().Certificates;
        entries.Select(entry => entry.Id).ShouldBe(recipe.Entries.Select(entry => entry.Id));

        var made = await client.RunRecipeAsync(RunOf(entries[3].Id!, entries[1].Id!));

        made.Manifest.Certificates.Select(certificate => (certificate.Id, certificate.Label)).ShouldBe([(entries[1].Id, "expired"), (entries[3].Id, "wrong-name")]);
        made.Files.Keys.ShouldBe(["expired.p12", "wrong-name.p12"], ignoreOrder: true);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("unknown")]
    [InlineData("twice")]
    public async Task ARunThatNamesItsEntriesWronglyIsRefusedAndMakesNothing(string wrong)
    {
        using var client = Client();
        var known = _sigyll.GrantRecipe("udap://test-community", "set").Entries[0].Id;

        var refused = await Should.ThrowAsync<SigyllException>(() => client.RunRecipeAsync(wrong switch
        {
            "none" => RunOf(),
            "unknown" => RunOf(known, "rce_00000000000000000000000000000000"),
            _ => RunOf(known, known)
        }));

        (refused.Status, refused.Error).ShouldBe((400, "invalid-request"));
        _sigyll.Runs.ShouldBe(0);
    }

    /// <summary>A run of the recipe "set" for these entries alone.</summary>
    private static SigyllRecipeRunRequest RunOf(params string[] entryIds) => new()
    {
        TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"), RecipeId = FakeSigyll.RecipeId("set"), P12Password = "for-the-run",
        SubjectAltNames = [new("uri", "https://udaped.example/someone")], EntryIds = [.. entryIds]
    };

    /// <summary>Answers every call with this JSON, letter for letter.</summary>
    private void SigyllAnswers(string json) =>
        _sigyll.Instead = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task ProfilesAreReadWithTheirIdsLimitsAndKeysBesideWhatUdapEdUses()
    {
        using var client = Client();
        // The second is from an authority too old to say which keys its profiles allow.
        SigyllAnswers("""
            {"profiles":[
              {"trustDomainId":"td_a","trustDomain":"udap://a","profileId":"prof_client","profile":"Client",
               "description":null,"certificateType":"EndEntityClient","sanTypes":["uri"],"maxValidityDays":365,
               "serverMadeKey":true,"p12IncludesRoot":false,"keyAlgorithms":["RSA-2048","ECDSA-P256"],"allowedKeys":["ECDSA-P256","RSA-2048","ECDSA-P521"],
               "defaultKey":"ECDSA-P256","uriPrefixes":["https://udaped.example/client/"]},
              {"trustDomainId":"td_b","trustDomain":"udap://b","profileId":"prof_old","profile":"Old","description":"Old","certificateType":"EndEntityClient","sanTypes":["uri"],"maxValidityDays":90,
               "serverMadeKey":false,"p12IncludesRoot":false,"keyAlgorithms":[],"allowedKeys":null,"defaultKey":null,"uriPrefixes":[]}],
             "limits":{"certificatesPerHour":3,"certificatesPerDay":null,"requestsPerMinute":120}}
            """);

        var profiles = await client.GetProfilesAsync();

        profiles.Select(profile => (profile.TrustDomain, profile.Profile, profile.MaxValidityDays, profile.ServerMadeKey))
            .ShouldBe([("udap://a", "Client", 365, true), ("udap://b", "Old", 90, false)]);
        profiles.Select(profile => (profile.TrustDomainId, profile.ProfileId)).ShouldBe([("td_a", "prof_client"), ("td_b", "prof_old")]);
        profiles[0].KeyAlgorithms.ShouldBe(["RSA-2048", "ECDSA-P256"]);
        profiles[0].UriPrefixes.ShouldBe(["https://udaped.example/client/"]);
        CertificateKeys.Choose(profiles[0].KeyAlgorithms).ShouldBe("ECDSA-P256");
    }

    [Fact]
    public async Task RecipesAreReadWithTheirLimitsAndACertificateNobodyCanRevoke()
    {
        using var client = Client();
        SigyllAnswers("""
            {"recipes":[{"trustDomainId":"td_a","trustDomain":"udap://a","recipeId":"rcp_set","recipe":"set","description":null,"p12IncludesRoot":false,"uriPrefixes":[],
              "inputs":{"subjectAltNames":{"min":1,"max":50,"types":["uri"],"requiredTypes":["uri"]},"p12Password":{"required":true,"maxLength":256},
                "requester":{"required":false,"maxLength":256},"subject":{"required":false}},
              "certificates":[
                {"label":"rsa","fileName":"rsa.p12","description":null,"profile":"Client","certificateType":"EndEntityClient","keyAlgorithm":"RSA-2048",
                 "validityDays":365,"sanTypes":["uri"],"expectedToWork":true,"fault":null,"revocable":true,"namePatterns":null},
                {"label":"untrusted","fileName":"untrusted.p12","description":null,"profile":"Client","certificateType":"EndEntityClient","keyAlgorithm":"ECDSA-P384",
                 "validityDays":365,"sanTypes":["uri"],"expectedToWork":false,"fault":{"code":"untrusted","description":"No one trusts it."},"revocable":false,
                 "namePatterns":{"uri":"{name}/untrusted","dns":"untrusted.{name}","email":"{local}+untrusted@{domain}"}}]}],
             "limits":{"certificatesPerHour":null,"certificatesPerDay":null,"requestsPerMinute":null}}
            """);

        var recipe = (await client.GetRecipesAsync()).ShouldHaveSingleItem();

        (recipe.TrustDomainId, recipe.TrustDomain, recipe.RecipeId, recipe.Recipe).ShouldBe(("td_a", "udap://a", "rcp_set", "set"));
        recipe.Certificates.Select(certificate => (certificate.Label, certificate.KeyAlgorithm, certificate.ExpectedToWork, certificate.Fault?.Code))
            .ShouldBe([("rsa", "RSA-2048", true, null), ("untrusted", "ECDSA-P384", false, "untrusted")]);
        recipe.Certificates[1].NamePatterns.ShouldNotBeNull().Uri.ShouldBe("{name}/untrusted");
    }

    private static SigyllCertificateOrder OrderForAKey(string profile, string keyAlgorithm) => new()
    {
        TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"),
        ProfileId = FakeSigyll.ProfileId(profile),
        SubjectAltNames = [new("uri", "https://udaped.example/someone")],
        KeyAlgorithm = keyAlgorithm,
        P12Password = "for-the-test-only"
    };

    [Fact]
    public async Task AKeyTheProfileDoesNotAllowIsRefusedWithTheKeysItDoes()
    {
        using var client = Client();

        var failure = await Should.ThrowAsync<SigyllException>(() => client.OrderCertificateAsync(OrderForAKey("UDAP client", "ECDSA-P256")));

        failure.Status.ShouldBe(400);
        failure.Error.ShouldBe("key-not-allowed");
        failure.Message.ShouldBe("The profile does not allow that key. Profile 'UDAP client' allows: ECDSA-P384, RSA-2048. " +
                                 "GET /api/v1/profiles lists each profile's keyAlgorithms.");
    }

    [Fact]
    public async Task AnOrderMayGiveTheIdOfAMergedProfileOrOfTheOneItWasMergedInto()
    {
        using var client = Client();
        _sigyll.Merged[("udap://test-community", "Client (all keys)")] = ["UDAP client"];

        (await client.GetProfilesAsync()).ShouldHaveSingleItem().Profile.ShouldBe("Client (all keys)");
        (await client.OrderCertificateAsync(OrderForAKey("UDAP client", "ECDSA-P384"))).Status.ShouldBe("issued");
        (await client.OrderCertificateAsync(OrderForAKey("Client (all keys)", "ECDSA-P384"))).Status.ShouldBe("issued");
    }

    [Fact]
    public async Task ANameOutsideTheAppsPrefixesIsRefusedWithSigyllsDetail()
    {
        using var client = Client();
        _sigyll.UriPrefixes.Add("https://udaped.example/client/");

        SigyllCertificateOrder Order(params SigyllSubjectAltName[] names) => new SigyllCertificateOrder
        {
            TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"),
            ProfileId = FakeSigyll.ProfileId("UDAP client"),
            SubjectAltNames = [.. names],
            KeyAlgorithm = "ECDSA-P384",
            P12Password = "for-the-test-only"
        };

        var failure = await Should.ThrowAsync<SigyllException>(() =>
            client.OrderCertificateAsync(Order(new SigyllSubjectAltName("uri", "https://udaped.example/client/abc"), new SigyllSubjectAltName("uri", "https://other.example/x"))));

        failure.Status.ShouldBe(403);
        failure.Error.ShouldBe("name-not-allowed");
        failure.Message.ShouldBe("The client may not ask for that name. This app may ask only for uri names that start with " +
            "https://udaped.example/client/. Not allowed: uri 'https://other.example/x'.");

        // The prefix alone, a different case, and a name of another kind are all outside it.
        foreach (var name in new SigyllSubjectAltName[]
                 {
                     new("uri", "https://udaped.example/client/"), new("uri", "https://UDAPED.example/client/abc"), new("dns", "udaped.example")
                 })
        {
            (await Should.ThrowAsync<SigyllException>(() => client.OrderCertificateAsync(Order(name)))).Error.ShouldBe("name-not-allowed");
        }

        (await client.ListCertificatesAsync()).Certificates.ShouldBeEmpty();
        (await client.OrderCertificateAsync(Order(new SigyllSubjectAltName("uri", "https://udaped.example/client/abc")))).Status.ShouldBe("issued");
    }

    [Fact]
    public async Task ARateLimitSaysHowLongToWait()
    {
        using var client = Client();
        _sigyll.Instead = _ => _sigyll.Problem(429, "rate-limited", "The client is calling too often.", "Wait before calling again.", retryAfterSeconds: 17);

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Status.ShouldBe(429);
        failure.Error.ShouldBe("rate-limited");
        failure.RetryAfter.ShouldBe(TimeSpan.FromSeconds(17));
    }

    [Fact]
    public async Task AnAnswerThatIsNotSigyllsIsReportedByItsStatus()
    {
        using var client = Client();
        _sigyll.InFront = _ => new HttpResponseMessage(HttpStatusCode.BadGateway)
        {
            Content = new StringContent("<html><body>Bad gateway</body></html>", Encoding.UTF8, "text/html")
        };

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Status.ShouldBe(502);
        failure.Error.ShouldBeNull();
        failure.Message.ShouldBe("Sigyll answered 502 and did not say why.");
    }

    [Fact]
    public async Task ATokenSigyllNoLongerTakesIsReadFromTheChallenge()
    {
        using var client = Client();
        await client.GetProfilesAsync();
        _sigyll.InFront = request => request.RequestUri!.AbsolutePath == "/connect/token" ? null : Challenge();

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Api);
        failure.Status.ShouldBe(401);
        failure.Error.ShouldBe("invalid_token");
        failure.Message.ShouldBe("The specified token is invalid.");

        static HttpResponseMessage Challenge()
        {
            var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer error=\"invalid_token\", error_description=\"The specified token is invalid.\"");
            return response;
        }
    }

    [Fact]
    public async Task WhenSigyllCannotBeReachedTheStepAndAddressAreNamed()
    {
        using var client = Client();
        _sigyll.Unreachable = true;

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Token);
        failure.Status.ShouldBeNull();
        failure.Error.ShouldBe("unreachable");
        failure.Message.ShouldContain("https://sigyll.example/connect/token");
    }

    [Fact]
    public async Task WithoutAKeyInUseNothingIsSent()
    {
        _key.Missing = true;
        using var client = Client();

        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());

        failure.Step.ShouldBe(SigyllSteps.Setup);
        failure.Message.ShouldContain("No client key is in use");
        _sigyll.TokenRequests.ShouldBe(0);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("https://sigyll.example", null)]
    [InlineData(null, "api-client")]
    [InlineData("not an address", "api-client")]
    public async Task WithoutItsSettingsTheConnectionIsOff(string? baseAddress, string? clientId)
    {
        using var client = Client(options =>
        {
            options.BaseAddress = baseAddress;
            options.ClientId = clientId;
        });

        client.IsConfigured.ShouldBeFalse();
        // The address is shown as soon as there is one, before the client id that switches the connection on.
        client.BaseAddress.ShouldBe(baseAddress == "https://sigyll.example" ? "https://sigyll.example/" : null);
        var failure = await Should.ThrowAsync<SigyllException>(() => client.GetProfilesAsync());
        failure.Step.ShouldBe(SigyllSteps.Setup);

        var result = await client.TestAsync();
        result.Worked.ShouldBeFalse();
        result.FailedStep.ShouldBe("setup");

        // Not even the key was read.
        _key.Reads.ShouldBe(0);
        _sigyll.TokenRequests.ShouldBe(0);
        _sigyll.ApiCalls.ShouldBe(0);
    }

    [Fact]
    public async Task ACertificateIsAskedForFetchedListedAndRevoked()
    {
        using var client = Client();
        var order = new SigyllCertificateOrder
        {
            TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"),
            ProfileId = FakeSigyll.ProfileId("UDAP client"),
            SubjectAltNames = [new("uri", "https://udaped.example/people/1"), new("dns", "udaped.example")],
            ValidityDays = 30,
            Requester = "person-1",
            Subject = new SigyllSubject { CommonName = "Person One", Country = "US" },
            KeyAlgorithm = "ECDSA-P384",
            P12Password = "for-the-test-only"
        };

        var issued = await client.OrderCertificateAsync(order, idempotencyKey: "order-1");

        issued.Status.ShouldBe("issued");
        issued.Replayed.ShouldBeFalse();
        issued.ServerMadeKey.ShouldBeTrue();
        issued.Pkcs12.ShouldNotBeNullOrEmpty();
        issued.Pkcs12IncludesRoot.ShouldBe(false);
        issued.Certificate.ShouldNotBeNull().ShouldStartWith("-----BEGIN CERTIFICATE-----");
        issued.SubjectAltNames.ShouldBe([new("uri", "https://udaped.example/people/1"), new("dns", "udaped.example")]);
        issued.NotAfter.ShouldNotBeNull();

        // The body is what Sigyll's CertificateOrder reads: camelCase, nothing sent for what was left out.
        var sent = _sigyll.LastOrder!.Value;
        sent.EnumerateObject().Select(p => p.Name).ShouldBe(
            ["trustDomainId", "profileId", "subjectAltNames", "validityDays", "requester", "subject", "keyAlgorithm", "p12Password"], ignoreOrder: true);
        sent.GetProperty("subject").EnumerateObject().Select(p => p.Name).ShouldBe(["commonName", "country"], ignoreOrder: true);
        sent.GetProperty("subjectAltNames")[0].GetProperty("type").GetString().ShouldBe("uri");

        // The same request again is the first answer again, without the P12.
        var again = await client.OrderCertificateAsync(order, idempotencyKey: "order-1");
        again.Replayed.ShouldBeTrue();
        again.SerialNumber.ShouldBe(issued.SerialNumber);
        again.Pkcs12.ShouldBeNull();

        (await client.GetCertificateAsync(issued.SerialNumber!)).Thumbprint.ShouldBe(issued.Thumbprint);
        (await client.ListCertificatesAsync()).Certificates.ShouldHaveSingleItem().SerialNumber.ShouldBe(issued.SerialNumber);

        var revoked = await client.RevokeCertificateAsync(issued.SerialNumber!, "keyCompromise");
        revoked.Status.ShouldBe("revoked");
        revoked.RevocationReason.ShouldBe("keyCompromise");
        revoked.RevokedAt.ShouldNotBeNull();
        _sigyll.LastRevokeContentType.ShouldNotBeNull().ShouldStartWith("application/json");

        // Without a reason there is no body, and so no Content-Type: Sigyll reads an empty body announced as JSON as a mistake.
        (await client.RevokeCertificateAsync(issued.SerialNumber!)).Status.ShouldBe("revoked");
        _sigyll.LastRevokeContentType.ShouldBeNull();

        var missing = await Should.ThrowAsync<SigyllException>(() => client.GetCertificateAsync("00FF"));
        missing.Status.ShouldBe(404);
        missing.Error.ShouldBe("not-found");
        _sigyll.TokenRequests.ShouldBe(1);
    }

    [Fact]
    public async Task ACertificateIsRenewedWithASigningRequestOrAPasswordAndNothingElse()
    {
        using var client = Client();
        var recipe = _sigyll.GrantRecipe("udap://test-community", "set");
        using var key = CertificateKeys.Create(CertificateKeys.EcdsaP384);
        var csr = CertificateKeys.SigningRequestPem(key, "someone", "https://udaped.example/someone");
        var ordered = await client.OrderCertificateAsync(new SigyllCertificateOrder
        {
            TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"), ProfileId = FakeSigyll.ProfileId("UDAP client"), Csr = csr, SubjectAltNames = [new("uri", "https://udaped.example/someone")]
        });
        ordered.Replaces.ShouldBeNull();
        ordered.Recipe.ShouldBeNull();

        var renewed = await client.RenewCertificateAsync(ordered.SerialNumber, new SigyllRenewal { Csr = csr, Requester = "person-1" }, "renewal-1");

        // The stand-in answers at /api/v1/certificates/{serial}/renew. What is not needed is left out, not sent as null.
        var asked = _sigyll.RenewalsAsked.ShouldHaveSingleItem();
        asked.SerialNumber.ShouldBe(ordered.SerialNumber);
        asked.IdempotencyKey.ShouldBe("renewal-1");
        asked.Body.EnumerateObject().Select(member => (member.Name, member.Value.GetString())).ShouldBe([("csr", csr), ("requester", "person-1")], ignoreOrder: true);
        renewed.SerialNumber.ShouldNotBe(ordered.SerialNumber);
        renewed.Replaces.ShouldBe(ordered.SerialNumber);
        (renewed.RecipeEntry, renewed.Warning, renewed.Pkcs12).ShouldBe((null, null, null));
        // Renewing leaves the old one as it is.
        (await client.GetCertificateAsync(ordered.SerialNumber)).Status.ShouldBe("issued");

        var run = await client.RunRecipeAsync(new SigyllRecipeRunRequest
        {
            TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"), RecipeId = FakeSigyll.RecipeId("set"), P12Password = "for-the-run",
            SubjectAltNames = [new("uri", "https://udaped.example/someone")]
        });
        var valid = run.Manifest.Certificates.Single(made => made.Label == "valid");
        _sigyll.EditRecipe(recipe, "valid", entry => entry with { ValidityDays = 90 });

        var remade = await client.RenewCertificateAsync(valid.SerialNumber!, new SigyllRenewal { P12Password = "for-the-renewal" });

        asked = _sigyll.RenewalsAsked[^1];
        asked.IdempotencyKey.ShouldBeNull();
        asked.Body.EnumerateObject().Select(member => (member.Name, member.Value.GetString())).ShouldBe([("p12Password", "for-the-renewal")]);
        Pkcs12Reading.Open(Convert.FromBase64String(remade.Pkcs12.ShouldNotBeNull()), "for-the-renewal").Count.ShouldBe(2);
        // The same place in the same run, and made from the entry as it is now.
        remade.Recipe.ShouldBe(new SigyllCertificateRecipe(run.Manifest.RunId, "valid", null, 2, _sigyll.Fingerprint(recipe, recipe.Entries[0])));
        remade.RecipeEntry.ShouldNotBeNull().Fingerprint.ShouldBe(remade.Recipe!.Fingerprint);
        valid.Fingerprint.ShouldNotBeNull().ShouldNotBe(remade.Recipe.Fingerprint);
    }

    [Fact]
    public async Task ARenewalIsReadWithWhatItReplacesItsPlaceInTheRecipeAndItsWarning()
    {
        using var client = Client();
        SigyllAnswers("""
            {"id":"12","serialNumber":"0B","thumbprint":"AA","trustDomain":"udap://a","profile":"Client","subject":"CN=x",
             "subjectAltNames":[{"type":"uri","value":"https://udaped.example/x/revoked"}],"keyAlgorithm":"ECDSA-P384","serverMadeKey":true,
             "notBefore":"2027-01-01T00:00:00Z","notAfter":"2028-01-01T00:00:00Z","status":"issued","requester":null,"createdAt":"2027-01-01T00:00:00Z",
             "revokedAt":null,"revocationReason":null,"revocable":true,"replaces":"0A",
             "recipe":{"runId":"r1","label":"revoked","fault":"revoked","version":3,"fingerprint":"0123456789abcdef"},
             "certificate":"PEM","chain":"CHAIN","pkcs12":"AAAA","pkcs12IncludesRoot":false,
             "recipeEntry":{"label":"revoked","fileName":"revoked.p12","status":"issued","fault":{"code":"revoked","description":"It was revoked."},
               "expectedToWork":false,"fingerprint":"0123456789abcdef","subjectAltNames":[{"type":"uri","value":"https://udaped.example/x/revoked"}]},
             "warning":"It could not be revoked."}
            """);

        var renewed = await client.RenewCertificateAsync("0A", new SigyllRenewal { P12Password = "for-the-test-only" });

        (renewed.SerialNumber, renewed.Replaces, renewed.Status, renewed.Pkcs12, renewed.Warning).ShouldBe(("0B", "0A", "issued", "AAAA", "It could not be revoked."));
        renewed.Recipe.ShouldBe(new SigyllCertificateRecipe("r1", "revoked", "revoked", 3, "0123456789abcdef"));
        var entry = renewed.RecipeEntry.ShouldNotBeNull();
        (entry.Label, entry.Status, entry.ExpectedToWork, entry.Fingerprint).ShouldBe(("revoked", "issued", false, "0123456789abcdef"));
        entry.Fault.ShouldBe(new SigyllRecipeFault("revoked", "It was revoked."));
    }

    [Fact]
    public async Task ASigyllTooOldToRenewIsToldApartFromOneThatDoesNotHaveTheCertificate()
    {
        using var client = Client();
        var renewal = new SigyllRenewal { P12Password = "for-the-test-only" };

        var unknown = await Should.ThrowAsync<SigyllException>(() => client.RenewCertificateAsync("0A", renewal));
        _sigyll.Age = SigyllAge.OldPortal;
        var tooOld = await Should.ThrowAsync<SigyllException>(() => client.RenewCertificateAsync("0A", renewal));

        (unknown.Status, unknown.Error).ShouldBe((404, "not-found"));
        (tooOld.Status, tooOld.Error).ShouldBe((404, null));
    }

    [Theory]
    [InlineData(SigyllAge.Current, true)]
    [InlineData(SigyllAge.OldAuthority, false)]
    [InlineData(SigyllAge.OldPortal, false)]
    public async Task RecipesSayHowOldTheyAreAndWhatTheirCertificatesAreMadeFromOnlyWhereSigyllDoes(SigyllAge age, bool said)
    {
        using var client = Client();
        var granted = _sigyll.GrantRecipe("udap://test-community", "set");
        _sigyll.EditRecipe(granted, "valid", entry => entry with { ValidityDays = 90 });
        _sigyll.Age = age;

        var recipe = (await client.GetRecipesAsync()).ShouldHaveSingleItem();

        recipe.Version.ShouldBe(said ? 2 : null);
        recipe.ChangedAt.ShouldBe(said ? granted.ChangedAt : null);
        recipe.Certificates.Select(entry => entry.Fingerprint)
            .ShouldBe(granted.Entries.Select(entry => said ? _sigyll.Fingerprint(granted, entry) : null));
    }

    [Fact]
    public async Task TheTestSaysWhatWorkedOrWhichStepFailed()
    {
        using var client = Client();

        var worked = await client.TestAsync();
        worked.Worked.ShouldBeTrue();
        worked.FailedStep.ShouldBeNull();
        worked.KeyId.ShouldBe(_key.KeyId);
        worked.Profiles.ShouldBe(["UDAP client in udap://test-community"]);

        // Each test asks for a new token, so a key that has stopped working is found at once.
        _sigyll.RegisteredKeys.Clear();
        var token = await client.TestAsync();
        token.Worked.ShouldBeFalse();
        token.FailedStep.ShouldBe("token");
        token.Status.ShouldBe(401);
        token.Error.ShouldBe("invalid_client");
        token.Description.ShouldNotBeNull().ShouldContain("not registered for the client");
        token.KeyId.ShouldBe(_key.KeyId);

        _sigyll.RegisteredKeys.Add(_key.PublicJwk);
        _sigyll.Instead = _ => _sigyll.Problem(403, "client-not-approved", "The client is not approved.", null);
        var api = await client.TestAsync();
        api.FailedStep.ShouldBe("api");
        api.Status.ShouldBe(403);
        api.Error.ShouldBe("client-not-approved");
        api.Description.ShouldBe("The client is not approved.");
    }

    [Fact]
    public async Task TheTestShowsWhatItSentAndGotBackWithoutAnythingThatCouldBeUsedAgain()
    {
        using var client = Client();

        var worked = await client.TestAsync();

        worked.Exchanges.Select(e => e.Step).ShouldBe(["token", "api"]);
        var token = worked.Exchanges[0];
        token.Method.ShouldBe("POST");
        token.Address.ShouldBe($"{FakeSigyll.Address}/connect/token");
        token.Status.ShouldBe(200);
        token.Form.Single(f => f.Name == "grant_type").Value.ShouldBe("client_credentials");
        token.Form.Single(f => f.Name == "client_assertion").Value.ShouldNotContain(".");
        token.Jwts.Select(j => j.Kind).Take(2).ShouldBe([UdapEd.Shared.Model.SigyllShownJwt.Assertion, UdapEd.Shared.Model.SigyllShownJwt.Proof]);
        token.Jwts[0].Header.ShouldContain(_key.KeyId);
        token.Jwts[0].Header.ShouldContain("client-authentication+jwt");
        token.Jwts[1].Header.ShouldContain("dpop+jwt");
        token.Jwts[0].Claims.ShouldContain(_sigyll.ClientId);
        token.Jwts[1].Claims.ShouldContain("\"htm\": \"POST\"");
        token.ResponseBody.ShouldNotBeNull().ShouldContain("(not shown)");

        var api = worked.Exchanges[1];
        api.Method.ShouldBe("GET");
        api.Status.ShouldBe(200);
        api.RequestHeaders.Single(h => h.Name == "Authorization").Value.ShouldStartWith("DPoP (");
        api.Jwts.ShouldHaveSingleItem().Claims.ShouldContain("\"ath\"");
        api.ResponseBody.ShouldNotBeNull().ShouldContain("UDAP client");

        // Neither the token nor a whole JWT is in what goes to the page.
        var said = System.Text.Json.JsonSerializer.Serialize(worked);
        _sigyll.TokensGiven.ShouldAllBe(given => !said.Contains(given));
        said.ShouldNotMatch(JwtShape.Pattern);

        // A refusal is shown as well, and a call outside the test writes nothing down.
        _sigyll.RegisteredKeys.Clear();
        var refused = await client.TestAsync();
        refused.Exchanges.ShouldHaveSingleItem().Status.ShouldBe(401);
        refused.Exchanges[0].ResponseBody.ShouldNotBeNull().ShouldContain("invalid_client");
        worked.Exchanges.Count.ShouldBe(2);
    }

    [Fact]
    public async Task ARecordingWritesDownOnlyWhatItsOwnerSendsWhileItIsOpenAndKeepsBackAKeyAndItsPassword()
    {
        using var client = Client();
        await client.GetProfilesAsync();
        List<UdapEd.Shared.Model.SigyllExchange> written;

        // Someone else's call, started before the recording was opened and sent while it is open.
        var go = new TaskCompletionSource();
        var someoneElse = Task.Run(async () =>
        {
            await go.Task;
            await client.GetProfilesAsync();
        });

        using (var recording = client.Record())
        {
            written = recording.Exchanges;
            go.SetResult();
            await someoneElse;

            var issued = await client.OrderCertificateAsync(new SigyllCertificateOrder
            {
                TrustDomainId = FakeSigyll.TrustDomainId("udap://test-community"),
                ProfileId = FakeSigyll.ProfileId("UDAP client"),
                SubjectAltNames = [new("uri", "https://udaped.example/people/1")],
                KeyAlgorithm = "ECDSA-P384",
                P12Password = "for-the-test-only"
            }, idempotencyKey: "order-1");

            // The caller still gets the P12 it asked for; only what is written down leaves it out.
            issued.Pkcs12.ShouldNotBeNullOrEmpty();
            var order = written.ShouldHaveSingleItem();
            order.Method.ShouldBe("POST");
            order.RequestHeaders.Single(h => h.Name == "Idempotency-Key").Value.ShouldBe("order-1");
            order.RequestHeaders.Single(h => h.Name == "Content-Type").Value.ShouldBe("application/json");
            order.RequestBody.ShouldNotBeNull().ShouldContain("\"p12Password\": \"(not shown)\"");
            order.RequestBody.ShouldContain("https://udaped.example/people/1");
            order.ResponseBody.ShouldNotBeNull().ShouldContain("\"pkcs12\": \"(not shown)\"");

            var said = System.Text.Json.JsonSerializer.Serialize(written);
            said.ShouldNotContain("for-the-test-only");
            said.ShouldNotContain(issued.Pkcs12);
            _sigyll.TokensGiven.ShouldAllBe(given => !said.Contains(given));
            said.ShouldNotMatch(JwtShape.Pattern);
        }

        // Closed: nothing more is written down.
        await client.GetProfilesAsync();
        written.Count.ShouldBe(1);
    }

    [Fact]
    public async Task NothingSecretIsLoggedOrPutInAnError()
    {
        using var client = Client();
        await client.TestAsync();
        _sigyll.Instead = _ => _sigyll.Problem(403, "client-not-approved", "The client is not approved.", null);
        var api = await client.TestAsync();
        _sigyll.RegisteredKeys.Clear();
        var token = await client.TestAsync();

        var said = string.Join("\n", _log.Lines) + System.Text.Json.JsonSerializer.Serialize(new[] { api, token });

        _log.Lines.ShouldNotBeEmpty();
        _sigyll.TokensGiven.Count.ShouldBe(2);
        _sigyll.TokensGiven.ShouldAllBe(given => !said.Contains(given));
        // Every assertion and proof is a JWT, and a JWT's header starts like this.
        said.ShouldNotMatch(JwtShape.Pattern);
        said.ShouldNotContain("PRIVATE KEY");
    }
}
