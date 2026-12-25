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
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using UdapEd.Server.Accounts;
using UdapEd.Server.Admin;

namespace UdapEd.Server.Tests;

/// <summary>
/// The signed statement UdapEd sends to the accounts server's token endpoint. The accounts server's own
/// tests say what it accepts (its design document, section 4.5); these say that UdapEd sends exactly that.
/// </summary>
public class ClientAssertionTests
{
    private const string ClientId = "udaped";
    private const string Issuer = "https://accounts.example/";

    [Fact]
    public void TheAssertionIsWhatTheAccountsServerAsksFor()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var now = new DateTimeOffset(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);

        var assertion = ClientAssertion.Create(ClientId, Issuer, "the-key-id", key.ExportPkcs8PrivateKeyPem(), now);

        var parts = assertion.Split('.');
        parts.Length.ShouldBe(3);

        using var header = JsonDocument.Parse(WebEncoders.Base64UrlDecode(parts[0]));
        header.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["alg", "kid", "typ"], ignoreOrder: true);
        header.RootElement.GetProperty("alg").GetString().ShouldBe("ES384");
        header.RootElement.GetProperty("kid").GetString().ShouldBe("the-key-id");
        header.RootElement.GetProperty("typ").GetString().ShouldBe("client-authentication+jwt");

        using var payload = JsonDocument.Parse(WebEncoders.Base64UrlDecode(parts[1]));
        payload.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["iss", "sub", "aud", "jti", "iat", "exp"], ignoreOrder: true);
        payload.RootElement.GetProperty("iss").GetString().ShouldBe(ClientId);
        payload.RootElement.GetProperty("sub").GetString().ShouldBe(ClientId);

        // One audience, a string: the issuer exactly as the provider publishes it. Not the token endpoint.
        payload.RootElement.GetProperty("aud").ValueKind.ShouldBe(JsonValueKind.String);
        payload.RootElement.GetProperty("aud").GetString().ShouldBe(Issuer);

        payload.RootElement.GetProperty("iat").GetInt64().ShouldBe(now.ToUnixTimeSeconds());
        payload.RootElement.GetProperty("exp").GetInt64().ShouldBe(now.AddSeconds(60).ToUnixTimeSeconds());
        payload.RootElement.GetProperty("jti").GetString()!.Length.ShouldBeGreaterThanOrEqualTo(32);

        // Signed with the private key: ECDSA over SHA-384, r and s side by side as a JWS carries them.
        var signature = WebEncoders.Base64UrlDecode(parts[2]);
        signature.Length.ShouldBe(96);
        key.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            .ShouldBeTrue();

        // Nothing of the private key is in it.
        var d = WebEncoders.Base64UrlEncode(key.ExportParameters(true).D!);
        Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(parts[1])).ShouldNotContain(d);
    }

    [Fact]
    public void EachAssertionHasItsOwnIdAndAnotherKeyDoesNotVerifyIt()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var pem = key.ExportPkcs8PrivateKeyPem();

        var first = ClientAssertion.Create(ClientId, Issuer, "k", pem, DateTimeOffset.UtcNow);
        var second = ClientAssertion.Create(ClientId, Issuer, "k", pem, DateTimeOffset.UtcNow);

        Claim(first, "jti").ShouldNotBe(Claim(second, "jti"));

        var parts = first.Split('.');
        other.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), WebEncoders.Base64UrlDecode(parts[2]), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            .ShouldBeFalse();
    }

    [Fact]
    public void AKeyThatIsNotP384IsNotSignedWith()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Should.Throw<InvalidOperationException>(() => ClientAssertion.Create(ClientId, Issuer, "k", key.ExportPkcs8PrivateKeyPem(), DateTimeOffset.UtcNow));
    }

    internal static string Claim(string assertion, string name)
    {
        using var payload = JsonDocument.Parse(WebEncoders.Base64UrlDecode(assertion.Split('.')[1]));

        return payload.RootElement.GetProperty(name).GetString()!;
    }

    internal static string Header(string assertion, string name)
    {
        using var header = JsonDocument.Parse(WebEncoders.Base64UrlDecode(assertion.Split('.')[0]));

        return header.RootElement.GetProperty(name).GetString()!;
    }
}

/// <summary>
/// What goes to the provider's token endpoint: unsigned when UdapEd has no key, signed when it has, and one
/// way after another while a key is being brought into use.
/// </summary>
public class SignedTokenRequestsTests
{
    private const string Issuer = "https://accounts.example/";
    private const string TokenEndpoint = "https://accounts.example/connect/token";
    private const string Tokens = """{"id_token":"x","token_type":"Bearer"}""";

    private static readonly ProviderEndpoints Provider = new(Issuer, [TokenEndpoint]);

    private static ClientSigningKey NewKey(string keyId)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        return new ClientSigningKey(keyId, key.ExportPkcs8PrivateKeyPem());
    }

    private static FormUrlEncodedContent CodeRedemption(string? secret = null)
    {
        var form = new Dictionary<string, string>
        {
            ["client_id"] = "udaped",
            ["code"] = "the-code",
            ["grant_type"] = "authorization_code",
            ["redirect_uri"] = "https://udaped.example/signin-oidc",
            ["code_verifier"] = "the-verifier"
        };

        if (secret != null)
        {
            form["client_secret"] = secret;
        }

        return new FormUrlEncodedContent(form);
    }

    /// <summary>Stands in for the provider: answers each request with the next answer, and keeps what it was sent.</summary>
    private sealed class Provider_(params (HttpStatusCode Status, string Body)[] answers) : HttpMessageHandler
    {
        private readonly Queue<(HttpStatusCode Status, string Body)> _answers = new(answers);

        public List<(HttpMethod Method, string Url, Dictionary<string, string> Form)> Received { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            Received.Add((request.Method, request.RequestUri!.AbsoluteUri, QueryHelpers.ParseQuery(body).ToDictionary(f => f.Key, f => f.Value.ToString())));
            var (status, answer) = _answers.Count > 0 ? _answers.Dequeue() : (HttpStatusCode.OK, Tokens);

            return new HttpResponseMessage(status) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }

    private static readonly (HttpStatusCode, string) Refused = (HttpStatusCode.Unauthorized, """{"error":"invalid_client","error_description":"The client is not allowed."}""");

    private static HttpClient Client(Provider_ provider, List<string>? log, params ClientSigningKey[] keys) => new(new SignedTokenRequests(
        _ => Task.FromResult<IReadOnlyList<ClientSigningKey>>(keys),
        _ => Task.FromResult<ProviderEndpoints?>(Provider),
        log == null ? NullLogger.Instance : new ListLogger(log))
    {
        InnerHandler = provider
    });

    [Fact]
    public async Task WithNoKeyTheRequestGoesOutAsThePublicClientItWas()
    {
        var provider = new Provider_();
        using var client = Client(provider, null);

        var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var sent = provider.Received.Single();
        sent.Form.Keys.ShouldBe(["client_id", "code", "grant_type", "redirect_uri", "code_verifier"], ignoreOrder: true);
        sent.Form["code_verifier"].ShouldBe("the-verifier");
    }

    [Fact]
    public async Task WithAKeyInUseTheRequestIsSignedAndStillCarriesPkce()
    {
        var key = NewKey("in-use");
        var provider = new Provider_();
        using var client = Client(provider, null, key);

        var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldBe(Tokens);

        var sent = provider.Received.Single();
        sent.Method.ShouldBe(HttpMethod.Post);
        sent.Url.ShouldBe(TokenEndpoint);
        sent.Form["client_assertion_type"].ShouldBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        sent.Form["client_id"].ShouldBe("udaped");
        sent.Form["code"].ShouldBe("the-code");
        sent.Form["grant_type"].ShouldBe("authorization_code");
        sent.Form["redirect_uri"].ShouldBe("https://udaped.example/signin-oidc");
        sent.Form["code_verifier"].ShouldBe("the-verifier");

        var assertion = sent.Form["client_assertion"];
        ClientAssertionTests.Header(assertion, "kid").ShouldBe("in-use");
        ClientAssertionTests.Header(assertion, "alg").ShouldBe("ES384");
        ClientAssertionTests.Header(assertion, "typ").ShouldBe("client-authentication+jwt");
        ClientAssertionTests.Claim(assertion, "iss").ShouldBe("udaped");
        ClientAssertionTests.Claim(assertion, "sub").ShouldBe("udaped");
        ClientAssertionTests.Claim(assertion, "aud").ShouldBe(Issuer);

        // It verifies with the public half of that key.
        using var verify = ECDsa.Create();
        verify.ImportFromPem(key.PrivateKeyPem);
        var parts = assertion.Split('.');
        verify.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), WebEncoders.Base64UrlDecode(parts[2]), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            .ShouldBeTrue();
    }

    [Fact]
    public async Task ARefreshIsSignedTheSameWay()
    {
        var provider = new Provider_();
        using var client = Client(provider, null, NewKey("in-use"));

        await client.PostAsync(TokenEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "udaped",
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = "the-refresh-token"
        }));

        var sent = provider.Received.Single();
        sent.Form["refresh_token"].ShouldBe("the-refresh-token");
        ClientAssertionTests.Header(sent.Form["client_assertion"], "kid").ShouldBe("in-use");
    }

    [Fact]
    public async Task AWaitingKeyIsTriedFirstAndWhenItIsRefusedTheKeyInUseIsTried()
    {
        var log = new List<string>();
        var provider = new Provider_(Refused);
        using var client = Client(provider, log, NewKey("waiting"), NewKey("in-use"));

        var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        provider.Received.Count.ShouldBe(2);
        ClientAssertionTests.Header(provider.Received[0].Form["client_assertion"], "kid").ShouldBe("waiting");
        ClientAssertionTests.Header(provider.Received[1].Form["client_assertion"], "kid").ShouldBe("in-use");

        // The same code and verifier each time, and a new assertion each time.
        provider.Received.ShouldAllBe(r => r.Form["code"] == "the-code" && r.Form["code_verifier"] == "the-verifier");
        ClientAssertionTests.Claim(provider.Received[0].Form["client_assertion"], "jti")
            .ShouldNotBe(ClientAssertionTests.Claim(provider.Received[1].Form["client_assertion"], "jti"));

        log.ShouldContain(line => line.Contains("waiting") && line.Contains("udaped"));
    }

    [Fact]
    public async Task WhenTheProviderAlreadyHasTheWaitingKeyNothingElseIsTried()
    {
        var provider = new Provider_();
        using var client = Client(provider, null, NewKey("waiting"), NewKey("in-use"));

        (await client.PostAsync(TokenEndpoint, CodeRedemption())).StatusCode.ShouldBe(HttpStatusCode.OK);

        ClientAssertionTests.Header(provider.Received.Single().Form["client_assertion"], "kid").ShouldBe("waiting");
    }

    [Fact]
    public async Task WhenEveryKeyIsRefusedTheRequestGoesOutUnsignedSoAPublicRegistrationStillWorks()
    {
        // The provider still has UdapEd as a public client: it refuses an assertion and accepts none.
        var provider = new Provider_(Refused, Refused);
        using var client = Client(provider, null, NewKey("waiting"), NewKey("in-use"));

        var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        provider.Received.Count.ShouldBe(3);
        provider.Received[2].Form.Keys.ShouldBe(["client_id", "code", "grant_type", "redirect_uri", "code_verifier"], ignoreOrder: true);
    }

    [Fact]
    public async Task WhenNothingIsAcceptedTheProvidersLastAnswerIsWhatTheSignInHandlerSees()
    {
        var provider = new Provider_(Refused, Refused);
        using var client = Client(provider, null, NewKey("in-use"));

        var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await response.Content.ReadAsStringAsync()).ShouldContain("invalid_client");
        provider.Received.Count.ShouldBe(2);
    }

    [Fact]
    public async Task AnyOtherRefusalIsFinal()
    {
        foreach (var (status, body) in new[]
                 {
                     (HttpStatusCode.BadRequest, """{"error":"invalid_grant"}"""),
                     (HttpStatusCode.InternalServerError, "not json"),
                     (HttpStatusCode.BadRequest, "not json"),
                     (HttpStatusCode.BadRequest, """["invalid_client"]""")
                 })
        {
            var provider = new Provider_((status, body));
            using var client = Client(provider, null, NewKey("waiting"), NewKey("in-use"));

            var response = await client.PostAsync(TokenEndpoint, CodeRedemption());

            response.StatusCode.ShouldBe(status);
            (await response.Content.ReadAsStringAsync()).ShouldBe(body);
            provider.Received.Count.ShouldBe(1);
        }
    }

    [Fact]
    public async Task ASecretIsNeverSentBesideASignatureAndIsOnlyTheLastResort()
    {
        var provider = new Provider_(Refused);
        using var client = Client(provider, null, NewKey("in-use"));

        await client.PostAsync(TokenEndpoint, CodeRedemption(secret: "from-configuration"));

        provider.Received[0].Form.ShouldContainKey("client_assertion");
        provider.Received[0].Form.ShouldNotContainKey("client_secret");

        // Only a provider that was set up with a secret gets it, as before there were keys.
        provider.Received[1].Form.ShouldNotContainKey("client_assertion");
        provider.Received[1].Form["client_secret"].ShouldBe("from-configuration");
    }

    [Fact]
    public async Task OnlyRequestsToTheTokenEndpointAreSigned()
    {
        var provider = new Provider_();
        using var client = Client(provider, null, NewKey("in-use"));

        await client.GetAsync("https://accounts.example/.well-known/openid-configuration");
        await client.PostAsync("https://accounts.example/connect/userinfo", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "udaped" }));
        await client.PostAsync("https://elsewhere.example/connect/token", CodeRedemption());
        await client.PostAsync(TokenEndpoint, new StringContent("""{"client_id":"udaped"}""", Encoding.UTF8, "application/json"));

        provider.Received.Count.ShouldBe(4);
        provider.Received.ShouldAllBe(r => !r.Form.ContainsKey("client_assertion"));
        provider.Received[2].Form["code_verifier"].ShouldBe("the-verifier");
    }

    [Fact]
    public async Task AKeyThatCannotSignIsPassedOverAndNothingOfItIsLogged()
    {
        var log = new List<string>();
        var broken = new ClientSigningKey("broken", "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5IGJ1dCBsb25nIGVub3VnaCB0byBsb29rIGxpa2Ugb25l\n-----END PRIVATE KEY-----");
        var provider = new Provider_();
        using var client = Client(provider, log, broken, NewKey("in-use"));

        (await client.PostAsync(TokenEndpoint, CodeRedemption())).StatusCode.ShouldBe(HttpStatusCode.OK);

        ClientAssertionTests.Header(provider.Received.Single().Form["client_assertion"], "kid").ShouldBe("in-use");
        log.ShouldContain(line => line.Contains("broken"));
        log.ShouldAllBe(line => !line.Contains("bm90IGEga2V5") && !line.Contains("PRIVATE KEY"));
    }

    [Fact]
    public async Task NothingIsLoggedOfAKeyThatSigns()
    {
        var log = new List<string>();
        var waiting = NewKey("waiting");
        var inUse = NewKey("in-use");
        var provider = new Provider_(Refused, Refused);
        using var client = Client(provider, log, waiting, inUse);

        await client.PostAsync(TokenEndpoint, CodeRedemption());

        log.Count.ShouldBe(2);
        foreach (var line in log)
        {
            line.ShouldNotContain("PRIVATE KEY");
            line.ShouldNotContain(waiting.PrivateKeyPem.Split('\n')[1]);
            line.ShouldNotContain(inUse.PrivateKeyPem.Split('\n')[1]);
            line.ShouldNotMatch(JwtShape.Pattern);
        }
    }

    private sealed class ListLogger(List<string> lines) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            lines.Add(formatter(state, exception) + exception);
    }
}

/// <summary>Where the private half of the accounts key is kept, and what UdapEd does when it has no database.</summary>
public class AccountsKeySettingsTests
{
    [Theory]
    [InlineData(null, "projects/p1/secrets/udaped-sigyll-client-key", "projects/p1/secrets/udaped-accounts-client-key")]
    [InlineData("", "projects/p1/secrets/udaped-sigyll-client-key/", "projects/p1/secrets/udaped-accounts-client-key")]
    [InlineData("another-name", "projects/p1/secrets/udaped-sigyll-client-key", "projects/p1/secrets/another-name")]
    [InlineData("projects/p2/secrets/its-own", "projects/p1/secrets/udaped-sigyll-client-key", "projects/p2/secrets/its-own")]
    [InlineData("projects/p2/secrets/its-own/", null, "projects/p2/secrets/its-own")]
    [InlineData(null, null, null)]
    [InlineData("another-name", null, null)]
    [InlineData(null, "not-a-secret-name", null)]
    public void TheAccountsKeyHasASecretOfItsOwnBesideTheSigyllKeys(string? configured, string? sigyllSecret, string? expected)
    {
        PrivateKeyVaults.AccountsSecret(configured, sigyllSecret).ShouldBe(expected);
    }

    [Fact]
    public async Task WithoutADatabaseNothingStandsBetweenTheSignInHandlerAndTheProvider()
    {
        await using var factory = ServerFactory.Create(accounts: true);

        var options = factory.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(AccountSetup.ProviderScheme);

        options.BackchannelHttpHandler.ShouldBeNull();
        options.UsePkce.ShouldBeTrue();
        factory.Services.GetService<ApiClientKeyService>().ShouldBeNull();
    }
}
