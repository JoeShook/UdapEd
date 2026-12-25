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
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Shouldly;
using UdapEd.Server.Accounts;
using UdapEd.Server.Admin;

namespace UdapEd.Server.Tests;

/// <summary>
/// A whole sign-in, from "Sign in" to the session cookie, against a stand-in for the accounts server. It
/// shows what UdapEd's sign-in handler really sends to the token endpoint: nothing but PKCE while there is no
/// key, and a signed assertion once there is one.
/// </summary>
[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class SignInWithKeyTests(DatabaseFixture fixture) : IAsyncLifetime
{
    private readonly MemoryVault _vault = new();
    private readonly StandInProvider _provider = new();
    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        await using var command = NpgsqlDataSource.Create(fixture.OwnerConnectionString).CreateCommand("DELETE FROM udaped.api_client_key");
        await command.ExecuteNonQueryAsync();

        _factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<PrivateKeyVaults>();
                services.AddSingleton(new PrivateKeyVaults(new Dictionary<string, IPrivateKeyVault>
                {
                    [ApiClientKeyService.Sigyll] = new MemoryVault(),
                    [ApiClientKeyService.Accounts] = _vault
                }));

                // The provider is not on the network: what would go to it goes to the stand-in. UdapEd's own
                // signing step stays where it is, in front of it.
                services.PostConfigure<OpenIdConnectOptions>(AccountSetup.ProviderScheme, oidc =>
                    ((DelegatingHandler)oidc.BackchannelHttpHandler!).InnerHandler = _provider);

                // These tests sign in for real, so the session's cookie says who is asking, as it does when deployed,
                // not the header the other tests name a person with.
                services.PostConfigure<AuthenticationOptions>(options => options.DefaultAuthenticateScheme = AccountSetup.CookieScheme);
            }));
    }

    public async Task DisposeAsync() => await _factory.DisposeAsync();

    [Fact]
    public async Task WithNoKeySignInIsAPublicClientWithPkce()
    {
        var redemption = await SignInAsync();

        redemption.Form.ShouldNotContainKey("client_assertion");
        redemption.Form.ShouldNotContainKey("client_assertion_type");
        redemption.Form.ShouldNotContainKey("client_secret");
        redemption.Form["client_id"].ShouldBe("udaped-test");
        redemption.Form["grant_type"].ShouldBe("authorization_code");
        redemption.Form["code_verifier"].Length.ShouldBeGreaterThanOrEqualTo(43);
        _provider.TokenRequests.Count.ShouldBe(1);
    }

    [Fact]
    public async Task WithAKeyInUseSignInProvesTheAppWithASignedAssertion()
    {
        var keys = _factory.Services.GetRequiredService<ApiClientKeyService>();
        var key = await keys.CreateAsync(ApiClientKeyService.Accounts, "an administrator");
        (await keys.ConfirmAsync(ApiClientKeyService.Accounts, key.KeyId)).ShouldBeTrue();

        var redemption = await SignInAsync();

        redemption.Form["client_assertion_type"].ShouldBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        redemption.Form["client_id"].ShouldBe("udaped-test");
        redemption.Form["code_verifier"].Length.ShouldBeGreaterThanOrEqualTo(43);
        redemption.Form.ShouldNotContainKey("client_secret");
        _provider.TokenRequests.Count.ShouldBe(1);

        var assertion = redemption.Form["client_assertion"];
        ClientAssertionTests.Header(assertion, "alg").ShouldBe("ES384");
        ClientAssertionTests.Header(assertion, "kid").ShouldBe(key.KeyId);
        ClientAssertionTests.Header(assertion, "typ").ShouldBe("client-authentication+jwt");
        ClientAssertionTests.Claim(assertion, "iss").ShouldBe("udaped-test");
        ClientAssertionTests.Claim(assertion, "sub").ShouldBe("udaped-test");

        // The audience is the issuer from the provider's discovery document, not the token endpoint.
        ClientAssertionTests.Claim(assertion, "aud").ShouldBe(StandInProvider.Issuer);

        // The public key the administrator was shown verifies it.
        using var jwk = JsonDocument.Parse(key.PublicJwk);
        using var verify = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint
            {
                X = WebEncoders.Base64UrlDecode(jwk.RootElement.GetProperty("x").GetString()!),
                Y = WebEncoders.Base64UrlDecode(jwk.RootElement.GetProperty("y").GetString()!)
            }
        });
        var parts = assertion.Split('.');
        verify.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), WebEncoders.Base64UrlDecode(parts[2]), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            .ShouldBeTrue();
    }

    [Fact]
    public async Task WhileAKeyWaitsAndTheProviderDoesNotHaveItYetSignInStillWorks()
    {
        var keys = _factory.Services.GetRequiredService<ApiClientKeyService>();
        var key = await keys.CreateAsync(ApiClientKeyService.Accounts, "an administrator");

        // The provider still has UdapEd as a public app, so it refuses the assertion.
        _provider.RefuseAssertions = true;

        var redemption = await SignInAsync();

        _provider.TokenRequests.Count.ShouldBe(2);
        ClientAssertionTests.Header(_provider.TokenRequests[0].Form["client_assertion"], "kid").ShouldBe(key.KeyId);
        redemption.Form.ShouldNotContainKey("client_assertion");
        redemption.Form["code"].ShouldBe(_provider.TokenRequests[0].Form["code"]);
    }

    /// <summary>Goes through a sign-in and returns the token request the provider accepted.</summary>
    private async Task<(string Url, Dictionary<string, string> Form)> SignInAsync()
    {
        using var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, BaseAddress = new Uri("https://localhost") });

        var challenge = await browser.GetAsync("account/sign-in");
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        challenge.Headers.Location!.GetLeftPart(UriPartial.Path).ShouldBe(StandInProvider.Issuer + "connect/authorize");

        var asked = QueryHelpers.ParseQuery(challenge.Headers.Location.Query);
        asked["client_id"].ToString().ShouldBe("udaped-test");
        asked["response_type"].ToString().ShouldBe("code");
        asked["code_challenge_method"].ToString().ShouldBe("S256");
        _provider.Nonce = asked["nonce"].ToString();

        // The provider sends the browser back with a code.
        var returned = await browser.GetAsync(QueryHelpers.AddQueryString("signin-oidc", new Dictionary<string, string?>
        {
            ["code"] = "the-code",
            ["state"] = asked["state"].ToString(),
            ["iss"] = StandInProvider.Issuer
        }));

        returned.StatusCode.ShouldBe(HttpStatusCode.Redirect, await returned.Content.ReadAsStringAsync());
        returned.Headers.Location!.OriginalString.ShouldBe("/");
        returned.Headers.GetValues("Set-Cookie").ShouldContain(cookie => cookie.StartsWith(".UdapEd.Account="));

        // The session says who signed in and at which provider: what is kept for a person is theirs to read.
        (await browser.GetAsync("api/profile")).StatusCode.ShouldNotBe(HttpStatusCode.Unauthorized);
        (await browser.GetAsync("api/my-certificates")).StatusCode.ShouldNotBe(HttpStatusCode.Unauthorized);

        var accepted = _provider.TokenRequests[^1];
        accepted.Form["code"].ShouldBe("the-code");

        return accepted;
    }

    /// <summary>
    /// As much of an OpenID Connect provider as a sign-in needs: its discovery document, its signing key and a
    /// token endpoint that gives an ID token.
    /// </summary>
    private sealed class StandInProvider : HttpMessageHandler
    {
        public const string Issuer = "https://accounts.example/";

        private readonly RSA _key = RSA.Create(2048);

        public List<(string Url, Dictionary<string, string> Form)> TokenRequests { get; } = [];

        public string Nonce { get; set; } = string.Empty;

        /// <summary>Answer as a provider that has the app registered as public.</summary>
        public bool RefuseAssertions { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/.well-known/openid-configuration":
                    return Json(HttpStatusCode.OK, new Dictionary<string, object>
                    {
                        ["issuer"] = Issuer,
                        ["authorization_endpoint"] = Issuer + "connect/authorize",
                        ["token_endpoint"] = Issuer + "connect/token",
                        ["jwks_uri"] = Issuer + ".well-known/jwks",
                        ["response_types_supported"] = new[] { "code" },
                        ["subject_types_supported"] = new[] { "public" },
                        ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
                        ["token_endpoint_auth_methods_supported"] = new[] { "private_key_jwt", "none" }
                    });

                case "/.well-known/jwks":
                    var parameters = _key.ExportParameters(false);
                    return Json(HttpStatusCode.OK, new Dictionary<string, object>
                    {
                        ["keys"] = new[]
                        {
                            new Dictionary<string, string>
                            {
                                ["kty"] = "RSA", ["kid"] = "provider-key", ["use"] = "sig", ["alg"] = "RS256",
                                ["n"] = WebEncoders.Base64UrlEncode(parameters.Modulus!), ["e"] = WebEncoders.Base64UrlEncode(parameters.Exponent!)
                            }
                        }
                    });

                case "/connect/token":
                    var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken)).ToDictionary(f => f.Key, f => f.Value.ToString());
                    TokenRequests.Add((request.RequestUri.AbsoluteUri, form));

                    if (RefuseAssertions && form.ContainsKey("client_assertion"))
                    {
                        return Json(HttpStatusCode.Unauthorized, new Dictionary<string, object> { ["error"] = "invalid_client" });
                    }

                    return Json(HttpStatusCode.OK, new Dictionary<string, object>
                    {
                        ["token_type"] = "Bearer",
                        ["access_token"] = "not-used",
                        ["expires_in"] = 600,
                        ["id_token"] = IdToken(form["client_id"])
                    });

                default:
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
        }

        private string IdToken(string clientId)
        {
            var now = DateTimeOffset.UtcNow;
            var header = Encode(new Dictionary<string, object> { ["alg"] = "RS256", ["kid"] = "provider-key", ["typ"] = "JWT" });
            var payload = Encode(new Dictionary<string, object>
            {
                ["iss"] = Issuer, ["aud"] = clientId, ["sub"] = "a-person", ["name"] = "A Person", ["nonce"] = Nonce,
                ["iat"] = now.ToUnixTimeSeconds(), ["exp"] = now.AddMinutes(10).ToUnixTimeSeconds()
            });
            var signature = _key.SignData(Encoding.ASCII.GetBytes($"{header}.{payload}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            return $"{header}.{payload}.{WebEncoders.Base64UrlEncode(signature)}";
        }

        private static string Encode(object value) => WebEncoders.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(value));

        private static HttpResponseMessage Json(HttpStatusCode status, object value) =>
            new(status) { Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json") };
    }
}
