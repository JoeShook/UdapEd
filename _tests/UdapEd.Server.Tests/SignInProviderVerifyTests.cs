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
using System.Text;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Shouldly;
using UdapEd.Server.Accounts;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// The Verify button on the page "Sign-in provider": does the provider answer, and does it accept each key
/// UdapEd may sign with. The provider here is a stand-in that knows some keys by their id.
/// </summary>
public class SignInProviderVerifierTests
{
    internal const string Address = "https://accounts.example";
    internal const string Issuer = "https://accounts.example/";
    internal const string TokenEndpoint = "https://accounts.example/connect/token";
    internal const string ReturnAddress = "https://udaped.example/signin-oidc";

    internal static readonly ProviderEndpoints Provider = new(Issuer, [TokenEndpoint]) { TokenEndpoint = TokenEndpoint };

    internal static ClientSigningKey NewKey(string keyId)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        return new ClientSigningKey(keyId, key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>
    /// Answers the way the accounts server does: the key is judged before the code. A key it knows gets
    /// <c>invalid_grant</c> for the made-up code, any other gets <c>invalid_client</c>.
    /// </summary>
    internal sealed class StandIn(params string[] knownKeyIds) : HttpMessageHandler, IHttpClientFactory
    {
        public List<Dictionary<string, string>> Received { get; } = [];

        /// <summary>When set, every request gets this instead.</summary>
        public Func<HttpResponseMessage>? Always { get; set; }

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.RequestUri!.AbsoluteUri.ShouldBe(TokenEndpoint);
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken)).ToDictionary(f => f.Key, f => f.Value.ToString());
            Received.Add(form);

            if (Always != null)
            {
                return Always();
            }

            var known = knownKeyIds.Contains(ClientAssertionTests.Header(form["client_assertion"], "kid"));

            return Json(HttpStatusCode.BadRequest, known
                ? """{"error":"invalid_grant","error_description":"The specified authorization code is invalid."}"""
                : """{"error":"invalid_client","error_description":"The specified client assertion is invalid."}""");
        }

        public static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    internal static SignInProviderVerifier Verifier(StandIn provider, ProviderEndpoints? endpoints, params ClientSigningKey[] keys) => new(
        Address, "udaped",
        _ => Task.FromResult<IReadOnlyList<ClientSigningKey>>(keys),
        _ => Task.FromResult(endpoints),
        provider);

    [Fact]
    public async Task AKeyTheProviderKnowsIsVerifiedAndOneItDoesNotKnowIsNot()
    {
        var provider = new StandIn("in-use");

        var check = await Verifier(provider, Provider, NewKey("waiting"), NewKey("in-use")).VerifyAsync(ReturnAddress);

        check.Answers.ShouldBeTrue();
        check.Address.ShouldBe(Address);
        check.Issuer.ShouldBe(Issuer);
        check.Keys.Select(k => (k.KeyId, k.Accepted)).ShouldBe([("waiting", false), ("in-use", true)]);
        check.Keys[0].Detail.ShouldBe("The provider answered invalid_client: The specified client assertion is invalid.");
        check.Keys[1].Detail.ShouldBeNull();
    }

    [Fact]
    public async Task WhatIsSentIsASignedRequestForACodeThatNeverExistedAndNoSecret()
    {
        var provider = new StandIn("k1");

        await Verifier(provider, Provider, NewKey("k1")).VerifyAsync(ReturnAddress);

        var sent = provider.Received.Single();
        sent.Keys.ShouldBe(["grant_type", "code", "code_verifier", "redirect_uri", "client_id", "client_assertion_type", "client_assertion"], ignoreOrder: true);
        sent["grant_type"].ShouldBe("authorization_code");
        sent["redirect_uri"].ShouldBe(ReturnAddress);
        sent["client_id"].ShouldBe("udaped");
        sent["client_assertion_type"].ShouldBe(ClientAssertion.AssertionType);
        ClientAssertionTests.Claim(sent["client_assertion"], "aud").ShouldBe(Issuer);
        ClientAssertionTests.Claim(sent["client_assertion"], "iss").ShouldBe("udaped");
    }

    [Fact]
    public async Task WithNoKeyTheProviderIsOnlyAskedToDescribeItself()
    {
        var provider = new StandIn();

        var check = await Verifier(provider, Provider).VerifyAsync(ReturnAddress);

        check.Answers.ShouldBeTrue();
        check.Keys.ShouldBeEmpty();
        provider.Received.ShouldBeEmpty();
    }

    [Fact]
    public async Task AProviderThatDoesNotDescribeItselfIsNotAnsweringAndNoKeyIsSent()
    {
        var provider = new StandIn("k1");

        var silent = await new SignInProviderVerifier(Address, "udaped",
            _ => Task.FromResult<IReadOnlyList<ClientSigningKey>>([NewKey("k1")]),
            _ => throw new InvalidOperationException("IDX20803: Unable to obtain configuration."),
            provider).VerifyAsync(ReturnAddress);

        silent.Answers.ShouldBeFalse();
        silent.Problem.ShouldBe($"It did not describe itself at {Address}: IDX20803: Unable to obtain configuration.");

        var noEndpoint = await Verifier(provider, new ProviderEndpoints(Issuer, []), NewKey("k1")).VerifyAsync(ReturnAddress);

        noEndpoint.Answers.ShouldBeFalse();
        noEndpoint.Problem.ShouldBe($"What {Address} returned names no issuer or no token endpoint.");
        provider.Received.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnAnswerThatDoesNotTellIsReportedAsItCameAndCountsAsNeither()
    {
        var provider = new StandIn { Always = () => StandIn.Json(HttpStatusCode.TooManyRequests, """{"error":"temporarily_unavailable","error_description":"Too many requests."}""") };
        (await Verifier(provider, Provider, NewKey("k1")).VerifyAsync(ReturnAddress)).Keys.Single()
            .ShouldSatisfyAllConditions(k => k.Accepted.ShouldBeNull(), k => k.Detail.ShouldBe("The provider answered temporarily_unavailable: Too many requests."));

        provider.Always = () => new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new StringContent("<html>") };
        (await Verifier(provider, Provider, NewKey("k1")).VerifyAsync(ReturnAddress)).Keys.Single()
            .ShouldSatisfyAllConditions(k => k.Accepted.ShouldBeNull(), k => k.Detail.ShouldBe("The provider answered 502 with nothing that tells whether it knows the key."));

        // Tokens for a made-up code would be the provider's fault, not proof of anything about the key.
        provider.Always = () => StandIn.Json(HttpStatusCode.OK, """{"id_token":"x"}""");
        (await Verifier(provider, Provider, NewKey("k1")).VerifyAsync(ReturnAddress)).Keys.Single().Accepted.ShouldBeNull();

        provider.Always = () => throw new HttpRequestException("No such host is known.");
        (await Verifier(provider, Provider, NewKey("k1")).VerifyAsync(ReturnAddress)).Keys.Single()
            .Detail.ShouldBe("The provider's token endpoint did not answer: No such host is known.");
    }

    [Fact]
    public async Task AKeyThatCannotSignIsSaidSoAndNothingOfItIsSentOrShown()
    {
        var provider = new StandIn();
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = wrongCurve.ExportPkcs8PrivateKeyPem();

        var key = (await Verifier(provider, Provider, new ClientSigningKey("k1", pem)).VerifyAsync(ReturnAddress)).Keys.Single();

        key.Accepted.ShouldBeNull();
        key.Detail.ShouldBe("UdapEd could not sign with this key (InvalidOperationException). Nothing was sent to the provider.");
        provider.Received.ShouldBeEmpty();
    }
}

[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class SignInProviderVerifyEndpointTests(DatabaseFixture fixture)
{
    private const string Url = "api/admin/sign-in-provider/verify";

    [Fact]
    public async Task OnlyAnAdministratorVerifiesAndTheReturnAddressSentIsThisUdapEds()
    {
        var provider = new SignInProviderVerifierTests.StandIn("k1");
        await using var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<SignInProviderVerifier>();
                services.AddSingleton(SignInProviderVerifierTests.Verifier(provider, SignInProviderVerifierTests.Provider, SignInProviderVerifierTests.NewKey("k1")));
            }));

        (await factory.Visitor().PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await factory.SignedIn("someone").PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        provider.Received.ShouldBeEmpty();

        var response = await factory.SignedIn("admin-1", "admin").PostAsync(Url, null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var check = (await response.Content.ReadFromJsonAsync<SignInProviderCheck>())!;

        check.Answers.ShouldBeTrue();
        check.Keys.Single().Accepted.ShouldBe(true);
        provider.Received.Single()["redirect_uri"].ShouldBe("https://localhost/signin-oidc");
        (await response.Content.ReadAsStringAsync()).ShouldNotContain("PRIVATE");
    }

    [Fact]
    public async Task WithoutADatabaseThereIsNothingToVerify()
    {
        await using var factory = ServerFactory.Create(accounts: true);

        (await factory.SignedIn("admin-1", "admin").PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
