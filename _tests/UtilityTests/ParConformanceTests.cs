#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Certificates;
using Udap.Model;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using UdapEd.Shared.Conformance;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UtilityTests;

public class ParConformanceTests
{
    private const string ParEndpoint = "https://as.example.org/connect/par";
    private const string TokenEndpoint = "https://as.example.org/connect/token";
    private const string ClientId = "client-123";
    private const string RequestUri = "urn:ietf:params:oauth:request_uri:6C4D2F1A0B9E8D7C6B5A4F3E2D1C0B9A";

    private static readonly long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    // ---------- metadata ----------

    [Fact]
    public void SignedEndpoint_IsReadFromSignedMetadata()
    {
        var signedMetadata = Jwt(new JsonObject { ["pushed_authorization_request_endpoint"] = ParEndpoint });

        ParConformance.SignedEndpoint(signedMetadata).ShouldBe(ParEndpoint);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-jwt")]
    public void SignedEndpoint_IsNullWithoutSignedMetadata(string? signedMetadata)
    {
        ParConformance.SignedEndpoint(signedMetadata).ShouldBeNull();
    }

    [Fact]
    public void SignedEndpoint_IsNullWhenTheClaimIsAbsent()
    {
        ParConformance.SignedEndpoint(Jwt(new JsonObject { ["token_endpoint"] = TokenEndpoint })).ShouldBeNull();
    }

    [Theory]
    [InlineData("https://as.example.org/connect/par", "https://as.example.org")]
    [InlineData("https://as.example.org/tenant/a/connect/par", "https://as.example.org/tenant/a")]
    [InlineData("https://as.example.org/par", "https://as.example.org")]
    [InlineData("not a url", null)]
    public void GuessBaseUrl_DropsTheLastTwoPathSegments(string endpoint, string? expected)
    {
        ParConformance.GuessBaseUrl(endpoint).ShouldBe(expected);
    }

    // ---------- building the form ----------

    [Fact]
    public void Assemble_PutsTheRequestParametersBeforeClientAuthentication()
    {
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        request.Form.Select(p => p.Key).ShouldBe(
        [
            "response_type", "state", "client_id", "scope", "redirect_uri", "code_challenge", "code_challenge_method",
            "client_assertion_type", "client_assertion", "udap"
        ]);
        request.Form.Single(p => p.Key == "client_assertion_type").Value
            .ShouldBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        request.Form.Single(p => p.Key == "udap").Value.ShouldBe("1");
        request.ClientAssertion.ShouldBe("assertion");
        request.Audience.ShouldBe(ParEndpoint);
        request.ExtensionNames.ShouldBe(["hl7-b2b"]);
    }

    [Fact]
    public void Assemble_AddsClientIdWhenTheParametersLackIt()
    {
        var model = BuildModel();
        model.Parameters.RemoveAll(p => p.Key == "client_id");

        var request = PushedAuthorizationWire.Assemble(model, "assertion");

        request.Form[0].ShouldBe(new KeyValuePair<string, string>("client_id", ClientId));
    }

    [Fact]
    public void ParseExtensions_KeepsEachObjectAsJson()
    {
        var parsed = PushedAuthorizationWire.ParseExtensions(new Dictionary<string, string>
        {
            ["hl7-b2b"] = """{"version":"1","organization_id":"https://example.org/org/1","purpose_of_use":["urn:oid:2.16.840.1.113883.5.8#TREAT"]}""",
            ["empty"] = " "
        });

        parsed.Keys.ShouldBe(["hl7-b2b"]);
        parsed["hl7-b2b"].GetProperty("organization_id").GetString().ShouldBe("https://example.org/org/1");
    }

    // ---------- sending ----------

    [Fact]
    public async Task Send_ReadsASuccessfulResponse()
    {
        var handler = new StubHandler(HttpStatusCode.Created, $$"""{"request_uri":"{{RequestUri}}","expires_in":60}""");
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        var result = await PushedAuthorizationWire.SendAsync(UdapClientFor(handler), request);

        result.IsError.ShouldBeFalse();
        result.StatusCode.ShouldBe(201);
        result.RequestUri.ShouldBe(RequestUri);
        result.ExpiresIn.ShouldBe(60);
        result.ExpiresAtUtc.ShouldBe(result.ReceivedAtUtc.AddSeconds(60));

        handler.Method.ShouldBe(HttpMethod.Post);
        handler.Uri.ShouldBe(ParEndpoint);
        handler.ContentType.ShouldBe("application/x-www-form-urlencoded");
        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("client_assertion=assertion");
        handler.Body.ShouldContain("scope=system%2F%2A.read+udap");
        handler.Body.ShouldNotContain("request_uri");
    }

    [Fact]
    public async Task Send_ReadsAnErrorResponse()
    {
        var handler = new StubHandler(HttpStatusCode.BadRequest, """{"error":"invalid_request","error_description":"Missing state"}""");
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        var result = await PushedAuthorizationWire.SendAsync(UdapClientFor(handler), request);

        result.IsError.ShouldBeTrue();
        result.StatusCode.ShouldBe(400);
        result.Error.ShouldBe("invalid_request");
        result.ErrorDescription.ShouldBe("Missing state");
        result.RequestUri.ShouldBeNull();
    }

    [Fact]
    public async Task Send_ReportsATransportFailureInsteadOfThrowing()
    {
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        var result = await PushedAuthorizationWire.SendAsync(UdapClientFor(new ThrowingHandler()), request);

        result.IsError.ShouldBeTrue();
        result.Failure.ShouldBe("connection refused");
    }

    [Fact]
    public async Task Send_GoesNowhereButTheSignedEndpoint()
    {
        var handler = new StubHandler(HttpStatusCode.Created, $$"""{"request_uri":"{{RequestUri}}","expires_in":60}""");
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        var result = await PushedAuthorizationWire.SendAsync(
            UdapClientFor(handler, signedEndpoint: "https://as.example.org/connect/other-par"), request);

        result.IsError.ShouldBeTrue();
        result.Failure.ShouldNotBeNull().ShouldContain("signed_metadata");
        result.StatusCode.ShouldBe(0);
        handler.Method.ShouldBeNull();
    }

    [Fact]
    public async Task Send_NeedsValidatedMetadata()
    {
        var handler = new StubHandler(HttpStatusCode.Created, "{}");
        var request = PushedAuthorizationWire.Assemble(BuildModel(), "assertion");

        var result = await PushedAuthorizationWire.SendAsync(UdapClientFor(handler, signedEndpoint: null), request);

        result.IsError.ShouldBeTrue();
        result.Failure.ShouldNotBeNull().ShouldContain("ValidateResource");
        handler.Method.ShouldBeNull();
    }

    [Fact]
    public void ToRequest_MapsTheFormOntoTheLibraryRequest()
    {
        var model = BuildModel();
        model.Parameters.Add(new("aud", "https://fhir.example.org/r4"));

        var request = PushedAuthorizationWire.ToRequest(PushedAuthorizationWire.Assemble(model, "assertion"));

        request.Address.ShouldBe(ParEndpoint);
        request.ClientId.ShouldBe(ClientId);
        request.ClientAssertion.Value.ShouldBe("assertion");
        request.ClientAssertion.Type.ShouldBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        request.ResponseType.ShouldBe("code");
        request.State.ShouldBe("abc123");
        request.Scope.ShouldBe("system/*.read udap");
        request.RedirectUri.ShouldBe("https://client.example.org/callback");
        request.CodeChallenge.ShouldBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        request.CodeChallengeMethod.ShouldBe("S256");
        request.Parameters.Select(p => p.Key).ShouldBe(["aud", "udap"]);
    }

    // ---------- request checks ----------

    [Fact]
    public void Request_PassesWhenItFollowsTheRules()
    {
        var checks = ParConformance.EvaluateRequest(Request(), ParEndpoint, TokenEndpoint);

        checks.ShouldNotBeEmpty();
        checks.ShouldNotContain(c => c.Outcome == CheckOutcome.Fail || c.Outcome == CheckOutcome.Warning);
        checks.ShouldContain(c => c.Outcome == CheckOutcome.Info && c.Detail!.Contains("hl7-b2b"));
    }

    [Fact]
    public void Request_NothingToCheckBeforeItIsBuilt()
    {
        ParConformance.EvaluateRequest(null, ParEndpoint, TokenEndpoint).ShouldBeEmpty();
    }

    [Fact]
    public void Request_FailsWhenTheEndpointIsNotInSignedMetadata()
    {
        var checks = ParConformance.EvaluateRequest(Request(), null, TokenEndpoint);

        checks.ShouldContain(c => c.SpecKey == "rfc9126:5" && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Request_FailsWhenItCarriesARequestUri()
    {
        var checks = ParConformance.EvaluateRequest(
            Request(extra: new("request_uri", RequestUri)), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Requirement.Contains("request_uri") && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Request_FailsWithoutState()
    {
        var checks = ParConformance.EvaluateRequest(Request(without: "state"), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Requirement.Contains("state") && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Request_WarnsWithoutPkce()
    {
        var checks = ParConformance.EvaluateRequest(Request(without: "code_challenge"), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Requirement.Contains("PKCE") && c.Outcome == CheckOutcome.Warning);
    }

    [Theory]
    [InlineData(ParEndpoint, "the PAR endpoint")]
    [InlineData(TokenEndpoint, "the token endpoint")]
    [InlineData("https://as.example.org", "base URL")]
    public void Request_AcceptsTheThreeAudiences(string audience, string named)
    {
        var checks = ParConformance.EvaluateRequest(Request(audience: audience), ParEndpoint, TokenEndpoint);

        var check = checks.Single(c => c.Requirement.Contains("aud names the server"));
        check.Outcome.ShouldBe(CheckOutcome.Pass);
        check.Detail.ShouldNotBeNull();
        check.Detail.ShouldContain(named);
    }

    [Fact]
    public void Request_WarnsOnAnAudienceItCannotPlace()
    {
        var checks = ParConformance.EvaluateRequest(Request(audience: "https://other.example.org/par"), ParEndpoint, TokenEndpoint);

        checks.Single(c => c.Requirement.Contains("aud names the server")).Outcome.ShouldBe(CheckOutcome.Warning);
    }

    [Fact]
    public void Request_FailsWhenTheAssertionLivesTooLong()
    {
        var checks = ParConformance.EvaluateRequest(Request(lifetimeSeconds: 600), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Requirement.Contains("5 minutes") && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Request_FailsWhenIssuerIsNotTheClient()
    {
        var checks = ParConformance.EvaluateRequest(Request(issuer: "someone-else"), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Requirement.Contains("iss and sub") && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Request_SaysWhenNoExtensionObjectsAreSigned()
    {
        var checks = ParConformance.EvaluateRequest(Request(withExtensions: false), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Outcome == CheckOutcome.Info && c.Detail!.Contains("carries none"));
    }

    [Fact]
    public void Request_ShowsTheIdentityTokensAssuranceLevel()
    {
        var token = new JsonObject { ["iss"] = "https://idp.example.org", ["acr"] = "http://idmanagement.gov/ns/assurance/ial/2" };

        var checks = ParConformance.EvaluateRequest(Request(identityTokenClaims: token), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Outcome == CheckOutcome.Info && c.Requirement.Contains("assurance level") &&
                                  c.Detail!.Contains("ial/2") && c.Detail.Contains("https://idp.example.org"));
        checks.ShouldAllBe(c => UdapEd.Shared.Spec.SpecCatalog.Find(c.SpecKey) != null);
    }

    [Fact]
    public void Request_SaysWhenTheIdentityTokenHasNoAssuranceLevel()
    {
        var checks = ParConformance.EvaluateRequest(
            Request(identityTokenClaims: new JsonObject { ["iss"] = "https://idp.example.org" }), ParEndpoint, TokenEndpoint);

        checks.ShouldContain(c => c.Outcome == CheckOutcome.Info && c.Detail!.Contains("no acr claim"));
    }

    [Fact]
    public void Request_SaysNothingAboutAssuranceWithoutAnIdentityToken()
    {
        ParConformance.EvaluateRequest(Request(), ParEndpoint, TokenEndpoint)
            .ShouldNotContain(c => c.Requirement.Contains("assurance level"));
    }

    // ---------- response checks ----------

    [Fact]
    public void Response_PassesFor201WithRequestUriAndExpiresIn()
    {
        var checks = ParConformance.EvaluateResponse(Result(201, RequestUri, 60));

        checks.ShouldNotBeEmpty();
        checks.ShouldAllBe(c => c.Outcome == CheckOutcome.Pass);
    }

    [Fact]
    public void Response_NothingToCheckBeforeItArrives()
    {
        ParConformance.EvaluateResponse(null).ShouldBeEmpty();
    }

    [Fact]
    public void Response_FailsFor200()
    {
        var checks = ParConformance.EvaluateResponse(Result(200, RequestUri, 60));

        checks.ShouldContain(c => c.Requirement.Contains("201") && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Response_FailsWithoutExpiresIn()
    {
        var checks = ParConformance.EvaluateResponse(Result(201, RequestUri, null));

        checks.ShouldContain(c => c.Requirement.Contains("expires_in") && c.Outcome == CheckOutcome.Fail);
    }

    [Theory]
    [InlineData("https://as.example.org/requests/6C4D2F1A0B9E8D7C6B5A4F3E2D1C0B9A", "take the form")]
    [InlineData("urn:ietf:params:oauth:request_uri:abc", "unguessable")]
    public void Response_WarnsOnAnOddRequestUri(string requestUri, string requirement)
    {
        var checks = ParConformance.EvaluateResponse(Result(201, requestUri, 60));

        checks.ShouldContain(c => c.Requirement.Contains(requirement) && c.Outcome == CheckOutcome.Warning);
    }

    [Fact]
    public void Response_WarnsOnALongLifetime()
    {
        var checks = ParConformance.EvaluateResponse(Result(201, RequestUri, 3600));

        checks.ShouldContain(c => c.Requirement.Contains("short lived") && c.Outcome == CheckOutcome.Warning);
    }

    [Fact]
    public void Response_ReportsARefusalWithoutCallingItNonconformant()
    {
        var result = new PushedAuthorizationResult
        {
            StatusCode = 400,
            Error = "invalid_request",
            ErrorDescription = "Missing state",
            ReceivedAtUtc = DateTime.UtcNow
        };

        var checks = ParConformance.EvaluateResponse(result);

        checks.ShouldContain(c => c.Outcome == CheckOutcome.Info && c.Detail!.Contains("invalid_request"));
        checks.ShouldNotContain(c => c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Response_FailsWhenAnErrorHasNoErrorMember()
    {
        var checks = ParConformance.EvaluateResponse(new PushedAuthorizationResult { StatusCode = 500, ReceivedAtUtc = DateTime.UtcNow });

        checks.ShouldContain(c => c.SpecKey == "rfc9126:2.3" && c.Outcome == CheckOutcome.Fail);
    }

    [Fact]
    public void Response_FailsWhenNothingCameBack()
    {
        var checks = ParConformance.EvaluateResponse(new PushedAuthorizationResult { Failure = "connection refused" });

        checks.ShouldHaveSingleItem().Outcome.ShouldBe(CheckOutcome.Fail);
    }

    [Fact]
    public void EveryCheckCitesACatalogSection()
    {
        var checks = ParConformance.EvaluateRequest(Request(), ParEndpoint, TokenEndpoint)
            .Concat(ParConformance.EvaluateResponse(Result(201, RequestUri, 60)))
            .Concat(ParConformance.EvaluateResponse(new PushedAuthorizationResult { StatusCode = 400, Error = "invalid_request" }));

        checks.ShouldAllBe(c => UdapEd.Shared.Spec.SpecCatalog.Find(c.SpecKey) != null);
    }

    // ---------- helpers ----------

    private static PushedAuthorizationBuildModel BuildModel() => new()
    {
        ClientId = ClientId,
        Endpoint = ParEndpoint,
        Parameters =
        [
            new("response_type", "code"),
            new("state", "abc123"),
            new("client_id", ClientId),
            new("scope", "system/*.read udap"),
            new("redirect_uri", "https://client.example.org/callback"),
            new("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            new("code_challenge_method", "S256")
        ],
        Extensions = new Dictionary<string, string> { ["hl7-b2b"] = "{}" }
    };

    private static PushedAuthorizationRequestModel Request(
        string audience = ParEndpoint,
        string issuer = ClientId,
        int lifetimeSeconds = 300,
        bool withExtensions = true,
        JsonObject? identityTokenClaims = null,
        string? without = null,
        KeyValuePair<string, string>? extra = null)
    {
        var model = BuildModel();
        model.Audience = audience;

        if (without != null)
        {
            model.Parameters.RemoveAll(p => p.Key.StartsWith(without, StringComparison.Ordinal));
        }

        if (extra != null)
        {
            model.Parameters.Add(extra.Value);
        }

        var claims = new JsonObject
        {
            ["iss"] = issuer,
            ["sub"] = issuer,
            ["aud"] = audience,
            ["iat"] = Now,
            ["exp"] = Now + lifetimeSeconds,
            ["jti"] = Guid.NewGuid().ToString("N")
        };

        if (withExtensions)
        {
            claims["extensions"] = new JsonObject { ["hl7-b2b"] = new JsonObject { ["version"] = "1" } };
        }

        if (identityTokenClaims != null)
        {
            ((JsonObject)claims["extensions"]!)[UserIdTokenExtension.Name] =
                new JsonObject { ["version"] = "1", ["id_token"] = Jwt(identityTokenClaims) };
        }

        return PushedAuthorizationWire.Assemble(model, Jwt(claims));
    }

    private static PushedAuthorizationResult Result(int status, string? requestUri, int? expiresIn) => new()
    {
        StatusCode = status,
        ReasonPhrase = status == 201 ? "Created" : "OK",
        RequestUri = requestUri,
        ExpiresIn = expiresIn,
        ReceivedAtUtc = DateTime.UtcNow
    };

    private static string Jwt(JsonObject claims)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["x5c"] = new JsonArray() };

        return $"{Encode(header)}.{Encode(claims)}.c2lnbmF0dXJl";
    }

    private static string Encode(JsonObject json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json.ToJsonString()));

    /// <summary>
    /// A UdapClient that already holds validated metadata, as it does after ValidateResource: the PAR endpoint in
    /// it is the one the server signed. Null leaves the client without metadata.
    /// </summary>
    private static UdapClient UdapClientFor(HttpMessageHandler handler, string? signedEndpoint = ParEndpoint)
    {
        var validator = new UdapClientDiscoveryValidator(
            new TrustChainValidator(new ChainProblemStatus(), false, NullLogger<TrustChainValidator>.Instance),
            NullLogger<UdapClientDiscoveryValidator>.Instance,
            null);

        var options = Substitute.For<IOptionsMonitor<UdapClientOptions>>();
        options.CurrentValue.Returns(new UdapClientOptions());

        var client = new UdapClient(new HttpClient(handler), validator, options, NullLogger<UdapClient>.Instance);

        if (signedEndpoint != null)
        {
            client.UdapServerMetadata = new UdapMetadata { PushedAuthorizationRequestEndpoint = signedEndpoint };
        }

        return client;
    }

    private sealed class StubHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public HttpMethod? Method { get; private set; }
        public string? Uri { get; private set; }
        public string? ContentType { get; private set; }
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Method = request.Method;
            Uri = request.RequestUri?.ToString();
            ContentType = request.Content?.Headers.ContentType?.MediaType;
            Body = request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken);

            return new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("connection refused");
    }
}
