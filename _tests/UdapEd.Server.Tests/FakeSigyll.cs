#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace UdapEd.Server.Tests;

/// <summary>A clock a test moves by hand.</summary>
public sealed class TestClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>
/// Stands in for Sigyll's token endpoint and certificate API, and checks what it is sent the way Sigyll does
/// (its <c>ApiAccess</c>, <c>Dpop</c> and <c>ApiCertificateEndpoints</c>): the client assertion against the keys
/// registered for the client, a DPoP proof on every request, the token bound to the proof's key. It reads
/// the JWTs with Microsoft.IdentityModel, as Sigyll does, so nothing here shares code with the client under test.
/// </summary>
public sealed class FakeSigyll : HttpMessageHandler
{
    public const string Address = "https://sigyll.example";
    public const string Issuer = Address + "/";
    public const string IssueScope = "certificates.issue";

    private static readonly TimeSpan MaxAssertionLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ProofLifetime = TimeSpan.FromSeconds(60);
    private static readonly string[] ProofAlgorithms = ["ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512"];
    private static readonly string[] PrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    private readonly SemaphoreSlim _one = new(1, 1);
    private readonly HashSet<string> _assertionsSeen = [];
    private readonly HashSet<string> _proofsSeen = [];
    private readonly Dictionary<string, (string Thumbprint, DateTimeOffset Expires, bool MayIssue)> _tokens = [];
    private readonly Dictionary<string, string> _ordersByKey = [];
    private readonly Dictionary<string, Dictionary<string, object?>> _certificates = [];

    public TestClock Clock { get; } = new();

    public string ClientId { get; set; } = "api-" + Guid.NewGuid().ToString("N")[..22];

    /// <summary>The client's public keys as JWKs, as the portal's API Access page would hold them.</summary>
    public List<string> RegisteredKeys { get; } = [];

    /// <summary>What staff granted the client: trust domain and profile.</summary>
    public List<(string TrustDomain, string Profile)> Grants { get; } = [];

    public TimeSpan TokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    public bool Unreachable { get; set; }

    /// <summary>Answers an API call that has passed every check, instead of the usual answer.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? Instead { get; set; }

    /// <summary>Answers any request before anything is checked, as something in front of Sigyll might.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? InFront { get; set; }

    public int TokenRequests { get; private set; }

    public int ApiCalls { get; private set; }

    public List<JsonWebToken> Assertions { get; } = [];

    public List<JsonWebToken> Proofs { get; } = [];

    public List<string> TokensGiven { get; } = [];

    public List<string> Refusals { get; } = [];

    public JsonElement? LastOrder { get; private set; }

    public string? LastQuery { get; private set; }

    /// <summary>Every token given so far stops working, as when Sigyll's own keys change.</summary>
    public void ForgetTokens() => _tokens.Clear();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // One request at a time: what this remembers is kept in plain collections.
        await _one.WaitAsync(cancellationToken);

        try
        {
            return await Answer(request);
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<HttpResponseMessage> Answer(HttpRequestMessage request)
    {
        if (Unreachable)
        {
            throw new HttpRequestException("No such host is known.");
        }

        var address = request.RequestUri!;

        if (address.GetLeftPart(UriPartial.Authority) != Address)
        {
            throw new HttpRequestException($"The fake Sigyll is at {Address}, not {address.GetLeftPart(UriPartial.Authority)}.");
        }

        if (InFront?.Invoke(request) is { } early)
        {
            return early;
        }

        if (address.AbsolutePath == "/connect/token" && request.Method == HttpMethod.Post)
        {
            return await Token(request);
        }

        return address.AbsolutePath.StartsWith("/api/v1/", StringComparison.Ordinal)
            ? await Api(request)
            : new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    // ---- the token endpoint ----

    private async Task<HttpResponseMessage> Token(HttpRequestMessage request)
    {
        TokenRequests++;
        var now = Clock.GetUtcNow();
        var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync());
        string Field(string name) => form.TryGetValue(name, out var value) && value.Count == 1 ? value.ToString() : "";

        if (Field("grant_type") != "client_credentials")
        {
            return OAuth(400, "unsupported_grant_type", "Only the client credentials grant is supported.");
        }

        if (Field("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || Field("client_assertion") == "")
        {
            return OAuth(401, "invalid_client", "The client must prove itself with a signed assertion.");
        }

        var assertion = Field("client_assertion");
        JsonWebToken jwt;

        try
        {
            jwt = new JsonWebToken(assertion);
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenException)
        {
            return OAuth(401, "invalid_client", "The client assertion is not a JWT.");
        }

        Assertions.Add(jwt);

        if (jwt.Typ != "client-authentication+jwt")
        {
            return OAuth(401, "invalid_client", "The client assertion's typ must be client-authentication+jwt.");
        }

        if (jwt.Issuer != ClientId || jwt.Subject != ClientId)
        {
            return OAuth(401, "invalid_client", "The client is not known.");
        }

        // The key is the one the assertion names; a signature that only some other registered key fits is refused.
        var keys = RegisteredKeys.Select(k => new JsonWebKey(k)).Where(k => k.Kid == jwt.Kid).ToList();

        if (keys.Count == 0)
        {
            return OAuth(401, "invalid_client", "The client assertion is signed with a key that is not registered for the client.");
        }

        var signature = await new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            IssuerSigningKeys = keys,
            TryAllIssuerSigningKeys = false,
            RequireSignedTokens = true,
            ValidIssuer = ClientId,
            ValidAudience = Issuer,
            ValidateLifetime = false,
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        });

        if (!signature.IsValid)
        {
            return OAuth(401, "invalid_client", $"The client assertion is not valid: {signature.Exception?.GetType().Name}.");
        }

        if (!jwt.TryGetPayloadValue<long>("exp", out var exp))
        {
            return OAuth(401, "invalid_client", "The client assertion is not valid.");
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(exp);

        if (expires < now - ClockSkew)
        {
            return OAuth(401, "invalid_client", "The client assertion has expired.");
        }

        if (expires > now + MaxAssertionLifetime + ClockSkew)
        {
            return OAuth(401, "invalid_client", $"The client assertion must expire within {MaxAssertionLifetime.TotalMinutes:0} minutes.");
        }

        if (string.IsNullOrEmpty(jwt.Id))
        {
            return OAuth(401, "invalid_client", "The client assertion must carry a unique identifier (jti).");
        }

        if (!_assertionsSeen.Add(jwt.Id))
        {
            return OAuth(401, "invalid_client", "The client assertion has been used before. Sign a new one for each request.");
        }

        var scopes = Field("scope").Split(' ', StringSplitOptions.RemoveEmptyEntries);

        if (scopes.Any(s => s != IssueScope))
        {
            return OAuth(400, "invalid_scope", "The specified scope is not supported.");
        }

        if (!request.Headers.TryGetValues("DPoP", out var sent))
        {
            return OAuth(400, "invalid_dpop_proof", "A DPoP proof is required: send one in the DPoP header.");
        }

        var proofs = sent.ToList();

        if (proofs.Count != 1)
        {
            return OAuth(400, "invalid_dpop_proof", "Send one DPoP proof.");
        }

        var proof = await CheckProof(proofs[0], "POST", new Uri(Issuer + "connect/token"), now, null);

        if (proof.Error != null)
        {
            return OAuth(400, "invalid_dpop_proof", proof.Error);
        }

        if (!_proofsSeen.Add($"{proof.Thumbprint}:{proof.Identifier}"))
        {
            return OAuth(400, "invalid_dpop_proof", "The DPoP proof has been used before. Sign a new one for each request.");
        }

        var token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(48));
        _tokens[token] = (proof.Thumbprint, now + TokenLifetime, scopes.Contains(IssueScope));
        TokensGiven.Add(token);

        return Reply(HttpStatusCode.OK, "application/json", new Dictionary<string, object?>
        {
            ["access_token"] = token, ["token_type"] = "DPoP", ["expires_in"] = (int)TokenLifetime.TotalSeconds
        });
    }

    // ---- the API ----

    private async Task<HttpResponseMessage> Api(HttpRequestMessage request)
    {
        ApiCalls++;
        var now = Clock.GetUtcNow();
        var authorization = request.Headers.Authorization;

        // A token the server does not take at all is answered by the token validation, before DPoP is looked at.
        if (authorization?.Parameter is not { } token || !_tokens.TryGetValue(token, out var held) || held.Expires <= now)
        {
            Refusals.Add("The access token is not valid.");
            var none = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            none.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer error=\"invalid_token\", error_description=\"The specified token is invalid.\"");
            return none;
        }

        if (authorization.Scheme != "DPoP")
        {
            return DpopRefused("invalid_token", "The access token is bound to a DPoP key: send it as \"Authorization: DPoP <token>\" with a proof in the DPoP header.");
        }

        var proofs = request.Headers.TryGetValues("DPoP", out var sent) ? sent.ToList() : [];

        if (proofs.Count != 1)
        {
            return DpopRefused("invalid_dpop_proof", "Send one DPoP proof in the DPoP header.");
        }

        var here = new Uri(Issuer.TrimEnd('/') + request.RequestUri!.AbsolutePath);
        var proof = await CheckProof(proofs[0], request.Method.Method, here, now, token);

        if (proof.Error != null)
        {
            return DpopRefused("invalid_dpop_proof", proof.Error);
        }

        if (proof.Thumbprint != held.Thumbprint)
        {
            return DpopRefused("invalid_dpop_proof", "The DPoP proof is signed with a different key than the one the access token is bound to.");
        }

        if (!_proofsSeen.Add($"{proof.Thumbprint}:{proof.Identifier}"))
        {
            return DpopRefused("invalid_dpop_proof", "The DPoP proof has been used before. Sign a new one for each request.");
        }

        if (!held.MayIssue)
        {
            return new HttpResponseMessage(HttpStatusCode.Forbidden);
        }

        if (Instead?.Invoke(request) is { } other)
        {
            return other;
        }

        var path = request.RequestUri.AbsolutePath["/api/v1/".Length..];
        LastQuery = request.RequestUri.Query;

        if (path == "profiles" && request.Method == HttpMethod.Get)
        {
            return Reply(HttpStatusCode.OK, "application/json", new Dictionary<string, object?>
            {
                ["profiles"] = Grants.Select(g => new Dictionary<string, object?>
                {
                    ["trustDomain"] = g.TrustDomain, ["profile"] = g.Profile, ["description"] = null, ["certificateType"] = "EndEntityClient",
                    ["sanTypes"] = new[] { "uri", "dns" }, ["maxValidityDays"] = 365, ["serverMadeKey"] = true, ["p12IncludesRoot"] = false,
                    ["keyAlgorithms"] = new[] { "RSA-2048", "ECDSA-P384" }
                }).ToList()
            });
        }

        if (path == "certificates" && request.Method == HttpMethod.Post)
        {
            return await Order(request, now);
        }

        if (path == "certificates" && request.Method == HttpMethod.Get)
        {
            return Reply(HttpStatusCode.OK, "application/json", new Dictionary<string, object?>
            {
                ["certificates"] = _certificates.Values.ToList(), ["nextCursor"] = null
            });
        }

        var parts = path.Split('/');

        if (parts is ["certificates", var serial] && request.Method == HttpMethod.Get)
        {
            return _certificates.TryGetValue(Uri.UnescapeDataString(serial), out var found)
                ? Reply(HttpStatusCode.OK, "application/json", found)
                : Problem(404, "not-found", "The client has no certificate with this serial number.", null);
        }

        if (parts is ["certificates", var revoked, "revoke"] && request.Method == HttpMethod.Post)
        {
            if (!_certificates.TryGetValue(Uri.UnescapeDataString(revoked), out var certificate))
            {
                return Problem(404, "not-found", "The client has no certificate with this serial number.", null);
            }

            var reason = "unspecified";

            if (request.Content != null && await request.Content.ReadAsStringAsync() is { Length: > 0 } body)
            {
                reason = JsonDocument.Parse(body).RootElement.GetProperty("reason").GetString() ?? reason;
            }

            certificate["status"] = "revoked";
            certificate["revokedAt"] = now.UtcDateTime;
            certificate["revocationReason"] = reason;

            return Reply(HttpStatusCode.OK, "application/json", certificate);
        }

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private async Task<HttpResponseMessage> Order(HttpRequestMessage request, DateTimeOffset now)
    {
        if (request.Content?.Headers.ContentType?.MediaType != "application/json")
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send the body as application/json.");
        }

        var order = JsonDocument.Parse(await request.Content.ReadAsStringAsync()).RootElement.Clone();
        LastOrder = order;
        string? Text(string name) => order.TryGetProperty(name, out var value) ? value.GetString() : null;

        if (order.TryGetProperty("subjectAltNames", out var sans) is false || sans.GetArrayLength() == 0)
        {
            return Problem(400, "invalid-request", "The request is not valid.", "subjectAltNames needs at least one entry.");
        }

        var hasCsr = !string.IsNullOrWhiteSpace(Text("csr"));

        if (hasCsr == !string.IsNullOrWhiteSpace(Text("keyAlgorithm")))
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send either csr, or keyAlgorithm with p12Password.");
        }

        if (!Grants.Contains((Text("trustDomain") ?? "", Text("profile") ?? "")))
        {
            return Problem(403, "not-granted", "The client may not use this trust domain and profile.", "GET /api/v1/profiles lists what the client may ask for.");
        }

        var key = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.Single() : null;

        if (key != null && _ordersByKey.TryGetValue(key, out var earlier))
        {
            var again = Reply(HttpStatusCode.OK, "application/json", _certificates[earlier]);
            again.Headers.Add("Idempotency-Replayed", "true");
            return again;
        }

        var serial = Convert.ToHexString(RandomNumberGenerator.GetBytes(10));
        var certificate = new Dictionary<string, object?>
        {
            ["id"] = (_certificates.Count + 1).ToString(),
            ["serialNumber"] = serial,
            ["thumbprint"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(20)),
            ["trustDomain"] = Text("trustDomain"),
            ["profile"] = Text("profile"),
            ["subject"] = "CN=" + sans[0].GetProperty("value").GetString(),
            ["subjectAltNames"] = sans,
            ["keyAlgorithm"] = hasCsr ? "ECDSA-P256" : Text("keyAlgorithm"),
            ["serverMadeKey"] = !hasCsr,
            ["notBefore"] = now.UtcDateTime,
            ["notAfter"] = now.UtcDateTime.AddDays(365),
            ["status"] = "issued",
            ["requester"] = Text("requester"),
            ["createdAt"] = now.UtcDateTime,
            ["revokedAt"] = null,
            ["revocationReason"] = null,
            ["certificate"] = "-----BEGIN CERTIFICATE-----\nnot a real one\n-----END CERTIFICATE-----\n",
            ["chain"] = "-----BEGIN CERTIFICATE-----\nnor this\n-----END CERTIFICATE-----\n",
            ["pkcs12"] = hasCsr ? null : Convert.ToBase64String(RandomNumberGenerator.GetBytes(64)),
            ["pkcs12IncludesRoot"] = hasCsr ? null : false
        };

        // What is kept, and so what a later read returns, never holds the P12.
        _certificates[serial] = new Dictionary<string, object?>(certificate) { ["pkcs12"] = null, ["pkcs12IncludesRoot"] = null };

        if (key != null)
        {
            _ordersByKey[key] = serial;
        }

        var created = Reply(HttpStatusCode.Created, "application/json", certificate);
        created.Headers.Location = new Uri($"/api/v1/certificates/{serial}", UriKind.Relative);
        created.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };

        return created;
    }

    // ---- DPoP, as Sigyll's Dpop.ValidateAsync checks it ----

    private async Task<(string Thumbprint, string Identifier, string? Error)> CheckProof(
        string? proof, string method, Uri url, DateTimeOffset now, string? accessToken)
    {
        static (string, string, string?) Refused(string error) => ("", "", error);

        if (string.IsNullOrWhiteSpace(proof) || proof.Length > 8192)
        {
            return Refused("The DPoP proof is missing or too long.");
        }

        JsonWebToken token;
        JsonWebKey key;

        try
        {
            token = new JsonWebToken(proof);
            using var header = JsonDocument.Parse(Base64UrlEncoder.Decode(token.EncodedHeader));

            if (!header.RootElement.TryGetProperty("jwk", out var jwk) || jwk.ValueKind != JsonValueKind.Object)
            {
                return Refused("The DPoP proof must carry its public key (jwk) in the header.");
            }

            if (PrivateMembers.Any(member => jwk.TryGetProperty(member, out _)))
            {
                return Refused("The DPoP proof's jwk must be a public key.");
            }

            key = new JsonWebKey(jwk.GetRawText());
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or JsonException or SecurityTokenException)
        {
            return Refused("The DPoP proof is not a valid JWT.");
        }

        Proofs.Add(token);

        if (!string.Equals(token.Typ, "dpop+jwt", StringComparison.OrdinalIgnoreCase))
        {
            return Refused("The DPoP proof's typ must be dpop+jwt.");
        }

        if (!ProofAlgorithms.Contains(token.Alg, StringComparer.Ordinal))
        {
            return Refused("The DPoP proof's alg is not supported.");
        }

        if (key.Kty != "EC" && !(key.Kty == "RSA" && key.KeySize >= 2048))
        {
            return Refused("The DPoP proof's key must be an EC key or an RSA key of at least 2048 bits.");
        }

        var signature = await new JsonWebTokenHandler().ValidateTokenAsync(proof, new TokenValidationParameters
        {
            IssuerSigningKey = key,
            ValidAlgorithms = ProofAlgorithms,
            RequireSignedTokens = true,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        });

        if (!signature.IsValid)
        {
            return Refused("The DPoP proof's signature does not match its key.");
        }

        if (!token.TryGetPayloadValue<string>("htm", out var htm) || !string.Equals(htm, method, StringComparison.Ordinal))
        {
            return Refused("The DPoP proof's htm must be the request's method.");
        }

        if (!token.TryGetPayloadValue<string>("htu", out var htu) || !Uri.TryCreate(htu, UriKind.Absolute, out var named) ||
            Uri.Compare(named, url, UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.SafeUnescaped, StringComparison.Ordinal) != 0)
        {
            return Refused($"The DPoP proof's htu must be the request's address, {url}.");
        }

        if (!token.TryGetPayloadValue<long>("iat", out var iat))
        {
            return Refused("The DPoP proof must say when it was made (iat).");
        }

        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(iat);

        if (issuedAt > now + ClockSkew || issuedAt < now - ProofLifetime - ClockSkew)
        {
            return Refused($"The DPoP proof must be made within the last {ProofLifetime.TotalSeconds:0} seconds.");
        }

        if (!token.TryGetPayloadValue<string>("jti", out var identifier) || identifier is not { Length: > 0 and <= 256 })
        {
            return Refused("The DPoP proof must carry a unique identifier (jti).");
        }

        var hash = accessToken == null ? null : Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

        if (hash != null && (!token.TryGetPayloadValue<string>("ath", out var ath) || ath != hash))
        {
            return Refused("The DPoP proof's ath must be the hash of the access token sent with it.");
        }

        return (Base64UrlEncoder.Encode(key.ComputeJwkThumbprint()), identifier, null);
    }

    // ---- answers ----

    private HttpResponseMessage OAuth(int status, string error, string description)
    {
        Refusals.Add(description);

        return Reply((HttpStatusCode)status, "application/json", new Dictionary<string, object?>
        {
            ["error"] = error, ["error_description"] = description, ["error_uri"] = "https://documentation.openiddict.com/errors/ID0000"
        });
    }

    private HttpResponseMessage DpopRefused(string error, string description)
    {
        var response = Problem(401, error.Replace('_', '-'), description, null);
        response.Headers.TryAddWithoutValidation("WWW-Authenticate",
            $"DPoP error=\"{error}\", error_description=\"{description.Replace('"', '\'')}\", algs=\"{string.Join(' ', ProofAlgorithms)}\"");

        return response;
    }

    public HttpResponseMessage Problem(int status, string code, string title, string? detail, int? retryAfterSeconds = null)
    {
        Refusals.Add(detail ?? title);
        var body = new Dictionary<string, object?>
        {
            ["type"] = "urn:sigyll:problem:" + code, ["title"] = title, ["status"] = status, ["detail"] = detail, ["code"] = code
        };

        if (retryAfterSeconds is { } seconds)
        {
            body["retryAfterSeconds"] = seconds;
        }

        var response = Reply((HttpStatusCode)status, "application/problem+json", body);

        if (retryAfterSeconds is { } wait)
        {
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(wait));
        }

        return response;
    }

    private static HttpResponseMessage Reply(HttpStatusCode status, string mediaType, object body) => new(status)
    {
        Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, mediaType)
    };
}
