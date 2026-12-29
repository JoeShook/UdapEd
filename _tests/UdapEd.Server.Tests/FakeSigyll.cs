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
using System.Security.Cryptography.X509Certificates;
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
/// <para>
/// An order that carries a signing request gets a real certificate for the request's key, issued by a
/// certificate authority made here for the life of this object: a root and one intermediate under it.
/// </para>
/// <para>
/// As from Sigyll 1.73, trust domains, profiles and recipes are asked for by id, and a name in a request is not
/// read. A test knows each by the name it was made with: its id follows from that name (<see cref="TrustDomainId"/>,
/// <see cref="ProfileId"/>, <see cref="RecipeId"/>), and <see cref="NewNames"/> renames it.
/// </para>
/// </summary>
public sealed partial class FakeSigyll : HttpMessageHandler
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

    /// <summary>What was renamed at the authority since it was made: the new name by its id. The id and every grant stay.</summary>
    public Dictionary<string, string> NewNames { get; } = [];

    /// <summary>False for a portal before 1.73, whose lists of profiles and recipes have names and no ids.</summary>
    public bool GivesIds { get; set; } = true;

    public static string TrustDomainId(string name) => Id("td", name);

    public static string ProfileId(string name) => Id("prof", name);

    public static string RecipeId(string name) => Id("rcp", name);

    private static string Id(string kind, string name) => $"{kind}_{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..32]}";

    /// <summary>What a trust domain, profile or recipe is called now.</summary>
    private string Called(string id, string name) => NewNames.GetValueOrDefault(id, name);

    /// <summary>Says in a list which thing an entry is: its id, where this Sigyll gives ids, and what it is called now.</summary>
    private void Refer(Dictionary<string, object?> entry, string field, string id, string name)
    {
        if (GivesIds)
        {
            entry[field + "Id"] = id;
        }

        entry[field] = Called(id, name);
    }

    public TimeSpan TokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    public bool Unreachable { get; set; }

    /// <summary>Answers an API call that has passed every check, instead of the usual answer.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? Instead { get; set; }

    /// <summary>Holds a request back before Sigyll starts on it. Several can wait here at once; Sigyll answers one at a time.</summary>
    public Func<HttpRequestMessage, Task>? OnArrival { get; set; }

    /// <summary>Answers any request before anything is checked, as something in front of Sigyll might.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? InFront { get; set; }

    public int TokenRequests { get; private set; }

    public int ApiCalls { get; private set; }

    public List<JsonWebToken> Assertions { get; } = [];

    public List<JsonWebToken> Proofs { get; } = [];

    public List<string> TokensGiven { get; } = [];

    public List<string> Refusals { get; } = [];

    public JsonElement? LastOrder { get; private set; }

    /// <summary>The Idempotency-Key of the last order that reached the check for it; null when it sent none.</summary>
    public string? LastIdempotencyKey { get; private set; }

    /// <summary>The kinds of name a granted profile takes, when not the usual uri and dns.</summary>
    public Dictionary<(string TrustDomain, string Profile), string[]> SanTypes { get; } = [];

    /// <summary>The keys Sigyll makes for a client, whatever a profile allows. A signing request may carry others.</summary>
    private static readonly string[] MadeKeys =
        ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    /// <summary>The keys a profile allows, its default first, when not the usual ECDSA-P384 and RSA-2048.</summary>
    public Dictionary<(string TrustDomain, string Profile), string[]> AllowedKeys { get; } = [];

    /// <summary>False for trust domains that take signing requests only: Sigyll then makes no key and runs no recipe.</summary>
    public bool MakesKeys { get; set; } = true;

    /// <summary>The profiles merged into a profile. An order or a grant with the id of one of them means that profile.</summary>
    public Dictionary<(string TrustDomain, string Profile), List<string>> Merged { get; } = [];

    /// <summary>What the client may ask for in an hour and in a day, a run of a recipe counting as one; null for no limit.</summary>
    public int? CertificatesPerHour { get; set; } = 20;

    public int? CertificatesPerDay { get; set; } = 100;

    /// <summary>
    /// What every name this client asks for must start with, as the portal's setting for the app; empty for no limit.
    /// </summary>
    public List<string> UriPrefixes { get; } = [];

    /// <summary>
    /// Granted pairs the trust domain no longer offers, with the authority's reason: left out of the profiles,
    /// and an order for one is refused.
    /// </summary>
    public Dictionary<(string TrustDomain, string Profile), string> NoLongerOffered { get; } = [];

    /// <summary>The Content-Type of the last revoke request; null when it carried no content.</summary>
    public string? LastRevokeContentType { get; private set; }

    /// <summary>The serial numbers revoked so far, in order.</summary>
    public List<string> Revoked { get; } = [];

    /// <summary>Every revoke that was asked for with its reason, those refused and those that changed nothing included.</summary>
    public List<(string SerialNumber, string Reason)> RevokesAsked { get; } = [];

    /// <summary>What Sigyll remembers of a certificate, as a read of it answers.</summary>
    public IReadOnlyDictionary<string, object?> Remembered(string serialNumber) => _certificates[serialNumber];

    /// <summary>The authority that signs what is ordered with a signing request.</summary>
    public TestCertificateAuthority Authority { get; } = new();

    public string? LastQuery { get; private set; }

    /// <summary>How long the client said it would wait for the last call to each path of the API.</summary>
    public Dictionary<string, TimeSpan?> TimeAllowed { get; } = [];

    /// <summary>Every token given so far stops working, as when Sigyll's own keys change.</summary>
    public void ForgetTokens() => _tokens.Clear();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (OnArrival is { } arrival)
        {
            await arrival(request);
        }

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
        TimeAllowed[path] = request.Options.TryGetValue(UdapEd.Server.Sigyll.SigyllClient.TimeoutOption, out var allowed) ? allowed : null;
        LastQuery = request.RequestUri.Query;

        if (path == "profiles" && request.Method == HttpMethod.Get)
        {
            return Reply(HttpStatusCode.OK, "application/json", new Dictionary<string, object?>
            {
                ["profiles"] = Grants.Select(Surviving).Distinct().Where(g => !NoLongerOffered.ContainsKey(g)).Select(Described).ToList(),
                ["limits"] = Limits()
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

        if (path == "recipes" && request.Method == HttpMethod.Get)
        {
            return RecipesGranted();
        }

        if (path == "recipes/run" && request.Method == HttpMethod.Post)
        {
            return await Run(request, now);
        }

        var parts = path.Split('/');

        if (parts is ["certificates", var serial] && request.Method == HttpMethod.Get)
        {
            return _certificates.TryGetValue(Uri.UnescapeDataString(serial), out var found)
                ? Reply(HttpStatusCode.OK, "application/json", found)
                : Problem(404, "not-found", "The client has no certificate with this serial number.", null);
        }

        if (parts is ["certificates", var renewed, "renew"] && request.Method == HttpMethod.Post && Age != SigyllAge.OldPortal)
        {
            return await Renew(request, Uri.UnescapeDataString(renewed), now);
        }

        if (parts is ["certificates", var revoked, "revoke"] && request.Method == HttpMethod.Post)
        {
            if (!_certificates.TryGetValue(Uri.UnescapeDataString(revoked), out var certificate))
            {
                return Problem(404, "not-found", "The client has no certificate with this serial number.", null);
            }

            var reason = "unspecified";
            var revokeBody = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync();
            LastRevokeContentType = request.Content?.Headers.ContentType?.ToString();

            // A body announced as JSON is read as JSON, and nothing at all is not JSON.
            if (revokeBody.Length == 0 && request.Content?.Headers.ContentType?.MediaType?.EndsWith("json", StringComparison.OrdinalIgnoreCase) == true)
            {
                return Problem(400, "invalid-request", "The request is not valid.", "The body is not JSON. Send no Content-Type with an empty body.");
            }

            if (revokeBody.Length > 0)
            {
                reason = JsonDocument.Parse(revokeBody).RootElement.GetProperty("reason").GetString() ?? reason;
            }

            RevokesAsked.Add((Uri.UnescapeDataString(revoked), reason));

            if (certificate["revocable"] is false)
            {
                return Problem(409, "not-revocable", "This certificate cannot be revoked.", NotRevocableReason);
            }

            if (certificate["status"] is "revoked")
            {
                return Reply(HttpStatusCode.OK, "application/json", certificate);
            }

            Revoked.Add(Uri.UnescapeDataString(revoked));
            certificate["status"] = "revoked";
            certificate["revokedAt"] = now.UtcDateTime;
            certificate["revocationReason"] = reason;

            return Reply(HttpStatusCode.OK, "application/json", certificate);
        }

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    public const string NotRevocableReason =
        "It was signed by a CA made for this one test certificate and thrown away, so there is no CA to revoke it " +
        "and no CRL to list it. No one trusts it as it is.";

    /// <summary>When something was issued: one entry for an order, and one for a whole run.</summary>
    private readonly List<DateTimeOffset> _counted = [];

    private string[] KeysOf((string TrustDomain, string Profile) profile) => AllowedKeys.GetValueOrDefault(profile, ["ECDSA-P384", "RSA-2048"]);

    /// <summary>The profile a granted one is now: the one it was merged into, or itself.</summary>
    private (string TrustDomain, string Profile) Surviving((string TrustDomain, string Profile) granted) =>
        Merged.Where(merged => merged.Key.TrustDomain == granted.TrustDomain && merged.Value.Contains(granted.Profile))
            .Select(merged => merged.Key).FirstOrDefault(granted);

    /// <summary>The granted trust domain and profile these ids mean now, the id of a merged profile meaning the one that stayed; null when none is granted.</summary>
    private (string TrustDomain, string Profile)? Granted(string? trustDomainId, string? profileId) =>
        Grants.Select(Surviving)
            .Where(g => TrustDomainId(g.TrustDomain) == trustDomainId &&
                        Merged.GetValueOrDefault(g, []).Append(g.Profile).Any(profile => ProfileId(profile) == profileId))
            .Select(g => ((string, string)?)g)
            .FirstOrDefault();

    private Dictionary<string, object?> Described((string TrustDomain, string Profile) profile)
    {
        var described = new Dictionary<string, object?>();
        Refer(described, "trustDomain", TrustDomainId(profile.TrustDomain), profile.TrustDomain);
        Refer(described, "profile", ProfileId(profile.Profile), profile.Profile);
        described["description"] = null;
        described["certificateType"] = "EndEntityClient";
        described["sanTypes"] = SanTypes.GetValueOrDefault(profile, ["uri", "dns"]);
        described["maxValidityDays"] = 365;
        described["serverMadeKey"] = MakesKeys;
        described["p12IncludesRoot"] = false;
        described["keyAlgorithms"] = MakesKeys ? MadeKeys.Intersect(KeysOf(profile)).ToList() : [];
        described["allowedKeys"] = KeysOf(profile);
        described["defaultKey"] = KeysOf(profile)[0];
        described["uriPrefixes"] = UriPrefixes.ToList();

        return described;
    }

    /// <summary>The refusal of an order or a run that leaves out one of the ids it needs; null when it has them all.</summary>
    private HttpResponseMessage? MissingId(JsonElement body, string list, params string[] needed) =>
        needed.FirstOrDefault(id => !body.TryGetProperty(id, out var value) || string.IsNullOrWhiteSpace(value.GetString())) is { } missing
            ? Problem(400, "invalid-request", "The request is not valid.", $"{missing} is required, as GET /api/v1/{list} gives it.")
            : null;

    private Dictionary<string, object?> Limits() => new()
    {
        ["certificatesPerHour"] = CertificatesPerHour, ["certificatesPerDay"] = CertificatesPerDay, ["requestsPerMinute"] = 120
    };

    /// <summary>The refusal when the client is at one of its limits, with the client's own number in it; null when it is not.</summary>
    private HttpResponseMessage? OverLimit(DateTimeOffset now)
    {
        foreach (var (limit, window, name) in new[]
                 {
                     (CertificatesPerHour, TimeSpan.FromHours(1), "hour"), (CertificatesPerDay, TimeSpan.FromHours(24), "24 hours")
                 })
        {
            if (limit is { } most && _counted.Where(at => at > now - window).OrderDescending().Take(most).ToList() is var recent && recent.Count == most)
            {
                return Problem(429, "rate-limited", "The client has reached its limit.",
                    $"At most {most} requests for certificates in any {name}. A run of a recipe counts as one.",
                    Math.Max(1, (int)Math.Ceiling((recent[^1] + window - now).TotalSeconds)));
            }
        }

        return null;
    }

    /// <summary>What the authority says of a key the profile does not allow; null when it allows it.</summary>
    private string? KeyRefusal((string TrustDomain, string Profile) profile, string key) => KeysOf(profile).Contains(key)
        ? null
        : $"Certificate Profile '{Called(ProfileId(profile.Profile), profile.Profile)}' does not allow a {key} key. It allows: {string.Join(", ", KeysOf(profile))}.";

    private async Task<HttpResponseMessage> Order(HttpRequestMessage request, DateTimeOffset now)
    {
        if (request.Content?.Headers.ContentType?.MediaType != "application/json")
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send the body as application/json.");
        }

        var order = JsonDocument.Parse(await request.Content.ReadAsStringAsync()).RootElement.Clone();
        LastOrder = order;
        string? Text(string name) => order.TryGetProperty(name, out var value) ? value.GetString() : null;

        if (MissingId(order, "profiles", "trustDomainId", "profileId") is { } incomplete)
        {
            return incomplete;
        }

        if (order.TryGetProperty("subjectAltNames", out var sans) is false || sans.GetArrayLength() == 0)
        {
            return Problem(400, "invalid-request", "The request is not valid.", "subjectAltNames needs at least one entry.");
        }

        var hasCsr = !string.IsNullOrWhiteSpace(Text("csr"));

        if (hasCsr == !string.IsNullOrWhiteSpace(Text("keyAlgorithm")))
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send either csr, or keyAlgorithm with p12Password.");
        }

        if (Granted(Text("trustDomainId"), Text("profileId")) is not { } profile)
        {
            return Problem(403, "not-granted", "The client may not use this trust domain and profile.",
                "GET /api/v1/profiles lists what the client may ask for, with the trustDomainId and profileId to send.");
        }

        var (trustDomainName, profileName) = (Called(TrustDomainId(profile.TrustDomain), profile.TrustDomain), Called(ProfileId(profile.Profile), profile.Profile));

        if (NoLongerOffered.TryGetValue(profile, out var notOffered))
        {
            return Problem(400, "issuance-refused", "The certificate authority refused to issue.", notOffered);
        }

        if (UriPrefixes.Count > 0)
        {
            // Every name must be a uri that starts with a prefix, letter for letter, and goes on after it.
            var notAllowed = sans.EnumerateArray()
                .Select(san => (Type: san.GetProperty("type").GetString() ?? "", Value: san.GetProperty("value").GetString() ?? ""))
                .Where(san => san.Type != "uri" || !UriPrefixes.Any(prefix =>
                    san.Value.StartsWith(prefix, StringComparison.Ordinal) && san.Value.Length > prefix.Length))
                .Select(san => $"{san.Type} '{san.Value}'")
                .ToList();

            if (notAllowed.Count > 0)
            {
                return Problem(403, "name-not-allowed", "The client may not ask for that name.",
                    $"This app may ask only for uri names that start with {string.Join(" or ", UriPrefixes)}. Not allowed: {string.Join(", ", notAllowed)}.");
            }
        }

        // A key Sigyll is to make is held to the profile here; a signing request's key only by the authority, below.
        if (!hasCsr && !KeysOf(profile).Contains(Text("keyAlgorithm")))
        {
            return Problem(400, "key-not-allowed", "The profile does not allow that key.",
                $"Profile '{profileName}' allows: {string.Join(", ", KeysOf(profile))}. GET /api/v1/profiles lists each profile's keyAlgorithms.");
        }

        var key = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.Single() : null;

        LastIdempotencyKey = key;

        if (Replayed(key) is { } again)
        {
            return again;
        }

        if (OverLimit(now) is { } over)
        {
            return over;
        }

        if (!hasCsr && !MakesKeys)
        {
            return Problem(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.",
                $"Trust domain '{trustDomainName}' does not make keys for API clients. Send a CSR.");
        }

        // A signing request gets a real certificate; a key Sigyll is to make gets bytes that only look like one.
        using var signed = hasCsr ? Authority.Issue(Text("csr")!, sans, now) : null;

        if (hasCsr && signed == null)
        {
            return Problem(400, "invalid-request", "The request is not valid.", "csr is not a PKCS #10 signing request.");
        }

        if (signed != null && KeyRefusal(profile, TestCertificateAuthority.KeyAlgorithmOf(signed)) is { } keyRefused)
        {
            return Problem(400, "issuance-refused", "The CA did not issue the certificate.", keyRefused);
        }

        _counted.Add(now);

        var serial = signed?.SerialNumber ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(10));
        var certificate = new Dictionary<string, object?>
        {
            ["id"] = (_certificates.Count + 1).ToString(),
            ["serialNumber"] = serial,
            ["thumbprint"] = signed?.Thumbprint ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(20)),
            ["trustDomainId"] = TrustDomainId(profile.TrustDomain),
            ["trustDomain"] = trustDomainName,
            ["profileId"] = ProfileId(profile.Profile),
            ["profile"] = profileName,
            ["subject"] = "CN=" + sans[0].GetProperty("value").GetString(),
            ["subjectAltNames"] = sans,
            ["keyAlgorithm"] = signed != null ? TestCertificateAuthority.KeyAlgorithmOf(signed) : Text("keyAlgorithm"),
            ["serverMadeKey"] = !hasCsr,
            ["notBefore"] = now.UtcDateTime,
            ["notAfter"] = now.UtcDateTime.AddDays(365),
            ["status"] = "issued",
            ["requester"] = Text("requester"),
            ["createdAt"] = now.UtcDateTime,
            ["revokedAt"] = null,
            ["revocationReason"] = null,
            ["revocable"] = true,
            ["replaces"] = null,
            ["recipe"] = null,
            ["certificate"] = signed?.ExportCertificatePem() ?? "-----BEGIN CERTIFICATE-----\nnot a real one\n-----END CERTIFICATE-----\n",
            ["chain"] = signed != null ? Authority.ChainPem : "-----BEGIN CERTIFICATE-----\nnor this\n-----END CERTIFICATE-----\n",
            ["pkcs12"] = hasCsr ? null : Convert.ToBase64String(RandomNumberGenerator.GetBytes(64)),
            ["pkcs12IncludesRoot"] = hasCsr ? null : false
        };

        // What is kept, and so what a later read returns, never holds the P12.
        _certificates[serial] = new Dictionary<string, object?>(certificate) { ["pkcs12"] = null, ["pkcs12IncludesRoot"] = null };

        if (key != null)
        {
            _ordersByKey[key] = serial;
        }

        return Created(serial, certificate);
    }

    /// <summary>The first answer again, without its file, to a request that was answered before; null for a new one.</summary>
    private HttpResponseMessage? Replayed(string? idempotencyKey)
    {
        if (idempotencyKey == null || !_ordersByKey.TryGetValue(idempotencyKey, out var earlier))
        {
            return null;
        }

        var again = Reply(HttpStatusCode.OK, "application/json", _certificates[earlier]);
        again.Headers.Add("Idempotency-Replayed", "true");

        return again;
    }

    private static HttpResponseMessage Created(string serial, Dictionary<string, object?> certificate)
    {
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

/// <summary>
/// A certificate authority that lasts as long as a test: a root, one intermediate under it, and client
/// certificates under that. Nothing is written anywhere.
/// </summary>
public sealed class TestCertificateAuthority : IDisposable
{
    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public TestCertificateAuthority()
    {
        var from = DateTimeOffset.UtcNow.AddDays(-1);

        var root = new CertificateRequest("CN=Fake Sigyll Root", _rootKey, HashAlgorithmName.SHA384);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        root.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(root.PublicKey, false));
        Root = root.CreateSelfSigned(from, from.AddYears(10));

        var intermediate = new CertificateRequest("CN=Fake Sigyll Intermediate", _intermediateKey, HashAlgorithmName.SHA384);
        intermediate.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intermediate.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediate.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediate.PublicKey, false));
        intermediate.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));
        Intermediate = intermediate.Create(Root, from, from.AddYears(5), Serial());
    }

    /// <summary>Where a certificate says its issuer's revocation list and certificate are. Nothing answers there.</summary>
    public const string CrlAddress = "http://sigyll.example/crl/intermediate.crl";
    public const string IssuerAddress = "http://sigyll.example/certs/intermediate.cer";

    /// <summary>
    /// True to put those two addresses in the certificates issued from now on. Off unless a test reads them:
    /// a certificate that names a revocation list is one the server goes looking for when it is used.
    /// </summary>
    public bool NamesAddresses { get; set; }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Intermediate { get; }

    /// <summary>The issuing chain as Sigyll returns it: the issuer first, then up to the root.</summary>
    public string ChainPem => Intermediate.ExportCertificatePem() + "\n" + Root.ExportCertificatePem() + "\n";

    /// <summary>
    /// A certificate for the key in the signing request, naming <paramref name="subjectAltNames"/> as the
    /// order gave them. Null when the request cannot be read or was not signed with its own key.
    /// </summary>
    public X509Certificate2? Issue(string csrPem, JsonElement subjectAltNames, DateTimeOffset now)
    {
        CertificateRequest asked;

        try
        {
            asked = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA384);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return null;
        }

        var request = new CertificateRequest(asked.SubjectName, asked.PublicKey, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();

        foreach (var name in subjectAltNames.EnumerateArray())
        {
            var value = name.GetProperty("value").GetString()!;

            if (name.GetProperty("type").GetString() == "dns")
            {
                names.AddDnsName(value);
            }
            else
            {
                names.AddUri(new Uri(value));
            }
        }

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        request.CertificateExtensions.Add(names.Build());

        if (NamesAddresses)
        {
            request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([CrlAddress]));
            request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [IssuerAddress]));
        }
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Intermediate, true, false));

        return request.Create(
            Intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(_intermediateKey), now.AddMinutes(-5), now.AddDays(365), Serial());
    }

    /// <summary>
    /// A certificate for a key made here, as Sigyll makes one for a recipe: with its private key, good from
    /// <paramref name="notBefore"/> to <paramref name="notAfter"/> whatever the time is now.
    /// </summary>
    public X509Certificate2 IssueWithKey(
        string commonName, IEnumerable<(string Type, string Value)> subjectAltNames, DateTimeOffset notBefore, DateTimeOffset notAfter, string keyAlgorithm) =>
        IssueWithKey(commonName, subjectAltNames, notBefore, notAfter, keyAlgorithm, Intermediate, _intermediateKey);

    /// <summary>
    /// The same, signed by an authority made for this one certificate and forgotten, as Sigyll does for a recipe's
    /// certificate no one should trust. That authority's own certificate comes back too: it is the whole chain.
    /// </summary>
    public static (X509Certificate2 Certificate, X509Certificate2 Issuer) IssueUntrusted(
        string commonName, IEnumerable<(string Type, string Value)> subjectAltNames, DateTimeOffset notBefore, DateTimeOffset notAfter, string keyAlgorithm)
    {
        using var throwawayKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var throwaway = new CertificateRequest(
            $"CN=Untrusted test CA {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}, OU=Made for one test certificate and discarded, O=Not a certificate authority",
            throwawayKey, HashAlgorithmName.SHA384);
        throwaway.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        throwaway.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        throwaway.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(throwaway.PublicKey, false));

        using var issuer = throwaway.CreateSelfSigned(notBefore.AddDays(-1), notAfter.AddDays(1));

        return (IssueWithKey(commonName, subjectAltNames, notBefore, notAfter, keyAlgorithm, issuer, throwawayKey),
            X509CertificateLoader.LoadCertificate(issuer.RawData));
    }

    private static X509Certificate2 IssueWithKey(
        string commonName, IEnumerable<(string Type, string Value)> subjectAltNames, DateTimeOffset notBefore, DateTimeOffset notAfter, string keyAlgorithm,
        X509Certificate2 issuer, ECDsa issuerKey)
    {
        using AsymmetricAlgorithm key = keyAlgorithm switch
        {
            "RSA-2048" => RSA.Create(2048),
            "ECDSA-P256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            "ECDSA-P384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            _ => throw new ArgumentOutOfRangeException(nameof(keyAlgorithm), keyAlgorithm, "The fake Sigyll does not make this kind of key.")
        };

        var request = key is RSA rsaKey
            ? new CertificateRequest($"CN={commonName}", rsaKey, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)
            : new CertificateRequest($"CN={commonName}", (ECDsa)key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();

        foreach (var (type, value) in subjectAltNames)
        {
            switch (type)
            {
                case "dns": names.AddDnsName(value); break;
                case "email": names.AddEmailAddress(value); break;
                default: names.AddUri(new Uri(value)); break;
            }
        }

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));

        using var signed = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore, notAfter, Serial());

        return key is RSA rsa ? signed.CopyWithPrivateKey(rsa) : signed.CopyWithPrivateKey((ECDsa)key);
    }

    /// <summary>The certificate's key as Sigyll names it.</summary>
    public static string KeyAlgorithmOf(X509Certificate2 certificate)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();

        if (ecdsa != null)
        {
            return $"ECDSA-P{ecdsa.KeySize}";
        }

        using var rsa = certificate.GetRSAPublicKey();

        return $"RSA-{rsa!.KeySize}";
    }

    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        _rootKey.Dispose();
        _intermediateKey.Dispose();
    }

    // Positive and without a leading zero, so the certificate's own text for it is these bytes in hex.
    private static byte[] Serial()
    {
        var serial = RandomNumberGenerator.GetBytes(10);
        serial[0] = (byte)(serial[0] & 0x7F | 0x01);

        return serial;
    }
}
