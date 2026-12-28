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
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Sigyll;

/// <summary>
/// UdapEd as a client of the Sigyll certificate API. It asks Sigyll's token endpoint for a short-lived access
/// token (OAuth 2.0 client credentials), proving who it is with a JWT signed by UdapEd's client key
/// (<c>private_key_jwt</c>; there is no client secret), and calls the API with that token.
/// <para>
/// Sigyll binds every token to a second key (DPoP, RFC 9449): each request carries a proof signed with it, so a
/// copied token is of no use without that key. The DPoP key is a P-256 key made in memory when this object is
/// made; it is never stored, and a restart simply makes a new one and asks for a new token.
/// </para>
/// <para>Nothing here writes an assertion, a proof, a token or a key to a log or into an error.</para>
/// </summary>
public sealed partial class SigyllClient : IDisposable
{
    /// <summary>The name of the <see cref="HttpClient"/> this class asks the factory for.</summary>
    public const string HttpClientName = "Sigyll";

    /// <summary>How long a call to Sigyll may take before UdapEd gives up on it, unless the call says otherwise.</summary>
    public static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The time limit a request carries, where anything that handles the request can read it. A request without
    /// one is given <see cref="CallTimeout"/>.
    /// </summary>
    public static readonly HttpRequestOptionsKey<TimeSpan> TimeoutOption = new("UdapEd.Sigyll.Timeout");

    /// <summary>How long running a recipe may take (<see cref="SigyllConnectionOptions.RecipeRunTimeoutSeconds"/>).</summary>
    public TimeSpan RecipeRunTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>The <see cref="SigyllException.Error"/> of a successful answer whose content could not be read.</summary>
    public const string UnreadableAnswer = "unreadable-answer";

    /// <summary>The one permission Sigyll gives an API client. Without it in the token the API answers 403.</summary>
    public const string Scope = "certificates.issue";

    public const string AssertionType = "client-authentication+jwt";
    public const string ProofType = "dpop+jwt";

    /// <summary>How long an assertion is good for. Sigyll refuses one that lasts longer than five minutes.</summary>
    public static readonly TimeSpan AssertionLifetime = TimeSpan.FromMinutes(2);

    /// <summary>A token this close to its end is not used; a new one is asked for.</summary>
    public static readonly TimeSpan RenewBefore = TimeSpan.FromSeconds(60);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly IHttpClientFactory _http;
    private readonly ISigyllSettings _settings;
    private SigyllConnectionOptions _options;
    private readonly ISigyllSigningKey _signingKey;
    private readonly ILogger<SigyllClient> _logger;
    private readonly TimeProvider _clock;

    private readonly ECDsa _dpopKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly Dictionary<string, string> _dpopJwk;
    private readonly SemaphoreSlim _gate = new(1, 1);

    // Set while a recording is open, on that caller's own flow of calls: what it sends is written down.
    private readonly AsyncLocal<List<SigyllExchange>?> _shown = new();

    private string? _token;
    private DateTimeOffset _tokenExpires;
    private string? _tokenKeyId;

    public SigyllClient(
        IHttpClientFactory http, IOptions<SigyllConnectionOptions> options, ISigyllSigningKey signingKey,
        ILogger<SigyllClient> logger, TimeProvider? clock = null)
        : this(http, new FixedSigyllSettings(options.Value), signingKey, logger, clock)
    {
        _options = options.Value;
    }

    public SigyllClient(
        IHttpClientFactory http, ISigyllSettings settings, ISigyllSigningKey signingKey,
        ILogger<SigyllClient> logger, TimeProvider? clock = null)
    {
        _http = http;
        _settings = settings;
        _options = new SigyllConnectionOptions();
        _signingKey = signingKey;
        _logger = logger;
        _clock = clock ?? TimeProvider.System;

        var point = _dpopKey.ExportParameters(false).Q;
        _dpopJwk = new Dictionary<string, string>
        {
            ["kty"] = "EC", ["crv"] = "P-256",
            ["x"] = WebEncoders.Base64UrlEncode(point.X!), ["y"] = WebEncoders.Base64UrlEncode(point.Y!)
        };
    }

    /// <summary>
    /// Reads which Sigyll to call and as which client, as it stands now. Every call to Sigyll does this first;
    /// call it before reading <see cref="IsConfigured"/>, <see cref="BaseAddress"/> or <see cref="ClientId"/>.
    /// A token held for another Sigyll or another client id is thrown away.
    /// </summary>
    public async Task LoadAsync(CancellationToken token = default)
    {
        var now = await _settings.CurrentAsync(token);

        if (ReferenceEquals(now, _options))
        {
            return;
        }

        await _gate.WaitAsync(token);

        try
        {
            if (!string.Equals(now.BaseAddress?.Trim(), _options.BaseAddress?.Trim(), StringComparison.Ordinal)
                || !string.Equals(now.ClientId?.Trim(), _options.ClientId?.Trim(), StringComparison.Ordinal)
                || !string.Equals(now.Audience?.Trim(), _options.Audience?.Trim(), StringComparison.Ordinal))
            {
                _token = null;
            }

            _options = now;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>False when this UdapEd lacks Sigyll's address or its client id there: nothing is ever sent then.</summary>
    public bool IsConfigured => _options.IsConfigured;

    /// <summary>Sigyll's address, also when the client id is still missing.</summary>
    public string? BaseAddress => _options.HasAddress ? Root.ToString() : null;

    public string? ClientId => _options.ClientId?.Trim();

    /// <summary>What UdapEd may ask for: the trust domains and certificate profiles Sigyll's staff granted it.</summary>
    public async Task<IReadOnlyList<SigyllProfile>> GetProfilesAsync(CancellationToken token = default) =>
        (await SendAsync<ProfileList>(HttpMethod.Get, "api/v1/profiles", null, null, token)).Body.Profiles ?? [];

    /// <summary>
    /// Asks for one certificate. With <paramref name="idempotencyKey"/> (1 to 128 printable ASCII characters,
    /// no spaces) a repeat of the same request within a day returns the first answer instead of a second
    /// certificate; <see cref="SigyllCertificate.Replayed"/> says when that happened.
    /// </summary>
    public async Task<SigyllCertificate> OrderCertificateAsync(
        SigyllCertificateOrder order, string? idempotencyKey = null, CancellationToken token = default)
    {
        var headers = idempotencyKey == null ? null : new Dictionary<string, string> { ["Idempotency-Key"] = idempotencyKey };
        var (certificate, response) = await SendAsync<SigyllCertificate>(HttpMethod.Post, "api/v1/certificates", order, headers, token);
        certificate.Replayed = response.TryGetValue("Idempotency-Replayed", out var replayed) && replayed == "true";

        return certificate;
    }

    /// <summary>UdapEd's own certificates, newest first, without the certificates themselves.</summary>
    /// <param name="status"><c>issued</c> or <c>revoked</c>; null for both.</param>
    /// <param name="limit">1 to 200; null for Sigyll's own page size (50).</param>
    /// <param name="before">The <see cref="SigyllCertificatePage.NextCursor"/> of the page before.</param>
    public async Task<SigyllCertificatePage> ListCertificatesAsync(
        string? status = null, int? limit = null, string? before = null, CancellationToken token = default)
    {
        var query = new Dictionary<string, string?> { ["status"] = status, ["limit"] = limit?.ToString(), ["before"] = before };
        var path = QueryHelpers.AddQueryString("api/v1/certificates", query.Where(q => q.Value != null));

        return (await SendAsync<SigyllCertificatePage>(HttpMethod.Get, path, null, null, token)).Body;
    }

    /// <summary>One of UdapEd's own certificates, with its PEM and chain. Never a P12: Sigyll does not keep one.</summary>
    public async Task<SigyllCertificate> GetCertificateAsync(string serialNumber, CancellationToken token = default) =>
        (await SendAsync<SigyllCertificate>(HttpMethod.Get, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}", null, null, token)).Body;

    /// <summary>Revokes one of UdapEd's own certificates. Revoking it again changes nothing.</summary>
    /// <param name="reason">
    /// unspecified, keyCompromise, affiliationChanged, superseded, cessationOfOperation or privilegeWithdrawn;
    /// null for unspecified.
    /// </param>
    public async Task<SigyllCertificate> RevokeCertificateAsync(string serialNumber, string? reason = null, CancellationToken token = default) =>
        (await SendAsync<SigyllCertificate>(HttpMethod.Post, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}/revoke",
            reason == null ? null : new { reason }, null, token)).Body;

    /// <summary>
    /// Renews one of UdapEd's own certificates: a new certificate with the names the old one has, and for a
    /// certificate of a recipe, made from its entry as that is now. The old one stays as it is. A Sigyll too
    /// old to renew answers 404 without a problem code.
    /// </summary>
    public async Task<SigyllRenewed> RenewCertificateAsync(
        string serialNumber, SigyllRenewal renewal, string? idempotencyKey = null, CancellationToken token = default)
    {
        var headers = idempotencyKey == null ? null : new Dictionary<string, string> { ["Idempotency-Key"] = idempotencyKey };

        return (await SendAsync<SigyllRenewed>(
            HttpMethod.Post, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}/renew", renewal, headers, token)).Body;
    }

    /// <summary>
    /// Starts writing down what the caller sends to Sigyll from here on, and what comes back, until the
    /// recording is disposed. Open it with <c>using</c> in the method that makes the calls. A call made
    /// without one writes nothing down and pays nothing for this.
    /// </summary>
    /// <param name="into">The list to fill; a new one when null.</param>
    public SigyllRecording Record(List<SigyllExchange>? into = null) => new(_shown, into ?? []);

    /// <summary>
    /// Gets a new token and makes one call that changes nothing (the list of profiles), and says which step
    /// failed and what Sigyll answered. Never throws for a failure of the connection itself.
    /// </summary>
    public async Task<SigyllConnectionResult> TestAsync(CancellationToken token = default)
    {
        var result = new SigyllConnectionResult();
        using var shown = Record(result.Exchanges);

        try
        {
            await LoadAsync(token);
            // A token already held would hide a key that no longer works.
            await TokenAsync(fresh: true, token);
            result.KeyId = _tokenKeyId;
            var profiles = await GetProfilesAsync(token);
            result.Worked = true;
            result.Profiles = [.. profiles.Select(p => $"{p.Profile} in {p.TrustDomain}")];
        }
        catch (SigyllException ex)
        {
            result.KeyId = ex.Step == SigyllSteps.Setup ? null : _tokenKeyId;
            result.FailedStep = ex.Step;
            result.Status = ex.Status;
            result.Error = ex.Error;
            result.Description = ex.Message;
        }

        return result;
    }

    public void Dispose()
    {
        _dpopKey.Dispose();
        _gate.Dispose();
    }

    private Uri Root => new(_options.BaseAddress!.Trim().TrimEnd('/') + "/");

    /// <summary>
    /// Sends one API call with the token and a proof made for it. When Sigyll answers 401 the token is thrown
    /// away, a new one is asked for and the call is sent once more; a second 401 is the answer.
    /// </summary>
    private Task<(T Body, Dictionary<string, string> Headers)> SendAsync<T>(
        HttpMethod method, string path, object? body, Dictionary<string, string>? headers, CancellationToken cancel) =>
        SendAsync(method, path, body, headers, "application/json", ReadJson<T>, CallTimeout, cancel);

    private static async Task<T> ReadJson<T>(HttpResponseMessage response, CancellationToken cancel) =>
        await response.Content.ReadFromJsonAsync<T>(Json, cancel) ?? throw new JsonException("The answer was empty.");

    /// <param name="accept">What the answer is to be, when Sigyll does as asked.</param>
    /// <param name="read">Reads that answer. An answer it cannot read is told to the caller as one sentence.</param>
    private async Task<(T Body, Dictionary<string, string> Headers)> SendAsync<T>(
        HttpMethod method, string path, object? body, Dictionary<string, string>? headers, string accept,
        Func<HttpResponseMessage, CancellationToken, Task<T>> read, TimeSpan timeout, CancellationToken cancel)
    {
        await LoadAsync(cancel);

        for (var attempt = 0; ; attempt++)
        {
            var token = await TokenAsync(fresh: false, cancel);
            var address = new Uri(Root, path);

            using var request = new HttpRequestMessage(method, address);
            request.Headers.Authorization = new AuthenticationHeaderValue("DPoP", token);
            request.Headers.Add("DPoP", Proof(method.Method, address, token));
            request.Headers.Accept.ParseAdd(accept);
            request.Options.Set(TimeoutOption, timeout);

            if (accept != "application/json")
            {
                // A refusal is still a problem in JSON.
                request.Headers.Accept.ParseAdd("application/problem+json");
            }

            foreach (var header in headers ?? [])
            {
                request.Headers.Add(header.Key, header.Value);
            }

            if (body != null)
            {
                request.Content = JsonContent.Create(body, body.GetType(), options: Json);
            }

            using var response = await Send(request, SigyllSteps.Api, cancel);

            if (response.StatusCode == HttpStatusCode.Unauthorized && attempt == 0)
            {
                await Forget(token, cancel);
                continue;
            }

            if (!response.IsSuccessStatusCode)
            {
                throw Fail(await Refusal(response, SigyllSteps.Api, cancel));
            }

            try
            {
                var answer = await read(response, cancel);

                return (answer, response.Headers.ToDictionary(h => h.Key, h => h.Value.FirstOrDefault() ?? "", StringComparer.OrdinalIgnoreCase));
            }
            catch (JsonException)
            {
                throw Fail(new SigyllException(SigyllSteps.Api, "Sigyll's answer could not be read as the JSON this call returns.", (int)response.StatusCode));
            }
            catch (InvalidDataException ex)
            {
                // The answer was a success, so something may have been made: the caller is told it cannot know what.
                throw Fail(new SigyllException(SigyllSteps.Api, $"Sigyll's answer could not be read as the file this call returns. {ex.Message}", (int)response.StatusCode, UnreadableAnswer));
            }
        }
    }

    /// <summary>The token held, or a new one when there is none, it is about to end, or <paramref name="fresh"/> asks.</summary>
    private async Task<string> TokenAsync(bool fresh, CancellationToken cancel)
    {
        await _gate.WaitAsync(cancel);

        try
        {
            if (!fresh && _token != null && _clock.GetUtcNow() < _tokenExpires - RenewBefore)
            {
                return _token;
            }

            _token = null;

            if (!IsConfigured)
            {
                throw new SigyllException(SigyllSteps.Setup,
                    "This UdapEd has no connection to Sigyll yet: it needs Sigyll's address and the client id Sigyll's portal gave it. An administrator saves both on the page \"Sigyll API client key\".");
            }

            var address = new Uri(Root, "connect/token");

            using var request = new HttpRequestMessage(HttpMethod.Post, address);
            request.Headers.Add("DPoP", Proof("POST", address, null));
            request.Headers.Accept.ParseAdd("application/json");
            request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = Scope,
                ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"] = await Assertion(cancel)
            });

            using var response = await Send(request, SigyllSteps.Token, cancel);

            if (!response.IsSuccessStatusCode)
            {
                throw Fail(await Refusal(response, SigyllSteps.Token, cancel));
            }

            TokenAnswer? answer;

            try
            {
                answer = await response.Content.ReadFromJsonAsync<TokenAnswer>(Json, cancel);
            }
            catch (JsonException)
            {
                answer = null;
            }

            if (string.IsNullOrEmpty(answer?.AccessToken))
            {
                throw Fail(new SigyllException(SigyllSteps.Token, "Sigyll answered without an access token.", (int)response.StatusCode));
            }

            var seconds = answer.ExpiresIn is > 0 ? answer.ExpiresIn.Value : 300;
            _token = answer.AccessToken;
            _tokenExpires = _clock.GetUtcNow().AddSeconds(seconds);
            _logger.LogInformation("Sigyll gave UdapEd an access token for {Seconds} seconds (key id {KeyId})", seconds, _tokenKeyId);

            return _token;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Drops the token Sigyll just refused, unless a newer one has already replaced it.</summary>
    private async Task Forget(string token, CancellationToken cancel)
    {
        await _gate.WaitAsync(cancel);

        try
        {
            if (_token == token)
            {
                _token = null;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<HttpResponseMessage> Send(HttpRequestMessage request, string step, CancellationToken cancel)
    {
        SigyllExchange? shown = null;

        if (_shown.Value is { } exchanges)
        {
            exchanges.Add(shown = await SigyllExchanges.RequestAsync(request, step, cancel));
        }

        try
        {
            // The limit is this call's own, so a long call does not make every call slow to give up.
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            limit.CancelAfter(request.Options.TryGetValue(TimeoutOption, out var timeout) ? timeout : CallTimeout);

            var response = await _http.CreateClient(HttpClientName).SendAsync(request, limit.Token);

            if (shown != null)
            {
                await SigyllExchanges.AnswerAsync(shown, response, cancel);
            }

            return response;
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is OperationCanceledException && !cancel.IsCancellationRequested))
        {
            var why = ex is HttpRequestException ? ex.Message : "No answer came in time.";

            if (shown != null)
            {
                shown.Failure = why;
            }

            throw Fail(new SigyllException(step, $"Sigyll could not be reached at {request.RequestUri!.GetLeftPart(UriPartial.Path)}. {why}", error: "unreachable"));
        }
    }

    private SigyllException Fail(SigyllException failure)
    {
        // What Sigyll said is about the request, never the secret parts of it.
        _logger.LogWarning("Sigyll: the {Step} step failed. Status {Status}, error {Error}: {Description}",
            failure.Step, failure.Status, failure.Error, failure.Message);

        return failure;
    }

    /// <summary>
    /// The JWT that proves UdapEd is the client (RFC 7523), signed with the client key in use. Sigyll wants
    /// <c>typ</c> client-authentication+jwt, <c>iss</c> and <c>sub</c> the client id, <c>aud</c> its own issuer
    /// address, a <c>jti</c> it has not seen and an <c>exp</c> at most five minutes away.
    /// </summary>
    private async Task<string> Assertion(CancellationToken cancel)
    {
        (string KeyId, string Pem)? stored;

        try
        {
            stored = await _signingKey.CurrentAsync(cancel);
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or Npgsql.NpgsqlException)
        {
            throw Fail(new SigyllException(SigyllSteps.Setup, $"UdapEd's client key could not be read. {ex.Message}"));
        }

        if (stored is not { } current)
        {
            throw Fail(new SigyllException(SigyllSteps.Setup,
                "No client key is in use. Make a key pair, register its public key in the Sigyll portal and confirm it here."));
        }

        using var key = ECDsa.Create();

        try
        {
            key.ImportFromPem(current.Pem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw Fail(new SigyllException(SigyllSteps.Setup, "UdapEd's client key in the vault is not an EC private key."));
        }

        _tokenKeyId = current.KeyId;
        var now = _clock.GetUtcNow();
        var clientId = ClientId!;

        return Sign(key,
            new Dictionary<string, object> { ["alg"] = AlgorithmOf(key), ["typ"] = AssertionType, ["kid"] = current.KeyId },
            new Dictionary<string, object>
            {
                ["iss"] = clientId,
                ["sub"] = clientId,
                ["aud"] = string.IsNullOrWhiteSpace(_options.Audience) ? Root.ToString() : _options.Audience.Trim(),
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["iat"] = now.ToUnixTimeSeconds(),
                ["exp"] = now.Add(AssertionLifetime).ToUnixTimeSeconds()
            });
    }

    /// <summary>
    /// A DPoP proof for one request (RFC 9449): the method, the address without query or fragment, when it was
    /// made, an identifier used once and, on an API call, the hash of the access token sent with it.
    /// </summary>
    private string Proof(string method, Uri address, string? accessToken)
    {
        var claims = new Dictionary<string, object>
        {
            ["htm"] = method,
            ["htu"] = address.GetLeftPart(UriPartial.Path),
            ["iat"] = _clock.GetUtcNow().ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N")
        };

        if (accessToken != null)
        {
            claims["ath"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        }

        return Sign(_dpopKey, new Dictionary<string, object> { ["alg"] = "ES256", ["typ"] = ProofType, ["jwk"] = _dpopJwk }, claims);
    }

    private static string AlgorithmOf(ECDsa key) => key.KeySize switch
    {
        256 => "ES256",
        384 => "ES384",
        521 => "ES512",
        _ => throw new SigyllException(SigyllSteps.Setup, $"UdapEd's client key is on a curve of {key.KeySize} bits, which no JWT algorithm goes with.")
    };

    private static string Sign(ECDsa key, Dictionary<string, object> header, Dictionary<string, object> claims)
    {
        var signed = WebEncoders.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(header)) + "." +
                     WebEncoders.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var hash = key.KeySize switch { 256 => HashAlgorithmName.SHA256, 384 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };

        // JWS wants the two numbers of the signature side by side (RFC 7518 section 3.4), not wrapped in DER.
        byte[] signature;

        // The DPoP key is shared by every call in flight, and a key object is not promised to sign for two at once.
        lock (key)
        {
            signature = key.SignData(Encoding.ASCII.GetBytes(signed), hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        return signed + "." + WebEncoders.Base64UrlEncode(signature);
    }

    /// <summary>
    /// Reads a refusal. The token endpoint answers as OAuth does (<c>error</c>, <c>error_description</c>); the
    /// API answers with an RFC 9457 problem (<c>code</c>, <c>title</c>, <c>detail</c>) and, on a 401, says the
    /// same in <c>WWW-Authenticate</c>, which is all there is when the token itself was not taken.
    /// </summary>
    private static async Task<SigyllException> Refusal(HttpResponseMessage response, string step, CancellationToken cancel)
    {
        string? error = null, description = null;
        List<string> serialNumbers = [];
        var text = await response.Content.ReadAsStringAsync(cancel);

        if (text.Length is > 0 and < 65536 && response.Content.Headers.ContentType?.MediaType?.EndsWith("json", StringComparison.OrdinalIgnoreCase) == true)
        {
            try
            {
                using var document = JsonDocument.Parse(text);

                if (document.RootElement.ValueKind == JsonValueKind.Object)
                {
                    var root = document.RootElement;
                    error = Text(root, "error") ?? Text(root, "code");
                    description = Text(root, "error_description")
                        ?? string.Join(" ", new[] { Text(root, "title"), Text(root, "detail") }.Where(part => !string.IsNullOrWhiteSpace(part)));

                    if (root.TryGetProperty("serialNumbers", out var serials) && serials.ValueKind == JsonValueKind.Array)
                    {
                        serialNumbers = [.. serials.EnumerateArray().Where(s => s.ValueKind == JsonValueKind.String).Select(s => s.GetString()!)];
                    }
                }
            }
            catch (JsonException)
            {
                // Not what it said it was; the status and the header are still worth showing.
            }
        }

        var challenge = string.Join(", ", response.Headers.WwwAuthenticate.Select(header => header.ToString()));
        error ??= ChallengeError().Match(challenge) is { Success: true } named ? named.Groups[1].Value : null;

        if (string.IsNullOrWhiteSpace(description))
        {
            description = ChallengeDescription().Match(challenge) is { Success: true } said
                ? said.Groups[1].Value
                : $"Sigyll answered {(int)response.StatusCode} and did not say why.";
        }

        if (description.Length > 600)
        {
            description = description[..600];
        }

        return new SigyllException(step, description, (int)response.StatusCode, error,
            response.Headers.RetryAfter?.Delta ?? (response.Headers.RetryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : null))
        {
            SerialNumbers = serialNumbers
        };
    }

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    [GeneratedRegex("\\berror=\"([^\"]*)\"")]
    private static partial Regex ChallengeError();

    [GeneratedRegex("\\berror_description=\"([^\"]*)\"")]
    private static partial Regex ChallengeDescription();

    private sealed record TokenAnswer(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("token_type")] string? TokenType,
        [property: JsonPropertyName("expires_in")] int? ExpiresIn);

    private sealed record ProfileList(List<SigyllProfile>? Profiles);
}
