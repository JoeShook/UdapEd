#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Util.Extensions;
using UdapEd.Server.Extensions;
using UdapEd.Server.Services;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>One identity service from the host's <c>IdentityProviders</c> configuration.</summary>
public class IdentityProviderOptions
{
    public string Name { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    /// <summary>The identity service's own mark, shown on its sign-in button.</summary>
    public string? LogoUri { get; set; }

    /// <summary>The OpenID Connect issuer; its discovery document is read from here.</summary>
    public string Authority { get; set; } = string.Empty;

    /// <summary>
    /// This app's client_id, registered at the identity service ahead of time. Not used when the app registers
    /// itself with UDAP. An identity service without one (and without UDAP) is not offered to the user, so an
    /// entry can sit in the configuration until the host is given its credentials, for example as
    /// <c>IdentityProviders__1__ClientId</c> and <c>IdentityProviders__1__ClientSecret</c>.
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Empty for a public client, which is protected by PKCE alone.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// The scopes to ask for. Some identity services select the kind of proofing with a scope: ID.me takes
    /// <c>http://idmanagement.gov</c> next to <c>openid</c> for NIST IAL2/AAL2.
    /// </summary>
    public string Scope { get; set; } = "openid profile";

    /// <summary>
    /// The UDAP community this app and the identity service share. When set, and the host holds a client
    /// certificate, the app registers itself with UDAP Dynamic Client Registration instead of using
    /// <see cref="ClientId"/>, and authenticates at the token endpoint with a signed assertion.
    /// </summary>
    public string? UdapCommunity { get; set; }

    /// <summary>The community's trust anchor: a file path or a URL of the certificate.</summary>
    public string? UdapAnchor { get; set; }

    /// <summary>
    /// Whether forgetting a sign-in also ends the user's session at the identity service (OpenID Connect
    /// RP-Initiated Logout). The service must know this host's /IdentityProvider/SignedOut address to send the
    /// browser back. Unset: yes for a service this host registers at with UDAP, which registers that address,
    /// and no for a client_id set up ahead of time.
    /// </summary>
    public bool? EndSession { get; set; }
}

/// <summary>
/// This app's own UDAP client certificate (PKCS#12), from the host's <c>IdentityProviderClient</c>
/// configuration. It registers the app at identity services that support UDAP.
/// </summary>
public class IdentityProviderClientOptions
{
    public string? CertificatePath { get; set; }

    /// <summary>The PKCS#12 file as base64, for a host that keeps it in a secret store.</summary>
    public string? CertificateBase64 { get; set; }

    public string? CertificatePassword { get; set; }

    /// <summary>The subject alt name to register as, when the certificate has more than one.</summary>
    public string? SubjectAltName { get; set; }

    public string ClientName { get; set; } = "UdapEd";

    public string SigningAlgorithm { get; set; } = "RS256";

    /// <summary>
    /// Where a host without a certificate of its own asks for one: a UdapEd that issues them. Empty turns
    /// that off.
    /// </summary>
    public string? IssuerUrl { get; set; }

    public bool HasCertificate => !string.IsNullOrEmpty(CertificatePath) || !string.IsNullOrEmpty(CertificateBase64);
}

/// <summary>
/// The user signs in at an identity service before the app asks a data holder for access: an OpenID Connect
/// authorization code flow with PKCE, in which this host is the relying party. The identity token is kept in
/// the browser session for the pages to carry onward.
/// </summary>
[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class IdentityProviderController : Controller
{
    private const string PendingKey = "idp.pending";
    private const string SignInKey = "idp.signin";
    private const string ErrorKey = "idp.error";
    private const string SignOutKey = "idp.signout";

    private const string LogoUri = "https://udaped.fhirlabs.net/_content/UdapEd.Shared/images/UdapEdLogobyDesigner.png";

    // One registration per identity service and redirect URI, kept for a few minutes. The identity service
    // answers a repeated registration from the same certificate with the same client. How the host became a
    // client stays on the host: to the user an identity service is simply one this app is set up with.
    private static readonly ConcurrentDictionary<string, UdapRegistration> Registrations = new();
    private static readonly TimeSpan RegistrationLifetime = TimeSpan.FromMinutes(10);
    private static readonly ConcurrentDictionary<string, HashSet<string>> RedirectUris = new();

    private readonly HttpClient _httpClient;
    private readonly IUdapClient _udapClient;
    private readonly List<IdentityProviderOptions> _providers;
    private readonly IdentityProviderClientOptions _client;
    private readonly IdentityProviderClientCertificates _certificates;
    private readonly IdentityProviderClientIssuer _issuer;
    private readonly ILogger<IdentityProviderController> _logger;

    public IdentityProviderController(
        HttpClient httpClient,
        IUdapClient udapClient,
        IOptions<List<IdentityProviderOptions>> providers,
        IOptions<IdentityProviderClientOptions> client,
        IdentityProviderClientCertificates certificates,
        IdentityProviderClientIssuer issuer,
        ILogger<IdentityProviderController> logger)
    {
        _httpClient = httpClient;
        _udapClient = udapClient;
        _providers = providers.Value;
        _client = client.Value;
        _certificates = certificates;
        _issuer = issuer;
        _logger = logger;
    }

    private bool UsesUdap(IdentityProviderOptions provider) =>
        !string.IsNullOrEmpty(provider.UdapCommunity) && _certificates.Available;

    /// <summary>
    /// A host can sign users in at an identity service when it holds a client_id registered there ahead of time,
    /// or a certificate to register with. One that has neither is left out of the list.
    /// </summary>
    private bool IsUsable(IdentityProviderOptions provider) =>
        !string.IsNullOrEmpty(provider.ClientId) || UsesUdap(provider);

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken token)
    {
        await _certificates.EnsureAsync(token);

        return Ok(_providers.Where(IsUsable).Select(p => new IdentityProviderInfo
        {
            Name = p.Name,
            DisplayName = string.IsNullOrEmpty(p.DisplayName) ? p.Name : p.DisplayName,
            Authority = p.Authority,
            LogoUri = string.IsNullOrEmpty(p.LogoUri) ? null : p.LogoUri
        }));
    }

    [HttpGet("Current")]
    public IActionResult Current()
    {
        var status = new IdentityProviderStatus
        {
            SignIn = Read<IdentityProviderSignIn>(SignInKey),
            Error = HttpContext.Session.GetString(ErrorKey)
        };

        // An error is reported once.
        HttpContext.Session.Remove(ErrorKey);

        return Ok(status);
    }

    [HttpDelete("Current")]
    public IActionResult Forget()
    {
        HttpContext.Session.Remove(SignInKey);
        HttpContext.Session.Remove(ErrorKey);
        HttpContext.Session.Remove(PendingKey);

        return NoContent();
    }

    /// <summary>
    /// Forgets the sign-in and ends the user's session at the identity service: the browser goes to the service's
    /// end session endpoint with the identity token as a hint, and the service sends it back to
    /// <see cref="SignedOut"/>. A service that has no such endpoint, or is not set up for it, is left alone and
    /// the browser goes straight to <paramref name="returnPath"/>.
    /// </summary>
    [HttpGet("SignOut")]
    public async Task<IActionResult> SignOut([FromQuery] string? returnPath, CancellationToken token)
    {
        returnPath = LocalPath(returnPath);
        var signIn = Read<IdentityProviderSignIn>(SignInKey);

        HttpContext.Session.Remove(SignInKey);
        HttpContext.Session.Remove(ErrorKey);
        HttpContext.Session.Remove(PendingKey);

        var provider = signIn == null ? null : _providers.FirstOrDefault(p => p.Name == signIn.Name);

        if (signIn == null || provider == null || !(provider.EndSession ?? UsesUdap(provider)))
        {
            return Redirect(returnPath);
        }

        var discovery = await DiscoverAsync(provider, token);

        if (discovery.IsError || string.IsNullOrEmpty(discovery.EndSessionEndpoint))
        {
            _logger.LogInformation("Identity provider {Name} has no end session endpoint; its session is left as it is", provider.Name);
            return Redirect(returnPath);
        }

        var pending = new PendingSignOut { State = CryptoRandom.CreateUniqueId(), ReturnPath = returnPath };
        Write(SignOutKey, pending);

        // An expired identity token is still a valid hint: it says whose session to end.
        var url = new RequestUrl(discovery.EndSessionEndpoint).CreateEndSessionUrl(
            idTokenHint: signIn.IdToken,
            postLogoutRedirectUri: $"{PublicOrigin()}/IdentityProvider/SignedOut",
            state: pending.State);

        return Redirect(url);
    }

    /// <summary>Where the identity service sends the browser after it ended the user's session.</summary>
    [HttpGet("SignedOut")]
    public IActionResult SignedOut([FromQuery] string? state)
    {
        var pending = Read<PendingSignOut>(SignOutKey);
        HttpContext.Session.Remove(SignOutKey);

        return Redirect(pending != null && !string.IsNullOrEmpty(state) && state == pending.State ? pending.ReturnPath : "/");
    }

    /// <summary>Sends the browser to the identity service. <paramref name="returnPath"/> is a path on this host.</summary>
    [HttpGet("SignIn")]
    public async Task<IActionResult> SignIn([FromQuery] string name, [FromQuery] string? returnPath, CancellationToken token)
    {
        returnPath = LocalPath(returnPath);
        await _certificates.EnsureAsync(token);
        var provider = _providers.FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));

        if (provider == null || !IsUsable(provider))
        {
            return Fail(returnPath, "That identity provider is not set up on this host.");
        }

        var discovery = await DiscoverAsync(provider, token);

        if (discovery.IsError)
        {
            _logger.LogWarning("Identity provider {Name} discovery failed: {Error}", provider.Name, discovery.Error);
            return Fail(returnPath, $"Could not read {provider.Authority}'s OpenID Connect discovery document: {discovery.Error}");
        }

        var pending = new PendingSignIn
        {
            Name = provider.Name,
            State = CryptoRandom.CreateUniqueId(),
            Nonce = CryptoRandom.CreateUniqueId(),
            CodeVerifier = CryptoRandom.CreateUniqueId(64),
            ReturnPath = returnPath,
            RedirectUri = $"{PublicOrigin()}/IdentityProvider/Callback",
            ClientId = provider.ClientId
        };

        if (UsesUdap(provider))
        {
            try
            {
                var registration = await RegisterAsync(provider, pending.RedirectUri, token);

                if (registration.Error != null)
                {
                    _logger.LogWarning("Identity provider {Name} is not usable: {Error}", provider.Name, registration.Error);
                    return Fail(returnPath, Unavailable(provider));
                }

                pending.ClientId = registration.ClientId;
                pending.Udap = true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "UDAP registration at identity provider {Name} failed", provider.Name);
                return Fail(returnPath, Unavailable(provider));
            }
        }

        Write(PendingKey, pending);
        HttpContext.Session.Remove(SignInKey);
        HttpContext.Session.Remove(ErrorKey);

        var url = new RequestUrl(discovery.AuthorizeEndpoint!).CreateAuthorizeUrl(
            clientId: pending.ClientId,
            responseType: OidcConstants.ResponseTypes.Code,
            scope: ScopeFor(provider),
            redirectUri: pending.RedirectUri,
            state: pending.State,
            nonce: pending.Nonce,
            codeChallenge: Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(pending.CodeVerifier))),
            codeChallengeMethod: OidcConstants.CodeChallengeMethods.Sha256,
            // The user signs in each time. A session left at the identity service from an earlier sign-in, which
            // outlives the identity token by hours, is not picked up again.
            prompt: OidcConstants.PromptModes.Login);

        return Redirect(url);
    }

    [HttpGet("Callback")]
    public async Task<IActionResult> Callback(
        [FromQuery] string? code,
        [FromQuery] string? state,
        [FromQuery] string? error,
        [FromQuery(Name = "error_description")] string? errorDescription,
        CancellationToken token)
    {
        var pending = Read<PendingSignIn>(PendingKey);
        HttpContext.Session.Remove(PendingKey);

        if (pending == null || string.IsNullOrEmpty(state) || state != pending.State)
        {
            return Fail(pending?.ReturnPath ?? "/", "The identity provider's answer does not belong to a sign-in started in this browser session.");
        }

        var provider = _providers.FirstOrDefault(p => p.Name == pending.Name);

        if (provider == null)
        {
            return Fail(pending.ReturnPath, "That identity provider is no longer set up on this host.");
        }

        if (!string.IsNullOrEmpty(error))
        {
            return Fail(pending.ReturnPath, $"{provider.DisplayName} answered {error}{(string.IsNullOrEmpty(errorDescription) ? "" : $": {errorDescription}")}");
        }

        if (string.IsNullOrEmpty(code))
        {
            return Fail(pending.ReturnPath, $"{provider.DisplayName} sent no authorization code.");
        }

        var discovery = await DiscoverAsync(provider, token);

        if (discovery.IsError)
        {
            return Fail(pending.ReturnPath, $"Could not read {provider.Authority}'s OpenID Connect discovery document: {discovery.Error}");
        }

        TokenResponse response;

        if (pending.Udap)
        {
            Registrations.TryGetValue(RegistrationKey(provider, pending.RedirectUri), out var registration);

            // The client authenticates with an assertion signed by its certificate; there is no client secret.
            var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder.Create(
                    pending.ClientId,
                    registration?.TokenEndpoint ?? discovery.TokenEndpoint,
                    X5c(LoadClientCertificates()),
                    pending.RedirectUri,
                    code)
                .Build(_client.SigningAlgorithm);
            tokenRequest.CodeVerifier = pending.CodeVerifier;

            response = await _httpClient.ExchangeCodeForTokenResponse(tokenRequest, token);

            if (response.IsError && response.Error == OidcConstants.TokenErrors.InvalidClient)
            {
                // The identity service no longer knows this registration; the next sign-in registers again.
                Registrations.TryRemove(RegistrationKey(provider, pending.RedirectUri), out _);
            }
        }
        else
        {
            response = await _httpClient.RequestAuthorizationCodeTokenAsync(new AuthorizationCodeTokenRequest
            {
                Address = discovery.TokenEndpoint,
                ClientId = pending.ClientId,
                ClientSecret = string.IsNullOrEmpty(provider.ClientSecret) ? null : provider.ClientSecret,
                ClientCredentialStyle = ClientCredentialStyle.PostBody,
                Code = code,
                RedirectUri = pending.RedirectUri,
                CodeVerifier = pending.CodeVerifier
            }, token);
        }

        if (response.IsError || string.IsNullOrEmpty(response.IdentityToken))
        {
            _logger.LogWarning("Identity provider {Name} token request failed: {Error}", provider.Name, response.Error);
            return Fail(pending.ReturnPath, $"{provider.DisplayName}'s token endpoint answered {response.Error ?? "without an identity token"}{(string.IsNullOrEmpty(response.ErrorDescription) ? "" : $": {response.ErrorDescription}")}");
        }

        if (response.IdentityToken.Split('.').Length == 5)
        {
            // Five parts is an encrypted token (JWE). This host holds no key to decrypt one.
            _logger.LogWarning("Identity provider {Name} sent an encrypted identity token", provider.Name);
            return Fail(pending.ReturnPath, $"{provider.DisplayName} sent an encrypted identity token, which this app cannot read. Ask the identity provider to issue signed tokens without encryption.");
        }

        var jwks = await _httpClient.GetStringAsync(discovery.JwksUri, token);
        var validation = await new JsonWebTokenHandler().ValidateTokenAsync(response.IdentityToken, new TokenValidationParameters
        {
            ValidIssuer = discovery.Issuer,
            ValidAudience = pending.ClientId,
            IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(),
            ValidateLifetime = true
        });

        if (!validation.IsValid)
        {
            _logger.LogWarning(validation.Exception, "Identity provider {Name} identity token failed validation", provider.Name);
            return Fail(pending.ReturnPath, $"The identity token from {provider.DisplayName} failed validation: {validation.Exception?.Message}");
        }

        var jwt = (JsonWebToken)validation.SecurityToken;

        if (!jwt.TryGetPayloadValue<string>(OidcConstants.AuthorizeRequest.Nonce, out var nonce) || nonce != pending.Nonce)
        {
            return Fail(pending.ReturnPath, $"The identity token from {provider.DisplayName} does not carry this sign-in's nonce.");
        }

        Write(SignInKey, new IdentityProviderSignIn
        {
            Name = provider.Name,
            DisplayName = string.IsNullOrEmpty(provider.DisplayName) ? provider.Name : provider.DisplayName,
            Issuer = jwt.Issuer,
            ClientId = pending.ClientId,
            Subject = jwt.Subject,
            IdToken = response.IdentityToken,
            ExpiresAtUtc = jwt.ValidTo == DateTime.MinValue ? null : jwt.ValidTo,
            SignedInAtUtc = DateTime.UtcNow
        });
        HttpContext.RecordActivity(ActivityKinds.IdentityProvider, true, provider.Authority, provider.Name);

        return Redirect(pending.ReturnPath);
    }

    /// <summary>
    /// Registers this app at the identity service with UDAP Dynamic Client Registration: validates the service's
    /// signed UDAP metadata against the community's trust anchor, then posts a software statement signed with the
    /// host's client certificate.
    /// </summary>
    private async Task<UdapRegistration> RegisterAsync(
        IdentityProviderOptions provider, string redirectUri, CancellationToken token)
    {
        var key = RegistrationKey(provider, redirectUri);

        // Another host with the same certificate (a developer's machine, a test run) replaces this host's redirect
        // URI when it registers, so a registration is only trusted for a short while before it is repeated.
        if (Registrations.TryGetValue(key, out var known) &&
            known.RegisteredAtUtc > DateTime.UtcNow - RegistrationLifetime)
        {
            return known;
        }

        var result = new UdapRegistration();

        var problems = new List<string>();
        _udapClient.Problem += element => problems.Add(
            $"{element.Certificate.SubjectName.Name}: {element.Problems.Summarize(TrustChainValidator.DefaultProblemFlags)}");
        _udapClient.Untrusted += certificate => problems.Add($"Untrusted: {certificate.Subject}");
        _udapClient.TokenError += message => problems.Add(message);

        var anchor = await LoadAnchorAsync(provider, token);
        var certificates = LoadClientCertificates();
        var x5c = X5c(certificates);

        // The identity service is in this app's community, so the intermediates that came with the app's own
        // certificate usually issued the service's certificate too. Others are fetched from the certificate's AIA.
        var metadata = await _udapClient.ValidateResource(
            provider.Authority,
            new TrustAnchorMemoryStore
            {
                AnchorCertificates = new HashSet<Anchor>
                {
                    new(anchor) { Intermediates = x5c.Skip(1).Select(c => new Intermediate(c)).ToList() }
                }
            },
            provider.UdapCommunity,
            cancellationToken: token);

        if (_udapClient.UdapServerMetadata == null)
        {
            var reason = problems.Count > 0 ? string.Join("; ", problems) : metadata.Error;
            result.Error = $"{provider.Authority}'s UDAP metadata for {provider.UdapCommunity} is not trusted: {reason}";

            return result;
        }

        var endpoints = _udapClient.UdapServerMetadata;
        result.TokenEndpoint = endpoints.TokenEndpoint ?? string.Empty;

        var builder = UdapDcrBuilderForAuthorizationCode
            .Create(x5c)
            .WithAudience(endpoints.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName(_client.ClientName)
            .WithLogoUri(LogoUri)
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope(ScopeFor(provider))
            .WithResponseTypes(["code"])
            .WithRedirectUrls(RedirectUrisFor(provider, redirectUri));

        if (!string.IsNullOrEmpty(_client.SubjectAltName))
        {
            builder.WithIssuer(new Uri(_client.SubjectAltName));
        }

        // Where the identity service may send the browser after this app asked it to end the user's session
        // (OpenID Connect RP-Initiated Logout): one address beside each redirect URI.
        builder.Build()["post_logout_redirect_uris"] = RedirectUrisFor(provider, redirectUri)
            .Select(uri => uri[..uri.LastIndexOf('/')] + "/SignedOut")
            .ToList();

        var softwareStatement = builder.BuildSoftwareStatement(_client.SigningAlgorithm);

        var content = new StringContent(
            JsonSerializer.Serialize(new UdapRegisterRequest(softwareStatement, UdapConstants.UdapVersionsSupportedValue)),
            new MediaTypeHeaderValue("application/json"));
        var response = await _httpClient.PostAsync(endpoints.RegistrationEndpoint, content, token);
        var body = await response.Content.ReadAsStringAsync(token);

        string? clientId = null;

        try
        {
            using var document = JsonDocument.Parse(body);
            clientId = document.RootElement.TryGetProperty("client_id", out var id) ? id.GetString() : null;
        }
        catch (JsonException)
        {
            // Reported below with the response as it came.
        }

        if (!response.IsSuccessStatusCode || string.IsNullOrEmpty(clientId))
        {
            result.Error = $"{provider.Authority} refused the UDAP registration ({(int)response.StatusCode}): {body}";

            return result;
        }

        result.ClientId = clientId;
        result.RegisteredAtUtc = DateTime.UtcNow;
        Registrations[key] = result;
        _logger.LogInformation("Registered at identity provider {Name} in {Community} as {ClientId}",
            provider.Name, provider.UdapCommunity, clientId);

        return result;
    }

    /// <summary>
    /// An identity service that registers clients with UDAP answers them under Tiered OAuth's rules, which ask
    /// for the <c>udap</c> scope next to <c>openid</c>.
    /// </summary>
    private string ScopeFor(IdentityProviderOptions provider)
    {
        var scopes = provider.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();

        if (UsesUdap(provider) && !scopes.Contains(UdapConstants.StandardScopes.Udap))
        {
            scopes.Add(UdapConstants.StandardScopes.Udap);
        }

        return string.Join(' ', scopes);
    }

    /// <summary>
    /// A host is reached under more than one name (its own domain, the platform's address), and a registration
    /// replaces the one before it. Each registration therefore names every redirect URI this host has used.
    /// </summary>
    private static ICollection<string> RedirectUrisFor(IdentityProviderOptions provider, string redirectUri)
    {
        var used = RedirectUris.GetOrAdd($"{provider.Name}|{provider.UdapCommunity}", _ => new HashSet<string>(StringComparer.Ordinal));

        lock (used)
        {
            used.Add(redirectUri);
            return used.ToList();
        }
    }

    private static string RegistrationKey(IdentityProviderOptions provider, string redirectUri) =>
        $"{provider.Name}|{provider.UdapCommunity}|{redirectUri}";

    private X509Certificate2Collection LoadClientCertificates() => _certificates.Load();

    /// <summary>
    /// Issues the calling UdapEd host a client certificate of its own, as base64 PKCS#12. Answered only by a
    /// host that holds the issuing key.
    /// </summary>
    [HttpGet("ClientCertificate")]
    public async Task<IActionResult> ClientCertificate([FromQuery] string? host, CancellationToken token)
    {
        if (!IdentityProviderClientIssuer.IsHostId(host))
        {
            return BadRequest("host is 16 to 64 lowercase letters and digits.");
        }

        try
        {
            return Ok(Convert.ToBase64String(await _issuer.IssueAsync(host!, token)));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not issue an identity provider client certificate");

            return StatusCode(StatusCodes.Status503ServiceUnavailable, "This host does not issue client certificates.");
        }
    }

    /// <summary>The signing certificate first, then the certificates that issued it.</summary>
    private static List<X509Certificate2> X5c(X509Certificate2Collection certificates)
    {
        var signer = certificates.FirstOrDefault(c => c.HasPrivateKey)
                     ?? throw new InvalidOperationException("The identity provider client certificate has no private key.");

        return [signer, .. certificates.Where(c => !c.HasPrivateKey && c.Subject != c.Issuer)];
    }

    private async Task<X509Certificate2> LoadAnchorAsync(IdentityProviderOptions provider, CancellationToken token)
    {
        if (string.IsNullOrEmpty(provider.UdapAnchor))
        {
            throw new InvalidOperationException($"No trust anchor is set up for {provider.UdapCommunity}.");
        }

        var bytes = Uri.TryCreate(provider.UdapAnchor, UriKind.Absolute, out var uri) && uri.Scheme.StartsWith("http")
            ? await _httpClient.GetByteArrayAsync(uri, token)
            : await System.IO.File.ReadAllBytesAsync(provider.UdapAnchor, token);

        return X509Certificate2.CreateFromPem(bytes.ToPemFormat());
    }

    private async Task<DiscoveryDocumentResponse> DiscoverAsync(IdentityProviderOptions provider, CancellationToken token)
    {
        return await _httpClient.GetDiscoveryDocumentAsync(new DiscoveryDocumentRequest
        {
            Address = provider.Authority,
            Policy = { ValidateEndpoints = false }
        }, token);
    }

    private static string Unavailable(IdentityProviderOptions provider) =>
        $"{(string.IsNullOrEmpty(provider.DisplayName) ? provider.Name : provider.DisplayName)} is not available for sign-in right now.";

    private IActionResult Fail(string returnPath, string message)
    {
        HttpContext.Session.SetString(ErrorKey, message);
        HttpContext.RecordActivity(ActivityKinds.IdentityProvider, false);

        return Redirect(returnPath);
    }

    /// <summary>The address the browser used. Behind a proxy the request itself arrives as http.</summary>
    private string PublicOrigin()
    {
        var scheme = Request.Headers["X-Forwarded-Proto"].FirstOrDefault()?.Split(',')[0].Trim();

        return $"{(string.IsNullOrEmpty(scheme) ? Request.Scheme : scheme)}://{Request.Host}";
    }

    /// <summary>Only a path on this host is followed after sign-in.</summary>
    private static string LocalPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/' || path.StartsWith("//") || path.StartsWith("/\\"))
        {
            return "/";
        }

        return path;
    }

    private T? Read<T>(string key) where T : class
    {
        var json = HttpContext.Session.GetString(key);

        return json == null ? null : JsonSerializer.Deserialize<T>(json);
    }

    private void Write<T>(string key, T value) => HttpContext.Session.SetString(key, JsonSerializer.Serialize(value));

    private sealed class PendingSignIn
    {
        public string Name { get; set; } = string.Empty;
        public string State { get; set; } = string.Empty;
        public string Nonce { get; set; } = string.Empty;
        public string CodeVerifier { get; set; } = string.Empty;
        public string ReturnPath { get; set; } = "/";
        public string RedirectUri { get; set; } = string.Empty;
        public string ClientId { get; set; } = string.Empty;
        public bool Udap { get; set; }
    }

    private sealed class PendingSignOut
    {
        public string State { get; set; } = string.Empty;
        public string ReturnPath { get; set; } = "/";
    }

    private sealed class UdapRegistration
    {
        public string ClientId { get; set; } = string.Empty;
        public string TokenEndpoint { get; set; } = string.Empty;
        public DateTime? RegisteredAtUtc { get; set; }
        public string? Error { get; set; }
    }
}
