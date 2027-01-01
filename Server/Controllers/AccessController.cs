#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel.Client;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Client.Messages;
using Udap.Common.Certificates;
using Udap.Common.Models;
using Udap.Model.Access;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Util.Extensions;
using UdapEd.Server.Extensions;
using UdapEd.Server.Services.Outbound;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Mappers;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Server.Controllers;

[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class AccessController : Controller
{
    private readonly HttpClient _httpClient;
    private readonly IUdapClient _udapClient;
    private readonly ILogger<RegisterController> _logger;
    private readonly PublicAddressGuard _outbound;

    public AccessController(
        HttpClient httpClient,
        IUdapClient udapClient,
        IHttpContextAccessor httpContextAccessor,
        PublicAddressGuard outbound,
        ILogger<RegisterController> logger)
    {
        _httpClient = httpClient;
        _udapClient = udapClient;
        _outbound = outbound;
        _logger = logger;
    }

    [HttpGet("{authorizeQuery}")]
    public async Task<IActionResult> GetAuthorizationCode(
        string authorizeQuery,
        [FromQuery] AuthorizeHttpMethod method,
        CancellationToken token)
    {
        // Cookies are carried by hand between the hops of the redirect chain, so the handler keeps none.
        var httpClient = new HttpClient(_outbound.Pipeline(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }));
        var authorizeUrl = Base64UrlEncoder.Decode(authorizeQuery);

        var response = await httpClient
            .AuthorizeAsync(authorizeUrl, method, token);

        var cookies = response.Headers.SingleOrDefault(header => header.Key == "Set-Cookie").Value;

        try
        {
            if (!response.IsSuccessStatusCode &&
                response.StatusCode != HttpStatusCode.Found &&
                response.StatusCode != HttpStatusCode.SeeOther)
            {
                var message = await response.Content.ReadAsStringAsync(token);
                _logger.LogWarning(message);

                return Ok(new AccessCodeRequestResult
                {
                    Message = $"{response.StatusCode}:: {message}",
                    IsError = true
                });
            }

            var result = new AccessCodeRequestResult
            {
                RedirectUrl = response.Headers.Location?.AbsoluteUri,
                Cookies = cookies
            };

            if (Uri.TryCreate(authorizeUrl, UriKind.Absolute, out var requestUrl) &&
                (requestUrl.Scheme == Uri.UriSchemeHttps || requestUrl.Scheme == Uri.UriSchemeHttp))
            {
                try
                {
                    result.Hops = await AuthorizeRedirectChain.FollowAsync(
                        httpClient, requestUrl, method == AuthorizeHttpMethod.Post ? "POST" : "GET", response, token);
                }
                catch (HttpRequestException ex)
                {
                    // The first redirect is still worth showing when a later hop cannot be reached.
                    _logger.LogWarning(ex, "Could not follow the authorization endpoint's redirects");
                }
            }

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            return Problem(ex.Message);
        }
    }

    [HttpPost("BuildRequestToken/authorization_code")]
    public Task<IActionResult> RequestAccessTokenAuthCode(
        [FromBody] AuthorizationCodeTokenRequestModel tokenRequestModel,
        [FromQuery] string alg)
    {
        var clientCertWithKey = HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null)
        {
            return Task.FromResult<IActionResult>(BadRequest("Cannot find a certificate.  Reload the certificate."));
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

        var x5cCerts = HttpContext.Session.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        var tokenRequestBuilder = AccessTokenRequestForAuthorizationCodeBuilder.Create(
            tokenRequestModel.ClientId,
            tokenRequestModel.TokenEndpointUrl,
            x5cCerts,
            tokenRequestModel.RedirectUrl,
            tokenRequestModel.Code);

        var tokenRequest = tokenRequestBuilder.Build(alg);

        if (tokenRequestModel.CodeVerifier != null)
        {
            tokenRequest.CodeVerifier = tokenRequestModel.CodeVerifier;
        }

        var tokenRequestModel2 = tokenRequest.ToModel();

        if (tokenRequestModel.EnableDPoP)
        {
            tokenRequestModel2.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                clientCert,
                alg,
                "POST",
                tokenRequestModel.TokenEndpointUrl!);

            tokenRequestModel2.DPoPJkt = DPoPProofTokenGenerator.ComputeJwkThumbprint(clientCert);

            HttpContext.Session.SetString(UdapEdConstants.DPOP_ENABLED, "true");
            HttpContext.Session.SetString(UdapEdConstants.DPOP_SIGNING_ALG, alg);
        }
        else
        {
            HttpContext.Session.Remove(UdapEdConstants.DPOP_ENABLED);
            HttpContext.Session.Remove(UdapEdConstants.DPOP_SIGNING_ALG);
        }

        return Task.FromResult<IActionResult>(Ok(tokenRequestModel2));
    }

    [HttpPost("BuildRequestToken/client_credentials")]
    public Task<IActionResult> RequestAccessTokenClientCredentials(
        [FromBody] ClientCredentialsTokenRequestModel tokenRequestModel,
        [FromQuery] string alg)
    {
        var clientCertWithKey = HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null)
        {
            return Task.FromResult<IActionResult>(BadRequest("Cannot find a certificate.  Reload the certificate."));
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

        var x5cCerts = HttpContext.Session.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        var tokenRequestBuilder = AccessTokenRequestForClientCredentialsBuilder.Create(
            tokenRequestModel.ClientId,
            tokenRequestModel.TokenEndpointUrl,
            x5cCerts);

        if (tokenRequestModel.Extensions != null)
        {
            foreach (var extension in tokenRequestModel.Extensions)
            {
                tokenRequestBuilder.WithExtension(extension.Key, extension.Value);
            }
        }

        if (tokenRequestModel.Scope != null)
        {
            tokenRequestBuilder.WithScope(tokenRequestModel.Scope);
        }

        var tokenRequest = tokenRequestBuilder.Build(alg);

        var tokenRequestModel2 = tokenRequest.ToModel();

        if (tokenRequestModel.EnableDPoP)
        {
            tokenRequestModel2.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                clientCert,
                alg,
                "POST",
                tokenRequestModel.TokenEndpointUrl!);

            tokenRequestModel2.DPoPJkt = DPoPProofTokenGenerator.ComputeJwkThumbprint(clientCert);

            HttpContext.Session.SetString(UdapEdConstants.DPOP_ENABLED, "true");
            HttpContext.Session.SetString(UdapEdConstants.DPOP_SIGNING_ALG, alg);
        }
        else
        {
            HttpContext.Session.Remove(UdapEdConstants.DPOP_ENABLED);
            HttpContext.Session.Remove(UdapEdConstants.DPOP_SIGNING_ALG);
        }

        return Task.FromResult<IActionResult>(Ok(tokenRequestModel2));
    }

    [HttpPost("RequestToken/client_credentials")]
    public async Task<IActionResult> RequestAccessTokenForClientCredentials([FromBody] UdapClientCredentialsTokenRequestModel request)
    {
        var tokenRequest = request.ToUdapClientCredentialsTokenRequest();

        // Regenerate a fresh DPoP proof with current iat/jti if DPoP is enabled
        var dpopEnabled = HttpContext.Session.GetString(UdapEdConstants.DPOP_ENABLED);
        if (dpopEnabled == "true" && !string.IsNullOrEmpty(request.DPoPProofToken))
        {
            var clientCertWithKey = HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);
            var signingAlg = HttpContext.Session.GetString(UdapEdConstants.DPOP_SIGNING_ALG);

            if (clientCertWithKey != null && signingAlg != null)
            {
                var certBytes = Convert.FromBase64String(clientCertWithKey);
                var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

                tokenRequest.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                    clientCert,
                    signingAlg,
                    "POST",
                    tokenRequest.Address!);
            }
        }

        var tokenResponse = await _httpClient.UdapRequestClientCredentialsTokenAsync(tokenRequest);
        HttpContext.RecordActivity(ActivityKinds.Token, !tokenResponse.IsError, tokenRequest.Address, "client_credentials");

        var tokenResponseModel = new TokenResponseModel
        {
            Raw = tokenResponse.Json.AsJson(),
            IsError = tokenResponse.IsError,
            Error = tokenResponse.Error,
            ErrorDescription = tokenResponse.ErrorDescription,
            AccessToken = tokenResponse.AccessToken,
            IdentityToken = tokenResponse.IdentityToken,
            RefreshToken = tokenResponse.RefreshToken,
            ExpiresAt = DateTime.UtcNow.AddSeconds(tokenResponse.ExpiresIn),
            Scope = tokenResponse.Raw,
            TokenType = tokenResponse.TokenType,
            Headers = tokenResponse.HttpResponse == null ? null : JsonSerializer.Serialize(
                tokenResponse.HttpResponse.Headers,
                new JsonSerializerOptions{WriteIndented = true})
        };

        if (tokenResponseModel.AccessToken != null)
        {
            HttpContext.Session.SetString(UdapEdConstants.TOKEN, tokenResponseModel.AccessToken);
        }

        return Ok(tokenResponseModel);
    }

    [HttpPost("RequestToken/authorization_code")]
    public async Task<IActionResult> RequestAccessTokenForAuthorizationCode([FromBody] UdapAuthorizationCodeTokenRequestModel request)
    {
        var tokenRequest = request.ToUdapAuthorizationCodeTokenRequest();

        // Regenerate a fresh DPoP proof with current iat/jti if DPoP is enabled
        var dpopEnabled = HttpContext.Session.GetString(UdapEdConstants.DPOP_ENABLED);
        if (dpopEnabled == "true" && !string.IsNullOrEmpty(request.DPoPProofToken))
        {
            var clientCertWithKey = HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);
            var signingAlg = HttpContext.Session.GetString(UdapEdConstants.DPOP_SIGNING_ALG);

            if (clientCertWithKey != null && signingAlg != null)
            {
                var certBytes = Convert.FromBase64String(clientCertWithKey);
                var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

                tokenRequest.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                    clientCert,
                    signingAlg,
                    "POST",
                    tokenRequest.Address!);
            }
        }

        var tokenResponse = await _httpClient.ExchangeCodeForTokenResponse(tokenRequest);
        HttpContext.RecordActivity(ActivityKinds.Token, !tokenResponse.IsError, tokenRequest.Address, "authorization_code");

        var tokenResponseModel = new TokenResponseModel
        {
            Raw = tokenResponse.Json.AsJson(),
            IsError = tokenResponse.IsError,
            Error = tokenResponse.Error,
            ErrorDescription = tokenResponse.ErrorDescription,
            AccessToken = tokenResponse.AccessToken,
            IdentityToken = tokenResponse.IdentityToken,
            RefreshToken = tokenResponse.RefreshToken,
            ExpiresAt = DateTime.UtcNow.AddSeconds(tokenResponse.ExpiresIn),
            Scope = tokenResponse.Raw,
            TokenType = tokenResponse.TokenType,
            Headers = tokenResponse.HttpResponse == null ? null : JsonSerializer.Serialize(
                tokenResponse.HttpResponse.Headers,
                new JsonSerializerOptions{WriteIndented = true})
        };

        if (tokenResponseModel.AccessToken != null)
        {
            HttpContext.Session.SetString(UdapEdConstants.TOKEN, tokenResponseModel.AccessToken);
        }

        return Ok(tokenResponseModel);
    }

    /// <summary>
    /// Builds a Pushed Authorization Request (RFC 9126). The client authenticates as it does at the token
    /// endpoint, and the Authorization Extension Objects ride in that client assertion.
    /// </summary>
    [HttpPost("BuildPushedAuthorizationRequest")]
    public IActionResult BuildPushedAuthorizationRequest(
        [FromBody] PushedAuthorizationBuildModel model,
        [FromQuery] string alg)
    {
        var clientCertWithKey = HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null)
        {
            return BadRequest("Cannot find a certificate.  Reload the certificate.");
        }

        if (string.IsNullOrEmpty(model.Endpoint))
        {
            return BadRequest("Missing pushed authorization request endpoint.");
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

        var x5cCerts = HttpContext.Session.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        PushedAuthorizationRequestModel? request;

        try
        {
            request = PushedAuthorizationWire.Build(model, x5cCerts, alg);
        }
        catch (JsonException ex)
        {
            return BadRequest($"An Authorization Extension Object is not valid JSON: {ex.Message}");
        }

        return request == null ? BadRequest("Could not sign the client assertion.") : Ok(request);
    }

    /// <summary>
    /// Sends the request through the Udap client, which only posts to the PAR endpoint in the server's
    /// signed metadata. The metadata is validated again here against the session's trust anchor.
    /// </summary>
    [HttpPost("PushAuthorizationRequest")]
    public async Task<IActionResult> PushAuthorizationRequest(
        [FromBody] PushedAuthorizationRequestModel request,
        [FromQuery] string? metadataUrl,
        [FromQuery] string? community,
        CancellationToken token)
    {
        var anchorString = HttpContext.Session.GetString(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE);

        if (anchorString == null)
        {
            return Ok(new PushedAuthorizationResult
            {
                ReceivedAtUtc = DateTime.UtcNow,
                Failure = "Not sent: no trust anchor is loaded, so the server's metadata cannot be validated."
            });
        }

        var anchorCert = X509Certificate2.CreateFromPem(Convert.FromBase64String(anchorString).ToPemFormat());
        var trustAnchorStore = new TrustAnchorMemoryStore
        {
            AnchorCertificates = new HashSet<Anchor> { new Anchor(anchorCert) }
        };

        return Ok(await PushedAuthorizationWire.ValidateAndSendAsync(
            _udapClient,
            trustAnchorStore,
            string.IsNullOrEmpty(metadataUrl) ? HttpContext.Session.GetString(UdapEdConstants.BASE_URL) : metadataUrl,
            string.IsNullOrEmpty(community) ? null : community,
            request,
            token));
    }

    /// <summary>
    /// Where the browser goes to end the user's login session at the data holder (OpenID Connect RP-Initiated
    /// Logout). The identity token is not validated: its <c>iss</c> only says whose discovery document to read,
    /// and the token goes along as a hint for that server to judge.
    /// </summary>
    [HttpPost("DataHolderSignOutUrl")]
    public async Task<IActionResult> DataHolderSignOutUrl(
        [FromBody] DataHolderSignOutRequest request,
        CancellationToken token)
    {
        var issuer = DataHolderSession.ReadIssuer(request.IdentityToken);

        if (issuer == null)
        {
            return Ok(new DataHolderSignOutResult
            {
                Error = "The identity token has no iss claim, so there is no server to ask."
            });
        }

        if (!DataHolderSession.IsWebAddress(issuer))
        {
            return Ok(new DataHolderSignOutResult
            {
                Error = $"The identity token's iss, {issuer}, is not a web address."
            });
        }

        if (!Uri.TryCreate(request.PostLogoutRedirectUri, UriKind.Absolute, out _))
        {
            return Ok(new DataHolderSignOutResult { Error = "There is no address for the server to send the browser back to." });
        }

        var discovery = await _httpClient.GetDiscoveryDocumentAsync(new DiscoveryDocumentRequest
        {
            Address = issuer,
            Policy = { ValidateEndpoints = false }
        }, token);

        if (discovery.IsError)
        {
            _logger.LogInformation("Data holder {Issuer} discovery failed: {Error}", issuer, discovery.Error);

            return Ok(new DataHolderSignOutResult
            {
                Error = $"Could not read {issuer}'s OpenID Connect discovery document: {discovery.Error}"
            });
        }

        if (!DataHolderSession.IsWebAddress(discovery.EndSessionEndpoint))
        {
            return Ok(new DataHolderSignOutResult
            {
                Error = $"{issuer} has no end_session_endpoint in its OpenID Connect discovery document, so it cannot be asked to end your session."
            });
        }

        return Ok(new DataHolderSignOutResult
        {
            Url = DataHolderSession.BuildUrl(discovery.EndSessionEndpoint!, request.IdentityToken!, request.PostLogoutRedirectUri!)
        });
    }

    [HttpDelete]
    public async Task DeleteAccessToken()
    {
        HttpContext.Session.Remove(UdapEdConstants.TOKEN);

        await Task.FromResult(NoContent());
    }
}
