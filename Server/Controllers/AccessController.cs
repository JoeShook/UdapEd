#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using Udap.Client.Extensions;
using Udap.Client.Messages;
using Udap.Model.Access;
using Udap.Model.UdapAuthenticationExtensions;
using UdapEd.Server.Extensions;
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
    private readonly ILogger<RegisterController> _logger;

    public AccessController(
        HttpClient httpClient,
        IHttpContextAccessor httpContextAccessor,
        ILogger<RegisterController> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    [HttpGet("{authorizeQuery}")]
    public async Task<IActionResult> GetAuthorizationCode(
        string authorizeQuery,
        [FromQuery] AuthorizeHttpMethod method,
        CancellationToken token)
    {
        var httpClient = new HttpClient(OutboundTls.Pipeline(new HttpClientHandler() { AllowAutoRedirect = false }));

        var response = await httpClient
            .AuthorizeAsync(Base64UrlEncoder.Decode(authorizeQuery), method, token);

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
            Headers = JsonSerializer.Serialize(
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
            Headers = JsonSerializer.Serialize(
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

        // The Authentication Token is the one a client sends to the token endpoint; only its aud differs.
        var assertionBuilder = AccessTokenRequestForClientCredentialsBuilder.Create(
            model.ClientId,
            string.IsNullOrEmpty(model.Audience) ? model.Endpoint : model.Audience,
            x5cCerts);

        try
        {
            foreach (var extension in PushedAuthorizationWire.ParseExtensions(model.Extensions))
            {
                assertionBuilder.WithExtension(extension.Key, (object)extension.Value);
            }
        }
        catch (JsonException ex)
        {
            return BadRequest($"An Authorization Extension Object is not valid JSON: {ex.Message}");
        }

        var clientAssertion = assertionBuilder.Build(alg).ClientAssertion?.Value;

        if (string.IsNullOrEmpty(clientAssertion))
        {
            return BadRequest("Could not sign the client assertion.");
        }

        return Ok(PushedAuthorizationWire.Assemble(model, clientAssertion));
    }

    [HttpPost("PushAuthorizationRequest")]
    public async Task<IActionResult> PushAuthorizationRequest(
        [FromBody] PushedAuthorizationRequestModel request,
        CancellationToken token)
    {
        using var httpClient = new HttpClient(OutboundTls.Pipeline(new HttpClientHandler { AllowAutoRedirect = false }));

        return Ok(await PushedAuthorizationWire.SendAsync(httpClient, request, token));
    }

    [HttpDelete]
    public async Task DeleteAccessToken()
    {
        HttpContext.Session.Remove(UdapEdConstants.TOKEN);

        await Task.FromResult(NoContent());
    }
}
