#region (c) 2024 Joseph Shook. All rights reserved.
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
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Client.Messages;
using Udap.Common.Certificates;
using Udap.Common.Models;
using Udap.Model.Access;
using Udap.Util.Extensions;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Mappers;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;
using UdapEdAppMaui.Extensions;

namespace UdapEdAppMaui.Services;
internal class AccessService : IAccessService
{
    readonly HttpClient _httpClient;
    private readonly IUdapClient _udapClient;
    private readonly ILogger<AccessService> _logger;

    public AccessService(HttpClient httpClient, IUdapClient udapClient, ILogger<AccessService> logger)
    {
        _httpClient = httpClient;
        _udapClient = udapClient;
        _logger = logger;
    }

    public async Task<AccessCodeRequestResult?> Get(string authorizeQuery, AuthorizeHttpMethod method = AuthorizeHttpMethod.Get)
    {
        // Cookies are carried by hand between the hops of the redirect chain, so the handler keeps none.
        var handler = new HttpClientHandler() { AllowAutoRedirect = false, UseCookies = false };
        var httpClient = new HttpClient(handler);
#if ANDROID || IOS || MACCATALYST || WINDOWS
        var authorizeUrl = authorizeQuery;
#else
        var authorizeUrl = Base64UrlEncoder.Decode(authorizeQuery);
#endif
        var response = await httpClient.AuthorizeAsync(authorizeUrl, method, cancellationToken: default);
        var cookies = response.Headers.SingleOrDefault(header => header.Key == "Set-Cookie").Value;

        try
        {
            if (!response.IsSuccessStatusCode &&
                response.StatusCode != HttpStatusCode.Found &&
                response.StatusCode != HttpStatusCode.SeeOther)
            {
                var message = await response.Content.ReadAsStringAsync(default);
                _logger.LogWarning(message);

                return new AccessCodeRequestResult
                {
                    Message = $"{response.StatusCode}:: {message}",
                    IsError = true
                };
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
                        httpClient, requestUrl, method == AuthorizeHttpMethod.Post ? "POST" : "GET", response);
                }
                catch (HttpRequestException ex)
                {
                    // The first redirect is still worth showing when a later hop cannot be reached.
                    _logger.LogWarning(ex, "Could not follow the authorization endpoint's redirects");
                }
            }

            return result;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);

            return null;
        }
    }

    public async Task<UdapAuthorizationCodeTokenRequestModel?> BuildRequestAccessTokenForAuthCode(AuthorizationCodeTokenRequestModel tokenRequestModel, string signingAlgorithm)
    {
        var clientCertWithKey = await RetrieveFromChunks(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null)
        {
            _logger.LogWarning("Cannot find a certificate.  Reload the certificate.");
            return null;
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var flags = X509KeyStorageFlags.DefaultKeySet;
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            flags |= X509KeyStorageFlags.Exportable;
        }
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", flags);

        // The signing certificate, then the intermediates chosen for x5c, issuer path first.
        var x5cCerts = await X5cStore.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        var tokenRequestBuilder = AccessTokenRequestForAuthorizationCodeBuilder.Create(
            tokenRequestModel.ClientId,
            tokenRequestModel.TokenEndpointUrl,
            x5cCerts,
            tokenRequestModel.RedirectUrl?.ToPlatformScheme(),
            tokenRequestModel.Code);

        var tokenRequest = tokenRequestBuilder.Build(signingAlgorithm);

        if (tokenRequestModel.CodeVerifier != null)
        {
            tokenRequest.CodeVerifier = tokenRequestModel.CodeVerifier;
        }

        var tokenRequestModel2 = tokenRequest.ToModel();

        if (tokenRequestModel.EnableDPoP)
        {
            tokenRequestModel2.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                clientCert,
                signingAlgorithm,
                "POST",
                tokenRequestModel.TokenEndpointUrl!);

            tokenRequestModel2.DPoPJkt = DPoPProofTokenGenerator.ComputeJwkThumbprint(clientCert);

            await SecureStorage.Default.SetAsync(UdapEdConstants.DPOP_ENABLED, "true");
            await SecureStorage.Default.SetAsync(UdapEdConstants.DPOP_SIGNING_ALG, signingAlgorithm);
        }
        else
        {
            SecureStorage.Default.Remove(UdapEdConstants.DPOP_ENABLED);
            SecureStorage.Default.Remove(UdapEdConstants.DPOP_SIGNING_ALG);
        }

        return await Task.FromResult(tokenRequestModel2);
    }

    public async Task<UdapClientCredentialsTokenRequestModel?> BuildRequestAccessTokenForClientCredentials(ClientCredentialsTokenRequestModel tokenRequestModel,
        string signingAlgorithm)
    {
        var clientCertWithKey = await RetrieveFromChunks(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null)
        {
            _logger.LogWarning("Cannot find a certificate.  Reload the certificate.");
            return null;
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var flags = X509KeyStorageFlags.DefaultKeySet;
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            flags |= X509KeyStorageFlags.Exportable;
        }
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", flags);

        // The signing certificate, then the intermediates chosen for x5c, issuer path first.
        var x5cCerts = await X5cStore.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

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

        var tokenRequest = tokenRequestBuilder.Build(signingAlgorithm);

        var tokenRequestModel2 = tokenRequest.ToModel();

        if (tokenRequestModel.EnableDPoP)
        {
            tokenRequestModel2.DPoPProofToken = DPoPProofTokenGenerator.GenerateProofToken(
                clientCert,
                signingAlgorithm,
                "POST",
                tokenRequestModel.TokenEndpointUrl!);

            tokenRequestModel2.DPoPJkt = DPoPProofTokenGenerator.ComputeJwkThumbprint(clientCert);

            await SecureStorage.Default.SetAsync(UdapEdConstants.DPOP_ENABLED, "true");
            await SecureStorage.Default.SetAsync(UdapEdConstants.DPOP_SIGNING_ALG, signingAlgorithm);
        }
        else
        {
            SecureStorage.Default.Remove(UdapEdConstants.DPOP_ENABLED);
            SecureStorage.Default.Remove(UdapEdConstants.DPOP_SIGNING_ALG);
        }

        return await Task.FromResult(tokenRequestModel2);
    }

    public async Task<TokenResponseModel?> RequestAccessTokenForClientCredentials(UdapClientCredentialsTokenRequestModel request)
    {
        var tokenRequest = request.ToUdapClientCredentialsTokenRequest();

        // Regenerate a fresh DPoP proof with current iat/jti if DPoP is enabled
        var dpopEnabled = await SecureStorage.Default.GetAsync(UdapEdConstants.DPOP_ENABLED);
        if (dpopEnabled == "true" && !string.IsNullOrEmpty(request.DPoPProofToken))
        {
            var clientCertWithKey = await RetrieveFromChunks(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);
            var signingAlg = await SecureStorage.Default.GetAsync(UdapEdConstants.DPOP_SIGNING_ALG);

            if (clientCertWithKey != null && signingAlg != null)
            {
                var certBytes = Convert.FromBase64String(clientCertWithKey);
                var flags = X509KeyStorageFlags.DefaultKeySet;
                if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
                {
                    flags |= X509KeyStorageFlags.Exportable;
                }
                var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", flags);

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
            Headers = tokenResponse.HttpResponse?.Headers
                    .ToDictionary(h => h.Key, h => h.Value.ToArray())
                is { } dict
                ? JsonSerializer.Serialize(dict, new JsonSerializerOptions { WriteIndented = true })
                : null
        };

        if (tokenResponseModel.AccessToken != null)
        {
            await SecureStorage.Default.SetAsync(UdapEdConstants.TOKEN, tokenResponseModel.AccessToken);
        }

        return tokenResponseModel;
    }

    public async Task<TokenResponseModel?> RequestAccessTokenForAuthorizationCode(UdapAuthorizationCodeTokenRequestModel request)
    {
        var tokenRequest = request.ToUdapAuthorizationCodeTokenRequest();

        // Regenerate a fresh DPoP proof with current iat/jti if DPoP is enabled
        var dpopEnabled = await SecureStorage.Default.GetAsync(UdapEdConstants.DPOP_ENABLED);
        if (dpopEnabled == "true" && !string.IsNullOrEmpty(request.DPoPProofToken))
        {
            var clientCertWithKey = await RetrieveFromChunks(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);
            var signingAlg = await SecureStorage.Default.GetAsync(UdapEdConstants.DPOP_SIGNING_ALG);

            if (clientCertWithKey != null && signingAlg != null)
            {
                var certBytes = Convert.FromBase64String(clientCertWithKey);
                var flags = X509KeyStorageFlags.DefaultKeySet;
                if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
                {
                    flags |= X509KeyStorageFlags.Exportable;
                }
                var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", flags);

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
            Headers = tokenResponse.HttpResponse?.Headers
                    .ToDictionary(h => h.Key, h => h.Value.ToArray())
                is { } authCodeHeaders
                ? JsonSerializer.Serialize(authCodeHeaders, new JsonSerializerOptions { WriteIndented = true })
                : null
        };

        if (tokenResponseModel.AccessToken != null)
        {
            await SecureStorage.Default.SetAsync(UdapEdConstants.TOKEN, tokenResponseModel.AccessToken);
        }

        return tokenResponseModel;
    }

    public async Task<PushedAuthorizationRequestModel?> BuildPushedAuthorizationRequest(
        PushedAuthorizationBuildModel model,
        string signingAlgorithm)
    {
        var clientCertWithKey = await RetrieveFromChunks(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);

        if (clientCertWithKey == null || string.IsNullOrEmpty(model.Endpoint))
        {
            _logger.LogWarning("Cannot build a pushed authorization request without a certificate and a PAR endpoint.");
            return null;
        }

        var certBytes = Convert.FromBase64String(clientCertWithKey);
        var flags = X509KeyStorageFlags.DefaultKeySet;
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            flags |= X509KeyStorageFlags.Exportable;
        }
        var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", flags);

        var x5cCerts = await X5cStore.GetX5cCertificates(clientCert, UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        try
        {
            return PushedAuthorizationWire.Build(model, x5cCerts, signingAlgorithm);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "An Authorization Extension Object is not valid JSON.");
            return null;
        }
    }

    public async Task<PushedAuthorizationResult?> PushAuthorizationRequest(
        PushedAuthorizationRequestModel request,
        string? metadataUrl,
        string? community)
    {
        var anchorString = await SecureStorage.Default.GetAsync(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE);

        if (anchorString == null)
        {
            return new PushedAuthorizationResult
            {
                ReceivedAtUtc = DateTime.UtcNow,
                Failure = "Not sent: no trust anchor is loaded, so the server's metadata cannot be validated."
            };
        }

        var anchorCert = X509Certificate2.CreateFromPem(Convert.FromBase64String(anchorString).ToPemFormat());
        var trustAnchorStore = new TrustAnchorMemoryStore
        {
            AnchorCertificates = new HashSet<Anchor> { new Anchor(anchorCert) }
        };

        return await PushedAuthorizationWire.ValidateAndSendAsync(
            _udapClient,
            trustAnchorStore,
            string.IsNullOrEmpty(metadataUrl) ? await SecureStorage.Default.GetAsync(UdapEdConstants.BASE_URL) : metadataUrl,
            string.IsNullOrEmpty(community) ? null : community,
            request);
    }

    public Task<DataHolderSignOutResult> GetDataHolderSignOutUrl(string identityToken, string postLogoutRedirectUri)
    {
        return Task.FromResult(new DataHolderSignOutResult
        {
            Error = "Signing out at the data holder is not supported in this app. Use UdapEd in a browser."
        });
    }

    public Task<bool> DeleteAccessToken()
    {
        SecureStorage.Default.Remove(UdapEdConstants.TOKEN);
        return Task.FromResult(true);
    }

    private async Task<string?> RetrieveFromChunks(string baseKey)
    {
        string? totalChunksStr = await SecureStorage.Default.GetAsync($"{baseKey}_totalChunks");
        if (totalChunksStr == null)
        {
            return null;
        }

        int totalChunks = int.Parse(totalChunksStr);
        var data = new List<byte>();

        for (int i = 0; i < totalChunks; i++)
        {
            string chunkKey = $"{baseKey}_chunk_{i}";
            string? chunkBase64 = await SecureStorage.Default.GetAsync(chunkKey);
            if (chunkBase64 != null)
            {
                byte[] chunk = Convert.FromBase64String(chunkBase64);
                data.AddRange(chunk);
            }
        }

        return Convert.ToBase64String(data.ToArray());
    }

}
