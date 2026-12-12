#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Immutable;
using System.IdentityModel.Tokens.Jwt;

using System.Text;

using Duende.IdentityModel;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;
using Microsoft.JSInterop;
using Udap.Client.Messages;
using Udap.Common.Extensions;
using Udap.Model;
using UdapEd.Shared.Components;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;


namespace UdapEd.Shared.Pages;

public partial class UdapBusinessToBusiness
{
    [CascadingParameter]
    public CascadingAppState AppState { get; set; } = null!;

    private ClientRegistration? ClientSelectedInUi { get; set; }
    public string ScopeOverride { get; set; } = String.Empty;

    private ErrorBoundary? ErrorBoundary { get; set; }

    // Expansion panel state
    private bool _step2Expanded;
    private bool _step3Expanded;
    private bool _step4Expanded;
    private bool _step5Expanded;
    private bool _step6Expanded;
    private bool _stepTokenExpanded;

    private string _stepTokenLabel => AppState.Oauth2Flow == Oauth2FlowEnum.client_credentials ? "4" : Step(7).ToString();


    [Inject] IExternalWebAuthenticator? ExternalWebAuthenticator { get; set; }


    [Inject] IAccessService AccessService { get; set; } = null!;
    [Inject] IInfrastructure Infrastructure { get; set; } = null!;
    [Inject] NavigationManager NavManager { get; set; } = null!;

    [Inject] private IJSRuntime JsRuntime { get; set; } = null!;

    [Inject] IMainPageService? MainPageService { get; set; } = null!;

    private string AuthCodeRequestLink { get; set; } = string.Empty;

    private AuthorizeHttpMethod AuthorizeMethod { get; set; } = AuthorizeHttpMethod.Get;

    private string AuthorizeVerb => AuthorizeMethod.ToString().ToUpperInvariant();

    private bool _enableDPoP;
    public bool EnableDPoP
    {
        get => _enableDPoP;
        set => _enableDPoP = value;
    }

    private bool _enablePkce;
    public bool EnablePkce
    {
        get => _enablePkce;
        set
        {
            AppState.Pkce.EnablePkce = value;
            _enablePkce = value;

            if (!value)
            {
                AppState.Pkce.CodeChallenge = null;
                AppState.Pkce.CodeVerifier = null;
            }
        }
    }
    
    private string? _signingAlgorithm;

    public string SigningAlgorithm
    {
        get
        {
            if (_signingAlgorithm == null && AppState.UdapClientCertificateInfo?.PublicKeyAlgorithm == "RS")
            {
                _signingAlgorithm = UdapConstants.SupportedAlgorithm.RS256;
            }
            if (_signingAlgorithm == null && AppState.UdapClientCertificateInfo?.PublicKeyAlgorithm == "ES")
            {
                _signingAlgorithm = UdapConstants.SupportedAlgorithm.ES256;
            }

            return _signingAlgorithm ?? "Unknown";
        }
        set
        {
            _signingAlgorithm = value;
        }
    }

    private string LoginRedirectLinkText { get; set; } = "Login Redirect";
    
    private string? TokenRequest1 { get; set; }
    private string? TokenRequest2 { get; set; }
    private string? TokenRequest3 { get; set; }
    private string? TokenRequestScope { get; set; }
    private string? TokenRequest4 { get; set; }
    private string? TokenRequestDPoPHeader { get; set; }
    private string? TokenRequestDPoP { get; set; }
    
    private AuthorizationCodeRequest? _authorizationCodeRequest;
    private AuthorizationCodeRequest? AuthorizationCodeRequest {
        get
        {
            if (_authorizationCodeRequest == null)
            {
                _authorizationCodeRequest = AppState.AuthorizationCodeRequest;
            }
            return _authorizationCodeRequest;
        }
        set
        {
            _authorizationCodeRequest = value;
            AppState.SetProperty(this, nameof(AppState.AuthorizationCodeRequest), value);
        }
    }

    private string? _accessToken;

    private string? AccessToken
    {
        get { return _accessToken ??= AppState.AccessTokens?.Raw; }
        set => _accessToken = value;
    }

    private void Reset()
    {
        _signingAlgorithm = null;
        ClientSelectedInUi = AppState.ClientRegistrations?.SelectedRegistration;
        ScopeOverride = AppState.ClientRegistrations?.SelectedRegistration?.Scope ?? string.Empty;
        StateHasChanged();
    }

    /// <summary>
    /// Method invoked when the component is ready to start, having received its
    /// initial parameters from its parent in the render tree.
    /// Override this method if you will perform an asynchronous operation and
    /// want the component to refresh when that operation is completed.
    /// </summary>
    /// <returns>A <see cref="T:System.Threading.Tasks.Task" /> representing any asynchronous operation.</returns>
    protected override async Task OnInitializedAsync()
    {
        await ResetSoftwareStatement();
        await base.OnInitializedAsync();
    }

    protected override void OnParametersSet()
    {
        ErrorBoundary?.Recover();
        ClientSelectedInUi = AppState.ClientRegistrations?.SelectedRegistration;
        ScopeOverride = ClientSelectedInUi?.Scope ?? string.Empty;
    }

    /// <summary>
    /// GET /authorize?
    ///     response_type=code&
    ///     state=client_random_state&
    ///     client_id=clientIDforResourceHolder&
    ///     scope= resource_scope1+resource_scope2&
    ///     redirect_uri=https://client.example.net/clientredirect HTTP/1.1
    /// Host: resourceholder.example.com
    /// </summary>
    /// <exception cref="NotImplementedException"></exception>
    private async Task BuildAuthCodeRequest()
    {
        AccessToken = string.Empty;
        await AppState.SetPropertyAsync(this, nameof(AppState.AccessTokens), null, true, false);
        await ResetPar();
        AuthorizationCodeRequest = new AuthorizationCodeRequest
        {
            RedirectUri = "Loading..."
        };

        await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeRequest), AuthorizationCodeRequest, true, false);
        await Task.Delay(250);

        AuthorizationCodeRequest = new AuthorizationCodeRequest
        {
            ResponseType = "response_type=code",
            State = $"state={CryptoRandom.CreateUniqueId()}",
            ClientId = $"client_id={AppState.ClientRegistrations?.SelectedRegistration?.ClientId}",
            Scope = $"scope={AppState.ClientRegistrations?.SelectedRegistration?.Scope?.Replace("udap", "").Replace("  ", " ")}",
            RedirectUri = $"redirect_uri={NavManager.Uri.RemoveQueryParameters().ToPlatformScheme()}",
            Aud = $"aud={AppState.BaseUrl}"
        };

        var (codeChallenge, codeVerifier) = Smart.Pkce.Generate();

        if (EnablePkce)
        {
            AppState.Pkce.CodeChallenge = $"{OidcConstants.AuthorizeRequest.CodeChallenge}={codeChallenge}";
            AppState.Pkce.CodeChallengeMethod = $"{OidcConstants.AuthorizeRequest.CodeChallengeMethod}={OidcConstants.CodeChallengeMethods.Sha256}";
            AppState.Pkce.CodeVerifier = codeVerifier;
        }

        AppState.Pkce.EnablePkce = EnablePkce;
        await AppState.SetPropertyAsync(this, nameof(AppState.Pkce), AppState.Pkce, true, false);
        await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeRequest), AuthorizationCodeRequest, true, false);

        BuildAuthorizeLink();
    }
    
    private void BuildAuthorizeLink()
    {
        var sb = new StringBuilder();
        sb.Append(@AppState.MetadataVerificationModel?.UdapServerMetaData?.AuthorizationEndpoint);
        if (@AppState.AuthorizationCodeRequest != null)
        {
            sb.Append('?').Append(@AppState.AuthorizationCodeRequest.ResponseType);
            sb.Append('&').Append(@AppState.AuthorizationCodeRequest.State);
            sb.Append('&').Append(@AppState.AuthorizationCodeRequest.ClientId);
            sb.Append('&').Append(@AppState.AuthorizationCodeRequest.Scope);
            sb.Append('&').Append(@AppState.AuthorizationCodeRequest.RedirectUri);
            sb.Append('&').Append(@AppState.AuthorizationCodeRequest.Aud);
            if (EnablePkce)
            {
                sb.Append('&').Append(AppState.Pkce.CodeChallenge);
                sb.Append('&').Append(AppState.Pkce.CodeChallengeMethod);
            }
        }

        // With PAR the browser carries only client_id and the request_uri; the full link is kept to show what it replaces.
        _classicAuthorizeLink = sb.ToString();
        AuthCodeRequestLink = UsePar ? ParAuthorizeLink() : _classicAuthorizeLink;
        StateHasChanged();
    }

    private async Task GetAccessCode()
    {
        LoginRedirectLinkText = "Loading...";
        await AppState.SetPropertyAsync(this, nameof(AppState.AccessCodeRequestResult), null);

        //UI has been changing properties so save it but don't rebind
        await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeRequest), AuthorizationCodeRequest, true, false);
        var url = new RequestUrl(AppState.MetadataVerificationModel?.UdapServerMetaData?.AuthorizationEndpoint!);

        if (UsePar && Par.Result is not { IsError: false })
        {
            AppState.SetProperty(this, nameof(AppState.AccessCodeRequestResult), new AccessCodeRequestResult
            {
                IsError = true,
                Message = "Push the authorization request first: there is no request_uri to send yet."
            });
            LoginRedirectLinkText = "Login Redirect";
            return;
        }

        var accessCodeRequestUrl = UsePar
            ? url.AppendParams(
                AppState.AuthorizationCodeRequest?.ClientId,
                $"{PushedAuthorizationWire.RequestUriParameter}={Par.Result?.RequestUri}")
            : url.AppendParams(
                AppState.AuthorizationCodeRequest?.ClientId,
                AppState.AuthorizationCodeRequest?.ResponseType,
                AppState.AuthorizationCodeRequest?.State,
                AppState.AuthorizationCodeRequest?.Scope,
                AppState.AuthorizationCodeRequest?.RedirectUri,
                AppState.AuthorizationCodeRequest?.Aud,
                AppState.Pkce?.CodeChallenge,
                AppState.Pkce?.CodeChallengeMethod);

        //
        // Builds an anchor href link the user clicks to initiate a user login page at the authorization server
        //
        var loginLink = await AccessService.Get(accessCodeRequestUrl, AuthorizeMethod);
        
        AppState.SetProperty(this, nameof(AppState.AccessCodeRequestResult), loginLink);
        LoginRedirectLinkText = "Login Redirect";
    }
    
    public string LoginCallback(bool reset = false)
    {
        if (reset)
        {
            return string.Empty;
        }

        var uri = NavManager.ToAbsoluteUri(NavManager.Uri);

        if (!string.IsNullOrEmpty(uri.Query))
        {
            var queryParams = QueryHelpers.ParseQuery(uri.Query);

            var loginCallbackResult = new LoginCallBackResult
            {
                Code = queryParams.GetValueOrDefault("code"),
                Scope = queryParams.GetValueOrDefault("scope"),
                State = queryParams.GetValueOrDefault("state"),
                SessionState = queryParams.GetValueOrDefault("session_state"),
                Issuer = queryParams.GetValueOrDefault("iss")
            };

            // Called from the markup, so this runs on every render. Save only when the URL holds a different callback
            // than app state: saving on every render made each later step slow. Comparing (rather than saving once)
            // also restores the code if loading the saved app state after the redirect overwrites it.
            if (AppState.LoginCallBackResult?.Code != loginCallbackResult.Code ||
                AppState.LoginCallBackResult?.State != loginCallbackResult.State)
            {
                AppState.SetProperty(this, nameof(AppState.LoginCallBackResult), loginCallbackResult, true, false);
            }
        }

        return uri.Query.Replace("&", "&\r\n");
    }

    private bool _callBackHandled = false;

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        var uri = NavManager.ToAbsoluteUri(NavManager.Uri);
        if (!_callBackHandled && !string.IsNullOrEmpty(uri.Query))
        {
            var queryParams = QueryHelpers.ParseQuery(uri.Query);
            if (!queryParams.GetValueOrDefault("code").ToString().IsNullOrEmpty())
            {
                _callBackHandled = true;
                _step2Expanded = false;
                _step3Expanded = false;
                _stepParExpanded = false;
                _step4Expanded = false;
                _step5Expanded = true;
                _step6Expanded = true;
                _stepTokenExpanded = true;
                StateHasChanged();
            }
        }

        EnablePkce = AppState.Pkce.EnablePkce;
        EnableDPoP = AppState.ClientRegistrations?.SelectedRegistration?.DPoPEnabled ?? false;
    }

    private async Task ResetSoftwareStatement()
    {
        TokenRequest1 = string.Empty;
            TokenRequest2 = string.Empty;
            TokenRequest3 = string.Empty;
            TokenRequest4 = string.Empty;
            _clientCredentialsJwtHeader = string.Empty;
            _authCodeJwtHeader = string.Empty;
            await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeRequest), null);
        
        LoginCallback(true);
        StateHasChanged();
    }

    private async Task BuildAccessTokenRequest ()
    {
        _certificateViewer?.Reset();
        await ResetSoftwareStatement();
        TokenRequest1 = "Loading ...";
        await Task.Delay(50);

        
        if (string.IsNullOrEmpty(AppState.ClientRegistrations?.SelectedRegistration?.ClientId))
        {
            TokenRequest1 = "Missing ClientId";
            return;
        }

        if (string.IsNullOrEmpty(AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint))
        {
            TokenRequest1 = "Missing TokenEndpoint";
            return;
        }

        if (ServerRequiresTefcaCertification())
        {
            await Infrastructure.ResolveAiaIntermediates();
        }

        if (AppState.Oauth2Flow == Oauth2FlowEnum.authorization_code)
        {

            var tokenRequestModel = new AuthorizationCodeTokenRequestModel
            {
                ClientId = AppState.ClientRegistrations?.SelectedRegistration?.ClientId,
                TokenEndpointUrl = AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint,
                EnableDPoP = EnableDPoP
            };

            tokenRequestModel.RedirectUrl = NavManager.Uri.RemoveQueryParameters();


            if (AppState.LoginCallBackResult?.Code != null)
            {
                tokenRequestModel.Code = AppState.LoginCallBackResult?.Code!;
            }

            tokenRequestModel.CodeVerifier = AppState.Pkce.CodeVerifier;

            var requestToken = await AccessService
                .BuildRequestAccessTokenForAuthCode(tokenRequestModel, _signingAlgorithm);

            await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeTokenRequest), requestToken);

            if (AppState.AuthorizationCodeTokenRequest == null)
            {
                TokenRequest1 = "Could not build an access token request";
                TokenRequest2 = string.Empty;
                TokenRequest3 = string.Empty;
                TokenRequest4 = string.Empty;

                return;
            }

            BuildAccessTokenRequestVisualForAuthorizationCode();
        }
        else  //client_credentials
        {
            var tokenRequestModel = new ClientCredentialsTokenRequestModel
            {
                ClientId = AppState.ClientRegistrations?.SelectedRegistration?.ClientId,
                TokenEndpointUrl = AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint,
                Scope = ScopeOverride.IsNullOrEmpty() ? TokenRequestScope?.Replace("scope=", "").TrimEnd('&').Trim() : ScopeOverride,
                EnableDPoP = EnableDPoP
            };

            var extensions = AppState.AuthorizationExtObjects.Where(a => a.Value.UseInAuth).ToList();

            if (extensions.Any())
            {
                tokenRequestModel.Extensions = PayloadSerializer.Deserialize(extensions.ToDictionary(
                    ext => ext.Key, 
                    ext => ext.Value.Json));
            }

            var requestToken = await AccessService
                .BuildRequestAccessTokenForClientCredentials(tokenRequestModel, _signingAlgorithm);

            await AppState.SetPropertyAsync(this, nameof(AppState.ClientCredentialsTokenRequest), requestToken);

            BuildAccessTokenRequestVisualForClientCredentials();
        }
    }

    private void BuildAccessTokenRequestVisualForClientCredentials()
    {
        _clientCredentialsJwtHeader = GetJwtHeader(AppState.ClientCredentialsTokenRequest?.ClientAssertion?.Value) ?? string.Empty;

        var tokenEndpoint = AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint;
        Uri.TryCreate(tokenEndpoint, UriKind.Absolute, out var tokenUri);

        var sb = new StringBuilder();
        sb.AppendLine($"POST {tokenEndpoint ?? "/token"} HTTP/1.1");
        sb.AppendLine("-- Headers --");
        sb.AppendLine($"Host: {tokenUri?.Authority ?? tokenEndpoint}");
        sb.AppendLine("Content-Type: application/x-www-form-urlencoded");
        TokenRequest1 = sb.ToString();

        if (EnableDPoP)
        {
            TokenRequestDPoPHeader = $"DPoP: {AppState.ClientCredentialsTokenRequest?.DPoPProofToken}";
            TokenRequestDPoP = $"dpop_jkt={AppState.ClientCredentialsTokenRequest?.DPoPJkt}&";
        }
        else
        {
            TokenRequestDPoPHeader = null;
            TokenRequestDPoP = null;
        }

        sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine("-- Body --");
        sb.AppendLine("grant_type=client_credentials&");
        sb.AppendLine($"client_assertion_type={OidcConstants.ClientAssertionTypes.JwtBearer}&");
        TokenRequest2 = sb.ToString();

        TokenRequest3 = $"client_assertion={AppState.ClientCredentialsTokenRequest?.ClientAssertion?.Value}&";
        TokenRequestScope = $"scope={(ScopeOverride.IsNullOrEmpty() ? AppState.ClientCredentialsTokenRequest?.Scope : ScopeOverride)}&";
        sb = new StringBuilder();
        sb.Append($"udap={UdapConstants.UdapVersionsSupportedValue}\r\n");
        TokenRequest4 = sb.ToString();
    }

    private void BuildAccessTokenRequestVisualForAuthorizationCode()
    {
        if (AppState.LoginCallBackResult == null)
        {
            return;
        }

        _authCodeJwtHeader = GetJwtHeader(AppState.AuthorizationCodeTokenRequest?.ClientAssertion?.Value) ?? string.Empty;

        var tokenEndpoint = AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint;
        Uri.TryCreate(tokenEndpoint, UriKind.Absolute, out var tokenUri);

        var sb = new StringBuilder();
        sb.AppendLine($"POST {tokenEndpoint ?? "/token"} HTTP/1.1");
        sb.AppendLine("-- Headers --");
        sb.AppendLine($"Host: {tokenUri?.Authority ?? tokenEndpoint}");
        sb.AppendLine("Content-Type: application/x-www-form-urlencoded");
        TokenRequest1 = sb.ToString();

        if (EnableDPoP)
        {
            TokenRequestDPoPHeader = $"DPoP: {AppState.AuthorizationCodeTokenRequest?.DPoPProofToken}";
            TokenRequestDPoP = $"dpop_jkt={AppState.AuthorizationCodeTokenRequest?.DPoPJkt}&";
        }
        else
        {
            TokenRequestDPoPHeader = null;
            TokenRequestDPoP = null;
        }

        sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine("-- Body --");
        sb.AppendLine("grant_type=authorization_code&");
        sb.AppendLine($"code={AppState.AuthorizationCodeTokenRequest?.Code}&");
        sb.AppendLine($"client_assertion_type={OidcConstants.ClientAssertionTypes.JwtBearer}&");
        TokenRequest2 = sb.ToString();

        TokenRequest3 =
            $"client_assertion={AppState.AuthorizationCodeTokenRequest?.ClientAssertion?.Value}&\r\n";

        sb = new StringBuilder();
        sb.AppendLine($"redirect_uri={NavManager.Uri.RemoveQueryParameters()}");
        if (AppState.Pkce.EnablePkce)
        {
            sb.AppendLine($"code_verifier={AppState.Pkce.CodeVerifier}");
        }
        sb.Append($"udap={UdapConstants.UdapVersionsSupportedValue}");

        TokenRequest4 = sb.ToString();

    }

    private async Task GetAccessToken()
    {
        try
        {
            AccessToken = "Loading ...";
            await Task.Delay(150);

            if (AppState.Oauth2Flow == Oauth2FlowEnum.authorization_code)
            {
                if (AppState.AuthorizationCodeTokenRequest == null)
                {
                    AccessToken = "Missing prerequisites.";
                    return;
                }

                var tokenResponse = await AccessService
                    .RequestAccessTokenForAuthorizationCode(
                        AppState.AuthorizationCodeTokenRequest);

                await AppState.SetPropertyAsync(this, nameof(AppState.AccessTokens), tokenResponse);
                await AppState.SetPropertyAsync(this, nameof(AppState.ClientMode), ClientSecureMode.UDAP);

                AccessToken = tokenResponse is { IsError: false } ? tokenResponse.Raw : null;
            }
            else //client_credentials
            {
                if (AppState.ClientCredentialsTokenRequest == null)
                {
                    AccessToken = "Missing prerequisites.";
                    return;
                }

                var tokenResponse = await AccessService
                    .RequestAccessTokenForClientCredentials(
                        AppState.ClientCredentialsTokenRequest);

                await AppState.SetPropertyAsync(this, nameof(AppState.AccessTokens), tokenResponse);
                await AppState.SetPropertyAsync(this, nameof(AppState.ClientMode), ClientSecureMode.UDAP);

                AccessToken = tokenResponse is { IsError: false } ? tokenResponse.Raw : null;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine(ex.Message);
            Console.WriteLine(ex);
        }
    }

    private async Task LaunchAuthorize()
    {
        BuildAuthorizeLink();

        if (string.IsNullOrWhiteSpace(AuthCodeRequestLink))
        {
            return;
        }

        await MarkParSent();

        if (OperatingSystem.IsAndroid() || OperatingSystem.IsIOS() || OperatingSystem.IsMacCatalyst() || OperatingSystem.IsWindows())
        {
            var result = await ExternalWebAuthenticator.AuthenticateAsync(AuthCodeRequestLink, NavManager.Uri.RemoveQueryParameters().ToPlatformScheme());

            var loginCallbackResult = new LoginCallBackResult
            {
                Code = result.Properties.GetValueOrDefault("code"),
                Scope = result.Properties.GetValueOrDefault("scope"),
                State = result.Properties.GetValueOrDefault("state"),
                SessionState = result.Properties.GetValueOrDefault("session_state"),
                Issuer = result.Properties.GetValueOrDefault("iss")
            };
            await AppState.SetPropertyAsync(this, nameof(AppState.LoginCallBackResult), loginCallbackResult, true, false);

            var sb = new StringBuilder();
            foreach (var resultProperty in result.Properties)
            {
                sb.AppendLine($"{resultProperty.Key}={resultProperty.Value}");
            }
            _webAuthenticorResponseProps = sb.ToString();

            MainPageService?.BringToFront();
        }
        else if (AuthorizeMethod == AuthorizeHttpMethod.Post)
        {
            await JsRuntime.InvokeVoidAsync("postToAuthorize", AuthCodeRequestLink);
        }
        else
        {
            await JsRuntime.InvokeVoidAsync("open", @AuthCodeRequestLink, "_self");
        }
    }

    public string DeviceLoginCallback(bool reset = false)
    {
        if (reset)
        {
            return string.Empty;
        }

        return _webAuthenticorResponseProps;
    }

    private string _webAuthenticorResponseProps = string.Empty;
    private CertificatePKIViewer _certificateViewer;
    private string _clientCredentialsJwtHeader = string.Empty;
    private string _authCodeJwtHeader = string.Empty;

    private async Task OnIntermediatesRemoved() => await BuildAccessTokenRequest();

    private async Task OnClientCredentialsIntermediateAdded(string? certBase64)
    {
        if (string.IsNullOrEmpty(certBase64)) return;
        await BuildAccessTokenRequest();
    }

    private async Task OnAuthCodeIntermediateAdded(string? certBase64)
    {
        if (string.IsNullOrEmpty(certBase64)) return;
        await BuildAccessTokenRequest();
    }

    private bool ServerRequiresTefcaCertification()
    {
        var required = AppState.MetadataVerificationModel?.UdapServerMetaData?.UdapCertificationsRequired;
        return required != null && required.Contains("https://rce.sequoiaproject.org/udap/profiles/basic-app-certification");
    }

    private string? GetJwtHeader(string? tokenString)
    {
        if (string.IsNullOrEmpty(tokenString))
        {
            return string.Empty;
        }

        var jwt = new JwtSecurityToken(tokenString);
        return JsonExtensions.FormatJson(Base64UrlEncoder.Decode(jwt.EncodedHeader));
    }

    private IDictionary<string, ClientRegistration?> FilterRegistrations()
    {
        return AppState.ClientRegistrations.FilterRegistrations(AppState);
    }
}

