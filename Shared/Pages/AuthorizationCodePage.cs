#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.IdentityModel.Tokens;
using Udap.Client.Messages;
using Udap.Common.Extensions;
using UdapEd.Shared.Components;
using Microsoft.AspNetCore.WebUtilities;
using UdapEd.Shared.Conformance;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Shared.Pages;

/// <summary>
/// What the pages that run the authorization code flow share: Pushed Authorization Requests (RFC 9126), where the
/// request is posted to the server first, signed like a token request, and the browser then carries only client_id
/// and a request_uri; and the diagram of how the request travels.
/// </summary>
public abstract class AuthorizationCodePage : ComponentBase
{
    [CascadingParameter]
    public CascadingAppState AppState { get; set; } = null!;

    [Inject] protected internal IAccessService AccessService { get; set; } = null!;
    [Inject] protected internal IInfrastructure Infrastructure { get; set; } = null!;
    [Inject] protected internal NavigationManager NavManager { get; set; } = null!;

    public abstract string SigningAlgorithm { get; set; }

    /// <summary>Prefix of the page's data-testid values: b2b, consumer, tiered.</summary>
    protected internal abstract string TestPrefix { get; }

    /// <summary>
    /// The number of the step that builds the authorization request. With PAR the same step also pushes it, so
    /// the steps after it keep their numbers either way.
    /// </summary>
    protected internal abstract int BuildStepNumber { get; }

    /// <summary>Send a PKCE code_challenge with the authorization request.</summary>
    public abstract bool EnablePkce { get; set; }

    /// <summary>Makes a new authorization request (new state, new PKCE pair) from the selected client.</summary>
    protected internal abstract Task BuildAuthCodeRequest();

    /// <summary>Why a request cannot be built yet, or null when it can. Tiered OAuth needs an identity provider first.</summary>
    protected internal virtual string? BuildBlockedReason => null;

    /// <summary>False while the page is showing another flow, such as client credentials.</summary>
    protected internal virtual bool IsAuthorizationCodeFlow => true;

    /// <summary>True on a page that signs Authorization Extension Objects into the client assertion.</summary>
    protected internal virtual bool UsesExtensionObjects => false;

    /// <summary>
    /// Authorization Extension Objects the page itself adds to a pushed request's client assertion, name to JSON
    /// text. The Consumer page adds the user's identity token after a sign-in at an identity provider.
    /// </summary>
    protected internal virtual IReadOnlyDictionary<string, string> ExtraParExtensions => NoExtensions;

    /// <summary>The user's sign-in at an identity service, on a page that sends its identity token in the pushed request.</summary>
    protected internal virtual IdentityProviderSignIn? IdentitySignIn => null;

    private static readonly Dictionary<string, string> NoExtensions = [];

    /// <summary>Authorize parameters beyond the common ones, as name=value. Tiered OAuth adds idp.</summary>
    protected internal virtual IEnumerable<string?> ExtraAuthorizeParameters => [];

    /// <summary>Builds the authorize link from the page's fields and hands it to <see cref="SetAuthorizeLink"/>.</summary>
    protected internal abstract void BuildAuthorizeLink();

    protected internal string AuthCodeRequestLink { get; set; } = string.Empty;

    protected internal AuthorizeHttpMethod AuthorizeMethod { get; set; } = AuthorizeHttpMethod.Get;

    protected internal string AuthorizeVerb => AuthorizeMethod.ToString().ToUpperInvariant();

    /// <summary>
    /// With PAR the browser carries only client_id and the request_uri; the full link is kept to show what it replaces.
    /// </summary>
    protected internal void SetAuthorizeLink(string classicLink)
    {
        _classicAuthorizeLink = classicLink;
        SyncParForm();
        AuthCodeRequestLink = UsePar ? ParAuthorizeLink() : _classicAuthorizeLink;
        StateHasChanged();
    }

    protected internal bool RequiresTefcaCertification()
    {
        var required = AppState.MetadataVerificationModel?.UdapServerMetaData?.UdapCertificationsRequired;
        return required != null && required.Contains("https://rce.sequoiaproject.org/udap/profiles/basic-app-certification");
    }

    private static string JwtHeader(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return string.Empty;
        }

        return JsonExtensions.FormatJson(Base64UrlEncoder.Decode(new JwtSecurityToken(token).EncodedHeader));
    }

    private IEnumerable<string> ExtraParameterNames => ExtraAuthorizeParameters
        .Where(p => p != null && p.IndexOf('=') > 0)
        .Select(p => p![..p.IndexOf('=')].Trim());

    private static readonly PushedAuthorizationState NoPar = new();

    protected internal bool _stepParExpanded;
    protected internal bool _parBusy;
    protected internal string? _parError;
    protected internal string _classicAuthorizeLink = string.Empty;

    protected internal PushedAuthorizationState Par => AppState.PushedAuthorization ?? NoPar;

    private string? _parEndpointSource;
    private string? _parEndpoint;

    /// <summary>The server's PAR endpoint, taken only from its signed metadata.</summary>
    protected internal string? ParEndpoint
    {
        get
        {
            var signedMetadata = AppState.MetadataVerificationModel?.UdapServerMetaData?.SignedMetadata;

            if (!ReferenceEquals(signedMetadata, _parEndpointSource))
            {
                _parEndpointSource = signedMetadata;
                _parEndpoint = ParConformance.SignedEndpoint(signedMetadata);
            }

            return _parEndpoint;
        }
    }

    protected internal bool UsePar =>
        IsAuthorizationCodeFlow && Par.Enabled && !string.IsNullOrEmpty(ParEndpoint);

    protected internal string? TokenEndpoint => AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint;

    /// <summary>What the captured redirect from the authorization endpoint says the server decided, when there is one.</summary>
    protected internal AuthorizeRedirectReading? RedirectReading => AuthorizeRedirectReading.Read(
        AppState.AccessCodeRequestResult?.RedirectUrl,
        AuthorizeEndpoint,
        IdentityTokenSent);

    /// <summary>True when the pushed request carries the identity token from the user's sign-in.</summary>
    protected internal bool IdentityTokenSent =>
        UsePar && ExtraParExtensions.ContainsKey(UserIdTokenExtension.Name) && IdentitySignIn != null;

    /// <summary>True when following the authorization endpoint's redirects ended at the server's consent page.</summary>
    private bool CaptureReachedConsent =>
        AppState.AccessCodeRequestResult?.Hops is { Count: > 1 } hops &&
        AuthorizeHopReading.Read(hops[^1], AuthorizeEndpoint, IdentityTokenSent).Kind == AuthorizeHopKind.ConsentPage;

    protected internal string? AuthorizeEndpoint => AppState.MetadataVerificationModel?.UdapServerMetaData?.AuthorizationEndpoint;

    protected internal string ParAudience => string.IsNullOrEmpty(Par.Audience) ? ParEndpoint ?? string.Empty : Par.Audience;

    protected internal List<string> SelectedExtensionNames =>
    [
        .. UsesExtensionObjects
            ? AppState.AuthorizationExtObjects.Where(a => a.Value.UseInAuth).Select(a => a.Key)
            : [],
        .. ExtraParExtensions.Keys
    ];

    protected internal Task SavePar(PushedAuthorizationState state) =>
        AppState.SetPropertyAsync(this, nameof(AppState.PushedAuthorization), state, true, false);

    protected internal async Task OnParChanged(bool enabled)
    {
        _parError = null;
        await SavePar(new PushedAuthorizationState { Enabled = enabled, Audience = Par.Audience });
        _stepParExpanded = enabled;
        BuildAuthorizeLink();
    }

    /// <summary>A new authorization request makes any earlier pushed request stale.</summary>
    protected internal async Task ResetPar()
    {
        _parError = null;

        if (AppState.PushedAuthorization != null)
        {
            await SavePar(new PushedAuthorizationState { Enabled = Par.Enabled, Audience = Par.Audience });
        }
    }

    protected internal async Task SetParAudience(string? audience)
    {
        _parError = null;
        await SavePar(new PushedAuthorizationState
        {
            Enabled = Par.Enabled,
            Audience = string.IsNullOrWhiteSpace(audience) || audience == ParEndpoint ? null : audience.Trim()
        });
        BuildAuthorizeLink();
    }

    /// <summary>The authorization request parameters as they stand in the page's fields, as name and value.</summary>
    protected internal List<KeyValuePair<string, string>> ParParameters()
    {
        var request = AppState.AuthorizationCodeRequest;
        var parameters = new List<KeyValuePair<string, string>>();

        if (request == null)
        {
            return parameters;
        }

        List<string?> pairs =
        [
            request.ResponseType,
            request.State,
            request.ClientId,
            request.Scope,
            request.RedirectUri,
            request.Aud,
            AppState.Pkce.EnablePkce ? AppState.Pkce.CodeChallenge : null,
            AppState.Pkce.EnablePkce ? AppState.Pkce.CodeChallengeMethod : null,
            .. ExtraAuthorizeParameters
        ];

        foreach (var pair in pairs)
        {
            var separator = pair?.IndexOf('=') ?? -1;

            if (separator > 0 && separator < pair!.Length - 1)
            {
                parameters.Add(new(pair[..separator].Trim(), pair[(separator + 1)..]));
            }
        }

        return parameters;
    }

    protected internal async Task BuildParRequest()
    {
        _parError = null;

        var clientId = AppState.ClientRegistrations?.SelectedRegistration?.ClientId;

        if (string.IsNullOrEmpty(clientId))
        {
            _parError = "Select a client in the Select Client list first. If the list is empty, register a client for authorization_code on the Registration page.";
            return;
        }

        if (string.IsNullOrEmpty(ParEndpoint))
        {
            _parError = "The server's signed metadata has no pushed_authorization_request_endpoint.";
            return;
        }

        if (SigningAlgorithm == "Unknown")
        {
            _parError = "Load the client certificate first.";
            return;
        }

        if (BuildBlockedReason != null)
        {
            _parError = BuildBlockedReason;
            return;
        }

        _parBusy = true;

        try
        {
            // One build makes both halves: the authorization request parameters, then the assertion that signs for them.
            await BuildAuthCodeRequest();

            if (RequiresTefcaCertification())
            {
                await Infrastructure.ResolveAiaIntermediates();
            }

            var parameters = ParParameters();

            if (parameters.All(p => p.Key != "response_type"))
            {
                _parError = "Could not build the authorization request parameters.";
                return;
            }

            var model = new PushedAuthorizationBuildModel
            {
                ClientId = clientId,
                Endpoint = ParEndpoint,
                Audience = ParAudience,
                Parameters = parameters,
                Extensions = UsesExtensionObjects
                    ? AppState.AuthorizationExtObjects
                        .Where(a => a.Value.UseInAuth && !string.IsNullOrWhiteSpace(a.Value.Json))
                        .ToDictionary(a => a.Key, a => a.Value.Json)
                    : []
            };

            foreach (var extension in ExtraParExtensions)
            {
                model.Extensions[extension.Key] = extension.Value;
            }

            var request = await AccessService.BuildPushedAuthorizationRequest(model, SigningAlgorithm);

            if (request == null)
            {
                _parError = UsesExtensionObjects
                    ? "Could not build the pushed authorization request. Check that the client certificate is loaded and the extension objects are valid JSON."
                    : "Could not build the pushed authorization request. Check that the client certificate is loaded.";
            }

            await SavePar(new PushedAuthorizationState { Enabled = true, Audience = Par.Audience, Request = request });
        }
        finally
        {
            _parBusy = false;
        }

        BuildAuthorizeLink();
    }

    protected internal async Task PushParRequest()
    {
        if (Par.Request == null)
        {
            _parError = "Build the pushed authorization request first.";
            return;
        }

        _parError = null;
        _parBusy = true;
        SyncParForm();
        StateHasChanged();

        try
        {
            var result = await AccessService.PushAuthorizationRequest(Par.Request, AppState.BaseUrl, AppState.Community)
                         ?? new PushedAuthorizationResult { ReceivedAtUtc = DateTime.UtcNow, Failure = "No response." };

            await SavePar(new PushedAuthorizationState
            {
                Enabled = true,
                Audience = Par.Audience,
                Request = Par.Request,
                Result = result
            });
        }
        finally
        {
            _parBusy = false;
        }

        BuildAuthorizeLink();
    }

    /// <summary>The authorization request after a push: client_id and the request_uri, nothing else.</summary>
    protected internal string ParAuthorizeLink()
    {
        if (Par.Result is not { IsError: false, RequestUri: { Length: > 0 } requestUri } ||
            AppState.AuthorizationCodeRequest?.ClientId == null)
        {
            return string.Empty;
        }

        return $"{AuthorizeEndpoint}?{AppState.AuthorizationCodeRequest.ClientId}&{PushedAuthorizationWire.RequestUriParameter}={requestUri}";
    }

    /// <summary>The request_uri is single use: note when it went to the authorization endpoint.</summary>
    protected internal async Task MarkParSent()
    {
        if (UsePar && Par.Result != null && Par.SentToAuthorizeAtUtc == null)
        {
            await SavePar(new PushedAuthorizationState
            {
                Enabled = true,
                Audience = Par.Audience,
                Request = Par.Request,
                Result = Par.Result,
                SentToAuthorizeAtUtc = DateTime.UtcNow
            });
        }
    }

    protected internal void OnParExpired() => StateHasChanged();

    /// <summary>True while a built request has not been pushed: its parameters can still be edited.</summary>
    protected internal bool ParEditable => Par.Request != null && Par.Result == null;

    /// <summary>
    /// Carries edits of the parameter fields into the built request. The client assertion does not sign the
    /// parameters ("PAR without JAR"), so it stays as built.
    /// </summary>
    private void SyncParForm()
    {
        if (!UsePar || !ParEditable)
        {
            return;
        }

        var request = Par.Request!;
        var parameters = ParParameters();
        var form = new List<KeyValuePair<string, string>>();

        if (!string.IsNullOrEmpty(request.ClientId) && parameters.All(p => p.Key != "client_id"))
        {
            form.Add(new("client_id", request.ClientId));
        }

        form.AddRange(parameters);
        form.AddRange(request.Form.Where(p => PushedAuthorizationWire.IsClientAuthentication(p.Key)));

        request.Form = form;
        _checkedParRequest = null;
    }

    // ---------- sign out at the data holder ----------

    protected internal bool _signOutBusy;
    protected internal string? _signOutError;

    /// <summary>
    /// The server ends a session for the app an identity token names, so there is nothing to ask with until a
    /// token response carried one.
    /// </summary>
    protected internal bool CanSignOutAtDataHolder => !string.IsNullOrEmpty(AppState.AccessTokens?.IdentityToken);

    /// <summary>
    /// Sends the browser to the authorization server's end session endpoint (OpenID Connect RP-Initiated Logout).
    /// The server sends it back to this page, which the client registered as a post_logout_redirect_uri. The
    /// tokens held here are kept: ending the session does not revoke them.
    /// </summary>
    protected internal async Task SignOutAtDataHolder()
    {
        var identityToken = AppState.AccessTokens?.IdentityToken;

        if (string.IsNullOrEmpty(identityToken))
        {
            return;
        }

        _signOutError = null;
        _signOutBusy = true;

        try
        {
            // The same address the page sends as redirect_uri.
            var returnAddress = DataHolderSession.ReturnAddress(NavManager.Uri.RemoveQueryParameters().ToPlatformScheme());
            var result = await AccessService.GetDataHolderSignOutUrl(identityToken, returnAddress);

            if (string.IsNullOrEmpty(result.Url))
            {
                _signOutError = result.Error ?? "Could not find where the server ends a session.";
                return;
            }

            NavManager.NavigateTo(result.Url, forceLoad: true);
        }
        catch (Exception ex)
        {
            _signOutError = ex.Message;
        }
        finally
        {
            _signOutBusy = false;
        }
    }

    // ---------- display ----------

    protected internal string ParRequestHead
    {
        get
        {
            var endpoint = Par.Request?.Endpoint ?? ParEndpoint;
            Uri.TryCreate(endpoint, UriKind.Absolute, out var uri);

            var sb = new StringBuilder();
            sb.AppendLine($"POST {endpoint} HTTP/1.1");
            sb.AppendLine("-- Headers --");
            sb.AppendLine($"Host: {uri?.Authority ?? endpoint}");
            sb.AppendLine("Content-Type: application/x-www-form-urlencoded");
            sb.AppendLine();
            sb.Append("-- Body --");

            return sb.ToString();
        }
    }

    /// <summary>
    /// The form body in display blocks: runs of ordinary parameters, with client_assertion in a block of its own
    /// so it can be highlighted.
    /// </summary>
    protected internal IEnumerable<(string Text, bool IsAssertion)> ParBodyParts => BodyParts(Par.Request?.Form ?? []);

    /// <summary>The client authentication at the end of the form body: what follows the editable parameters.</summary>
    protected internal IEnumerable<(string Text, bool IsAssertion)> ParClientAuthenticationParts =>
        BodyParts((Par.Request?.Form ?? []).Where(p => PushedAuthorizationWire.IsClientAuthentication(p.Key)).ToList());

    private static IEnumerable<(string Text, bool IsAssertion)> BodyParts(List<KeyValuePair<string, string>> form)
    {
        var run = new StringBuilder();

        for (var i = 0; i < form.Count; i++)
        {
            var line = $"{form[i].Key}={form[i].Value}{(i == form.Count - 1 ? "" : "&")}";

            if (form[i].Key != "client_assertion")
            {
                run.Append(run.Length > 0 ? "\n" : "").Append(line);
                continue;
            }

            if (run.Length > 0)
            {
                yield return (run.ToString(), false);
                run.Clear();
            }

            yield return (line, true);
        }

        if (run.Length > 0)
        {
            yield return (run.ToString(), false);
        }
    }

    protected internal string ParResponseText
    {
        get
        {
            var result = Par.Result;
            if (result == null)
            {
                return string.Empty;
            }

            if (result.Failure != null)
            {
                return result.Failure;
            }

            var sb = new StringBuilder();
            sb.AppendLine($"HTTP/1.1 {result.StatusCode} {result.ReasonPhrase}");

            if (!string.IsNullOrEmpty(result.Headers))
            {
                sb.AppendLine(result.Headers);
            }

            sb.AppendLine();

            try
            {
                sb.Append(string.IsNullOrWhiteSpace(result.Raw) ? string.Empty : JsonExtensions.FormatJson(result.Raw));
            }
            catch (Exception)
            {
                sb.Append(result.Raw);
            }

            return sb.ToString();
        }
    }

    protected internal string ParJwtHeader => JwtHeader(Par.Request?.ClientAssertion);

    /// <summary>True when PAR is on and there is no request_uri to send to the authorization endpoint yet.</summary>
    protected internal bool ParNotPushed => UsePar && Par.Result is not { IsError: false };

    /// <summary>The two parameters the authorization endpoint gets after a push.</summary>
    protected internal string?[] ParAuthorizeParameters =>
    [
        AppState.AuthorizationCodeRequest?.ClientId,
        $"{PushedAuthorizationWire.RequestUriParameter}={Par.Result?.RequestUri}"
    ];

    private PushedAuthorizationRequestModel? _checkedParRequest;
    private List<ConformanceCheck> _parRequestChecks = [];

    protected internal IReadOnlyList<ConformanceCheck> ParRequestChecks
    {
        get
        {
            if (!ReferenceEquals(_checkedParRequest, Par.Request))
            {
                _checkedParRequest = Par.Request;
                _parRequestChecks = ParConformance.EvaluateRequest(Par.Request, ParEndpoint, TokenEndpoint);
            }

            return _parRequestChecks;
        }
    }

    private PushedAuthorizationResult? _checkedParResult;
    private List<ConformanceCheck> _parResponseChecks = [];

    protected internal IReadOnlyList<ConformanceCheck> ParResponseChecks
    {
        get
        {
            if (!ReferenceEquals(_checkedParResult, Par.Result))
            {
                _checkedParResult = Par.Result;
                _parResponseChecks = ParConformance.EvaluateResponse(Par.Result);
            }

            return _parResponseChecks;
        }
    }

    // ---------- flow diagram ----------

    protected internal string FlowSummary => UsePar
        ? $"With PAR the request reaches the server before the browser is involved. The server authenticates the client and checks {(UsesExtensionObjects ? "the extension objects" : "the request")} up front, so the browser only ever carries a reference to the request."
        : "Without PAR every request parameter rides in the browser's URL, where it can be read or changed. The server first learns who the client really is at the token request, after the user has logged in.";

    private static string PathOf(string? url, string fallback) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.AbsolutePath : fallback;

    private (bool HasCode, string? Error) CallbackState()
    {
        var query = NavManager.ToAbsoluteUri(NavManager.Uri).Query;

        if (string.IsNullOrEmpty(query))
        {
            return (false, null);
        }

        var parameters = QueryHelpers.ParseQuery(query);
        var error = parameters.GetValueOrDefault("error").ToString();

        return (!string.IsNullOrEmpty(parameters.GetValueOrDefault("code").ToString()),
            string.IsNullOrEmpty(error) ? null : error);
    }

    protected internal IReadOnlyList<FlowLeg> FlowLegs
    {
        get
        {
            var legs = new List<FlowLeg>();
            var (hasCode, callbackError) = CallbackState();
            var pkce = AppState.Pkce.EnablePkce;
            var requestBuilt = AppState.AuthorizationCodeRequest?.ResponseType != null;

            var requestParameters = new List<string> { "response_type", "client_id", "scope", "redirect_uri", "state", "aud" };
            if (pkce)
            {
                requestParameters.Add("code_challenge");
            }
            requestParameters.AddRange(ExtraParameterNames);

            var launchStep = BuildStepNumber + 2;
            var authorizeTitle = $"{AuthorizeVerb} {PathOf(AuthorizeEndpoint, "/authorize")}";
            var authorizeReady = UsePar ? Par.Result is { IsError: false } : requestBuilt;
            var authorizeStatus = callbackError != null ? FlowStatus.Error
                : hasCode ? FlowStatus.Done
                : authorizeReady ? FlowStatus.Ready
                : FlowStatus.Pending;

            // The identity token travels only in a pushed request, so the identity service is drawn only with PAR.
            var identity = UsePar && ExtraParExtensions.ContainsKey(UserIdTokenExtension.Name) ? IdentitySignIn : null;

            // What the authorization endpoint answered when the panel above the launch fetched it without following the redirect.
            var redirectReading = RedirectReading;

            if (UsePar)
            {
                var pushStatus = Par.Result switch
                {
                    { IsError: false } => FlowStatus.Done,
                    { IsError: true } => FlowStatus.Error,
                    _ => Par.Request != null ? FlowStatus.Ready : FlowStatus.Pending
                };

                if (identity != null)
                {
                    legs.Add(new FlowLeg(FlowLane.Client, FlowLane.IdentityService, FlowChannel.Front,
                        $"Sign in at {identity.DisplayName}",
                        $"The user signs in once, at the identity service ({identity.Issuer}). This app is a client of that service, with its own client_id there.")
                    {
                        Via = FlowLane.Browser,
                        ViaLabel = "redirect",
                        Label = "sign in",
                        Status = FlowStatus.Done,
                        Step = $"Panel {BuildStepNumber} below, User identity"
                    });

                    legs.Add(new FlowLeg(FlowLane.IdentityService, FlowLane.Client, FlowChannel.Back, "Identity token",
                        "The identity service's signed statement of who the user is. Its aud is this app's client_id at the identity service.")
                    {
                        Label = "id_token",
                        Carries = [new FlowItem("id_token", true, "Signed by the identity service")],
                        Status = FlowStatus.Done
                    });
                }

                var pushed = requestParameters.Select(p => new FlowItem(p, true)).ToList();
                pushed.Add(new FlowItem("client_assertion", true, "The signed Authentication Token: it proves which client is asking"));
                pushed.AddRange((Par.Request?.ExtensionNames ?? SelectedExtensionNames)
                    .Select(name => new FlowItem(name, true, "Authorization Extension Object, signed inside client_assertion")));

                legs.Add(new FlowLeg(FlowLane.Client, FlowLane.Server, FlowChannel.Back,
                    $"POST {PathOf(ParEndpoint, "/par")}",
                    "The whole authorization request, with the client's signed assertion. The server authenticates the client and validates everything now.")
                {
                    Carries = pushed,
                    Status = pushStatus,
                    Step = $"Panel {BuildStepNumber} below"
                });

                if (identity != null)
                {
                    legs.Add(new FlowLeg(FlowLane.Server, FlowLane.IdentityService, FlowChannel.Back, "Check the identity token",
                        "Before it answers, the server checks the identity token: issued by an identity service it trusts, signed by a key that service publishes at its jwks_uri, and not expired. UdapEd cannot see this call, and a server may have the keys cached: the answer below is the result.")
                    {
                        Label = "GET signing keys",
                        Carries = [new FlowItem("jwks", true, "The identity service's public signing keys")],
                        Status = pushStatus == FlowStatus.Done ? FlowStatus.Done : FlowStatus.Pending
                    });
                }

                var refused = Par.Result is { IsError: true };

                legs.Add(new FlowLeg(FlowLane.Server, FlowLane.Client, FlowChannel.Back,
                    Par.Result is { IsError: true, StatusCode: > 0 } ? $"{Par.Result.StatusCode} {Par.Result.Error}" : "201 Created",
                    refused
                        ? "The server refused the request. Nothing was stored, and the user is never sent to log in."
                        : "A reference to the stored request. It is short lived, works once, and only for the client that pushed it.")
                {
                    Carries = refused
                        ? [new FlowItem("error", true), new FlowItem("error_description", true)]
                        : [new FlowItem("request_uri", true), new FlowItem("expires_in", true)],
                    Status = pushStatus == FlowStatus.Ready ? FlowStatus.Pending : pushStatus,
                    Result = Par.Result is { IsError: false } ? Par.Result.RequestUri : Par.Result?.ErrorDescription
                });

                legs.Add(new FlowLeg(FlowLane.Client, FlowLane.Server, FlowChannel.Front, authorizeTitle,
                    "The browser is sent to the authorization endpoint with the reference only. Nothing about the request itself is exposed.")
                {
                    Via = FlowLane.Browser,
                    ViaLabel = "redirect",
                    Carries =
                    [
                        new FlowItem("client_id"),
                        new FlowItem("request_uri", false, "An opaque, one-time reference")
                    ],
                    Status = authorizeStatus,
                    Step = $"Panel {launchStep} below"
                });
            }
            else
            {
                legs.Add(new FlowLeg(FlowLane.Client, FlowLane.Server, FlowChannel.Front, authorizeTitle,
                    "The browser is sent to the authorization endpoint with every parameter in the URL. Nothing here is signed, and the client is not authenticated yet.")
                {
                    Via = FlowLane.Browser,
                    ViaLabel = "redirect",
                    Carries = requestParameters.Select(p => new FlowItem(p)).ToList(),
                    Status = authorizeStatus,
                    Step = $"Panel {launchStep} below"
                });
            }

            if (identity != null)
            {
                legs.Add(new FlowLeg(FlowLane.Server, FlowLane.Browser, FlowChannel.Front, "Signed in from the identity token",
                    "The server finds the identity it verified with the pushed request, starts a session for that user without showing its login page, and redirects the browser to its consent page. One that could not match the user to its own records shows its login page instead.")
                {
                    Label = "session, then 302 to consent",
                    Carries = [new FlowItem("session cookie", false, "Set by the authorization server: the user is signed in there without typing a password")],
                    Status = redirectReading?.Kind == AuthorizeRedirectKind.LoginPage ? FlowStatus.Error
                        : hasCode ? FlowStatus.Done
                        : FlowStatus.Pending,
                    Result = redirectReading is { Kind: AuthorizeRedirectKind.IdentityTokenSignIn or AuthorizeRedirectKind.LoginPage }
                        ? $"Seen in panel {launchStep - 1}: {redirectReading.Summary}"
                        : null
                });
            }

            legs.Add(new FlowLeg(FlowLane.Server, FlowLane.Browser, FlowChannel.User,
                identity != null ? "Consent page" : "Login and consent pages",
                identity != null
                    ? "The server shows the user what the app is asking for. They were not asked to sign in again."
                    : "The server asks the user to sign in, then shows them what the app is asking for.")
            {
                Status = hasCode ? FlowStatus.Done : FlowStatus.Pending,
                Result = CaptureReachedConsent ? $"Seen in panel {launchStep - 1}: the server's redirects end at its consent page" : null
            });

            legs.Add(new FlowLeg(FlowLane.Browser, FlowLane.Server, FlowChannel.User,
                identity != null ? "Allow" : "Sign in and allow",
                identity != null
                    ? "The user approves what the app may access."
                    : "The user signs in at the authorization server and approves what the app may access.")
            {
                Status = hasCode ? FlowStatus.Done : FlowStatus.Pending
            });

            legs.Add(new FlowLeg(FlowLane.Server, FlowLane.Client, FlowChannel.Front, "302 to redirect_uri",
                "The server sends the browser back to the client with an authorization code.")
            {
                Via = FlowLane.Browser,
                ViaLabel = "302 to redirect_uri",
                Label = "GET redirect_uri",
                Carries = [new FlowItem("code"), new FlowItem("state")],
                Status = callbackError != null ? FlowStatus.Error : hasCode ? FlowStatus.Done : FlowStatus.Pending,
                Result = callbackError
            });

            var tokenStatus = !hasCode ? FlowStatus.Pending
                : AppState.AccessTokens is { IsError: true } ? FlowStatus.Error
                : AppState.AccessTokens is { IsError: false, AccessToken: not null } ? FlowStatus.Done
                : AppState.AuthorizationCodeTokenRequest?.ClientAssertion?.Value != null ? FlowStatus.Ready
                : FlowStatus.Pending;

            var tokenCarries = new List<FlowItem>
            {
                new("grant_type", true),
                new("code", true),
                new("redirect_uri", true)
            };
            if (pkce)
            {
                tokenCarries.Add(new FlowItem("code_verifier", true));
            }
            tokenCarries.Add(new FlowItem("client_assertion", true, "A new signed Authentication Token"));

            legs.Add(new FlowLeg(FlowLane.Client, FlowLane.Server, FlowChannel.Back,
                $"POST {PathOf(TokenEndpoint, "/token")}",
                UsePar
                    ? UsesExtensionObjects
                        ? "The code, with a new client assertion. It carries no extension objects: the server already has them from the pushed request and rejects a repeat."
                        : "The code, with a new client assertion. The one signed for the pushed request cannot be used again."
                    : "The code, with the client's signed assertion. This is the first time the server authenticates the client.")
            {
                Carries = tokenCarries,
                Status = tokenStatus,
                Step = $"Panels {launchStep + 1} and {launchStep + 2} below"
            });

            legs.Add(new FlowLeg(FlowLane.Server, FlowLane.Client, FlowChannel.Back,
                AppState.AccessTokens is { IsError: true } ? $"400 {AppState.AccessTokens.Error}" : "200 OK",
                "The access token.")
            {
                Carries = [new FlowItem("access_token", true)],
                Status = tokenStatus == FlowStatus.Ready ? FlowStatus.Pending : tokenStatus
            });

            return legs;
        }
    }
}
