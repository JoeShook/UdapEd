#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using UdapEd.Shared.Conformance;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Shared.Pages;

/// <summary>
/// Pushed Authorization Requests (RFC 9126) in the authorization code flow: the request is posted to the server
/// first, signed like a token request, and the browser then carries only client_id and a request_uri.
/// </summary>
public partial class UdapBusinessToBusiness
{
    private static readonly PushedAuthorizationState NoPar = new();

    private bool _stepParExpanded;
    private bool _parBusy;
    private string? _parError;
    private string _classicAuthorizeLink = string.Empty;

    private PushedAuthorizationState Par => AppState.PushedAuthorization ?? NoPar;

    private string? _parEndpointSource;
    private string? _parEndpoint;

    /// <summary>The server's PAR endpoint, taken only from its signed metadata.</summary>
    private string? ParEndpoint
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

    private bool UsePar =>
        AppState.Oauth2Flow == Oauth2FlowEnum.authorization_code && Par.Enabled && !string.IsNullOrEmpty(ParEndpoint);

    /// <summary>Step numbers shift by one after step 3 when the PAR step is shown.</summary>
    private int Step(int number) => UsePar && number >= 4 ? number + 1 : number;

    private string? TokenEndpoint => AppState.MetadataVerificationModel?.UdapServerMetaData?.TokenEndpoint;

    private string? AuthorizeEndpoint => AppState.MetadataVerificationModel?.UdapServerMetaData?.AuthorizationEndpoint;

    private string ParAudience => string.IsNullOrEmpty(Par.Audience) ? ParEndpoint ?? string.Empty : Par.Audience;

    private List<string> SelectedExtensionNames =>
        AppState.AuthorizationExtObjects.Where(a => a.Value.UseInAuth).Select(a => a.Key).ToList();

    private Task SavePar(PushedAuthorizationState state) =>
        AppState.SetPropertyAsync(this, nameof(AppState.PushedAuthorization), state, true, false);

    private async Task OnParChanged(bool enabled)
    {
        _parError = null;
        await SavePar(new PushedAuthorizationState { Enabled = enabled, Audience = Par.Audience });
        _stepParExpanded = enabled;
        BuildAuthorizeLink();
    }

    /// <summary>A new authorization request makes any earlier pushed request stale.</summary>
    private async Task ResetPar()
    {
        _parError = null;

        if (AppState.PushedAuthorization != null)
        {
            await SavePar(new PushedAuthorizationState { Enabled = Par.Enabled, Audience = Par.Audience });
        }
    }

    private async Task SetParAudience(string? audience)
    {
        _parError = null;
        await SavePar(new PushedAuthorizationState
        {
            Enabled = Par.Enabled,
            Audience = string.IsNullOrWhiteSpace(audience) || audience == ParEndpoint ? null : audience.Trim()
        });
        BuildAuthorizeLink();
    }

    /// <summary>The authorization request parameters from step 3, as name and value.</summary>
    private List<KeyValuePair<string, string>> ParParameters()
    {
        var request = AppState.AuthorizationCodeRequest;
        var parameters = new List<KeyValuePair<string, string>>();

        if (request == null)
        {
            return parameters;
        }

        string?[] pairs =
        [
            request.ResponseType,
            request.State,
            request.ClientId,
            request.Scope,
            request.RedirectUri,
            request.Aud,
            AppState.Pkce.EnablePkce ? AppState.Pkce.CodeChallenge : null,
            AppState.Pkce.EnablePkce ? AppState.Pkce.CodeChallengeMethod : null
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

    private async Task BuildParRequest()
    {
        _parError = null;

        var clientId = AppState.ClientRegistrations?.SelectedRegistration?.ClientId;

        if (AppState.AuthorizationCodeRequest == null || string.IsNullOrEmpty(clientId))
        {
            _parError = "Build the authorization code request in step 3 first.";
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

        _parBusy = true;

        try
        {
            // Save edits made to the step 3 fields, as the other steps do.
            await AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationCodeRequest), AuthorizationCodeRequest, true, false);

            if (ServerRequiresTefcaCertification())
            {
                await Infrastructure.ResolveAiaIntermediates();
            }

            var parameters = ParParameters();

            // Step 3 shows a placeholder for a moment while it builds; a request without response_type is not ready.
            if (parameters.All(p => p.Key != "response_type"))
            {
                _parError = "Build the authorization code request in step 3 first.";
                return;
            }

            var model = new PushedAuthorizationBuildModel
            {
                ClientId = clientId,
                Endpoint = ParEndpoint,
                Audience = ParAudience,
                Parameters = parameters,
                Extensions = AppState.AuthorizationExtObjects
                    .Where(a => a.Value.UseInAuth && !string.IsNullOrWhiteSpace(a.Value.Json))
                    .ToDictionary(a => a.Key, a => a.Value.Json)
            };

            var request = await AccessService.BuildPushedAuthorizationRequest(model, SigningAlgorithm);

            if (request == null)
            {
                _parError = "Could not build the pushed authorization request. Check that the client certificate is loaded and the extension objects are valid JSON.";
            }

            await SavePar(new PushedAuthorizationState { Enabled = true, Audience = Par.Audience, Request = request });
        }
        finally
        {
            _parBusy = false;
        }

        BuildAuthorizeLink();
    }

    private async Task PushParRequest()
    {
        if (Par.Request == null)
        {
            _parError = "Build the pushed authorization request first.";
            return;
        }

        _parError = null;
        _parBusy = true;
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
    private string ParAuthorizeLink()
    {
        if (Par.Result is not { IsError: false, RequestUri: { Length: > 0 } requestUri } ||
            AppState.AuthorizationCodeRequest?.ClientId == null)
        {
            return string.Empty;
        }

        return $"{AuthorizeEndpoint}?{AppState.AuthorizationCodeRequest.ClientId}&{PushedAuthorizationWire.RequestUriParameter}={requestUri}";
    }

    /// <summary>The request_uri is single use: note when it went to the authorization endpoint.</summary>
    private async Task MarkParSent()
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

    private void OnParExpired() => StateHasChanged();

    // ---------- display ----------

    private string ParRequestHead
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
    private IEnumerable<(string Text, bool IsAssertion)> ParBodyParts
    {
        get
        {
            var form = Par.Request?.Form ?? [];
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
    }

    private string ParResponseText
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

    private string ParJwtHeader => GetJwtHeader(Par.Request?.ClientAssertion) ?? string.Empty;

    private PushedAuthorizationRequestModel? _checkedParRequest;
    private List<ConformanceCheck> _parRequestChecks = [];

    private IReadOnlyList<ConformanceCheck> ParRequestChecks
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

    private IReadOnlyList<ConformanceCheck> ParResponseChecks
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

    private string FlowSummary => UsePar
        ? "With PAR the request reaches the server before the browser is involved. The server authenticates the client and checks the extension objects up front, so the browser only ever carries a reference to the request."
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

    private IReadOnlyList<FlowLeg> FlowLegs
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

            var authorizeTitle = $"{AuthorizeVerb} {PathOf(AuthorizeEndpoint, "/authorize")}";
            var authorizeReady = UsePar ? Par.Result is { IsError: false } : requestBuilt;
            var authorizeStatus = callbackError != null ? FlowStatus.Error
                : hasCode ? FlowStatus.Done
                : authorizeReady ? FlowStatus.Ready
                : FlowStatus.Pending;

            if (UsePar)
            {
                var pushStatus = Par.Result switch
                {
                    { IsError: false } => FlowStatus.Done,
                    { IsError: true } => FlowStatus.Error,
                    _ => Par.Request != null ? FlowStatus.Ready : FlowStatus.Pending
                };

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
                    Step = $"Step {Step(3) + 1}"
                });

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
                    Step = $"Step {Step(5)}"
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
                    Step = "Step 5"
                });
            }

            legs.Add(new FlowLeg(FlowLane.Browser, FlowLane.Server, FlowChannel.User, "Login and consent",
                "The user signs in at the authorization server and approves the request.")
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
                    ? "The code, with a new client assertion. It carries no extension objects: the server already has them from the pushed request and rejects a repeat."
                    : "The code, with the client's signed assertion. This is the first time the server authenticates the client.")
            {
                Carries = tokenCarries,
                Status = tokenStatus,
                Step = $"Steps {Step(6)} and {Step(7)}"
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
