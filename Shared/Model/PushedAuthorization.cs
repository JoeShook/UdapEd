#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>What the page asks the signing side to build: a Pushed Authorization Request (RFC 9126).</summary>
public class PushedAuthorizationBuildModel
{
    public string? ClientId { get; set; }

    /// <summary>The server's pushed_authorization_request_endpoint.</summary>
    public string? Endpoint { get; set; }

    /// <summary>The <c>aud</c> of the client assertion. Defaults to <see cref="Endpoint"/>.</summary>
    public string? Audience { get; set; }

    /// <summary>The authorization request parameters, in the order they are shown and sent.</summary>
    public List<KeyValuePair<string, string>> Parameters { get; set; } = [];

    /// <summary>Authorization Extension Objects for the client assertion: name to JSON text.</summary>
    public Dictionary<string, string> Extensions { get; set; } = [];
}

/// <summary>A Pushed Authorization Request ready to send: the form body, client authentication included.</summary>
public class PushedAuthorizationRequestModel
{
    public string? Endpoint { get; set; }

    public string? ClientId { get; set; }

    /// <summary>The <c>aud</c> the client assertion was signed with.</summary>
    public string? Audience { get; set; }

    /// <summary>Every form parameter in wire order, client_assertion and udap included.</summary>
    public List<KeyValuePair<string, string>> Form { get; set; } = [];

    /// <summary>The signed Authentication Token, also present in <see cref="Form"/>.</summary>
    public string? ClientAssertion { get; set; }

    /// <summary>Names of the Authorization Extension Objects signed into the client assertion.</summary>
    public List<string> ExtensionNames { get; set; } = [];

    public DateTime BuiltAtUtc { get; set; }
}

/// <summary>The PAR endpoint's answer.</summary>
public class PushedAuthorizationResult
{
    public int StatusCode { get; set; }

    public string? ReasonPhrase { get; set; }

    /// <summary>The response body as received.</summary>
    public string? Raw { get; set; }

    public string? RequestUri { get; set; }

    public int? ExpiresIn { get; set; }

    public string? Error { get; set; }

    public string? ErrorDescription { get; set; }

    /// <summary>Response headers, one "name: value" per line.</summary>
    public string? Headers { get; set; }

    public DateTime ReceivedAtUtc { get; set; }

    /// <summary>A transport failure or anything else that kept a response from arriving.</summary>
    public string? Failure { get; set; }

    public bool IsError => Failure != null || Error != null || StatusCode is < 200 or > 299 || string.IsNullOrEmpty(RequestUri);

    public DateTime? ExpiresAtUtc => ExpiresIn is > 0 ? ReceivedAtUtc.AddSeconds(ExpiresIn.Value) : null;
}

/// <summary>The pushed request for the flow in progress. Kept in app state so it survives the redirect to the server and back.</summary>
public class PushedAuthorizationState
{
    /// <summary>Push the authorization request before sending the browser to the authorization endpoint.</summary>
    public bool Enabled { get; set; }

    /// <summary>The <c>aud</c> chosen for the client assertion; empty means the PAR endpoint.</summary>
    public string? Audience { get; set; }

    public PushedAuthorizationRequestModel? Request { get; set; }

    public PushedAuthorizationResult? Result { get; set; }

    /// <summary>When the request_uri was sent to the authorization endpoint. It is single use.</summary>
    public DateTime? SentToAuthorizeAtUtc { get; set; }
}
