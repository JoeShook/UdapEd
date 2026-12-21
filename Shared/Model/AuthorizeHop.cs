#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>One request in the chain that starts at the authorization endpoint, and what the server answered.</summary>
public class AuthorizeHop
{
    public string Method { get; set; } = "GET";

    /// <summary>The address requested, in full.</summary>
    public string Url { get; set; } = string.Empty;

    public int Status { get; set; }

    /// <summary>Where the answer redirects to, in full, when it is a redirect.</summary>
    public string? Location { get; set; }

    /// <summary>The names of the cookies the answer set. Their values are not kept.</summary>
    public List<string> Cookies { get; set; } = [];

    /// <summary>Why the redirect of this answer was not followed, when it was not.</summary>
    public string? NotFollowed { get; set; }

    public bool IsRedirect => Status is >= 300 and < 400 && Location != null;
}

public enum AuthorizeHopKind
{
    IdentityTokenSignIn,
    LoginPage,
    ConsentPage,
    BackToAuthorize,
    BackToClient,
    Error,
    AnotherSite,
    Page,
    Unknown
}

/// <summary>What one hop of the chain means, read from its addresses only.</summary>
/// <param name="Line">The request and its answer on one line, such as "GET /connect/authorize → 302 /consent".</param>
/// <param name="Note">A sentence on what the server did.</param>
public sealed record AuthorizeHopReading(AuthorizeHopKind Kind, string Line, string Note)
{
    public static AuthorizeHopReading Read(AuthorizeHop hop, string? authorizeEndpoint, bool identityTokenSent)
    {
        var from = PathOf(hop.Url);

        if (!hop.IsRedirect)
        {
            var line = $"{hop.Method} {from} → {hop.Status}";

            if (hop.Status is < 200 or >= 300)
            {
                return new(AuthorizeHopKind.Error, line, $"The server answered {hop.Status}.");
            }

            if (Has(from, "consent"))
            {
                return new(AuthorizeHopKind.ConsentPage, line,
                    "The consent page. The chain stops here: the server now waits for the user's answer, and only the user's browser can give it.");
            }

            if (Has(from, "login", "logon", "signin", "sign-in"))
            {
                return new(AuthorizeHopKind.LoginPage, line,
                    "The login page. The chain stops here: the server now waits for the user to sign in.");
            }

            return new(AuthorizeHopKind.Page, line, "A page for the user. The chain stops here.");
        }

        var to = PathOf(hop.Location!);
        var redirect = $"{hop.Method} {from} → {hop.Status} {to}";
        Uri.TryCreate(authorizeEndpoint, UriKind.Absolute, out var server);
        Uri.TryCreate(hop.Location, UriKind.Absolute, out var target);
        var atServer = server == null || target == null || string.Equals(target.Host, server.Host, StringComparison.OrdinalIgnoreCase);

        if (atServer && Has(to, "authorize"))
        {
            return new(AuthorizeHopKind.BackToAuthorize, redirect,
                hop.Cookies.Count != 0
                    ? "The server set its session cookie and sends the browser back to the authorization endpoint, now signed in."
                    : "The server sends the browser back to the authorization endpoint.");
        }

        var reading = AuthorizeRedirectReading.Read(hop.Location, authorizeEndpoint, identityTokenSent);

        var kind = reading?.Kind switch
        {
            AuthorizeRedirectKind.IdentityTokenSignIn => AuthorizeHopKind.IdentityTokenSignIn,
            AuthorizeRedirectKind.LoginPage => AuthorizeHopKind.LoginPage,
            AuthorizeRedirectKind.ConsentPage => AuthorizeHopKind.ConsentPage,
            AuthorizeRedirectKind.BackToClient => AuthorizeHopKind.BackToClient,
            AuthorizeRedirectKind.Error => AuthorizeHopKind.Error,
            AuthorizeRedirectKind.AnotherSite => AuthorizeHopKind.AnotherSite,
            _ => AuthorizeHopKind.Unknown
        };

        if (!atServer && target != null)
        {
            redirect = $"{hop.Method} {from} → {hop.Status} {target.Host}{to}";
        }

        return new(kind, redirect, reading?.Detail ?? "The server redirects the browser.");
    }

    private static string PathOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? uri.AbsolutePath
            : url.Split('?')[0];

    private static bool Has(string path, params string[] words) =>
        words.Any(word => path.Contains(word, StringComparison.OrdinalIgnoreCase));
}
