#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>Where an authorization endpoint sends the browser first.</summary>
public enum AuthorizeRedirectKind
{
    /// <summary>The server's own step that signs the user in from the identity token it verified at the PAR endpoint.</summary>
    IdentityTokenSignIn,

    LoginPage,

    ConsentPage,

    /// <summary>Back to the app with an authorization code: nothing left to ask the user.</summary>
    BackToClient,

    /// <summary>Back to the app, or to the server's error page, with an error.</summary>
    Error,

    /// <summary>Another site, such as an identity provider the server sends the user to.</summary>
    AnotherSite,

    Unknown
}

/// <summary>
/// What the first redirect from an authorization endpoint says about what the server decided. The redirect is
/// captured without being followed, and with no cookies, so this is what a user with no session there would get.
/// It reads the address only: page names differ between servers, so an unfamiliar one is reported as unknown.
/// </summary>
/// <param name="Summary">One line, for the flow diagram.</param>
/// <param name="Detail">A sentence or two, for the panel that shows the redirect.</param>
public sealed record AuthorizeRedirectReading(AuthorizeRedirectKind Kind, string Summary, string Detail)
{
    public static AuthorizeRedirectReading? Read(string? redirectUrl, string? authorizeEndpoint, bool identityTokenSent)
    {
        if (string.IsNullOrWhiteSpace(redirectUrl))
        {
            return null;
        }

        Uri.TryCreate(authorizeEndpoint, UriKind.Absolute, out var server);

        // On Linux a bare path such as /Account/Login parses as an absolute file URI, so only http(s) counts as absolute.
        if (!Uri.TryCreate(redirectUrl, UriKind.Absolute, out var target) ||
            (target.Scheme != Uri.UriSchemeHttps && target.Scheme != Uri.UriSchemeHttp))
        {
            if (server == null || !Uri.TryCreate(server, redirectUrl, out target))
            {
                return null;
            }
        }

        var path = target.AbsolutePath;
        var query = ParseQuery(target.Query);
        var atServer = server == null || string.Equals(target.Host, server.Host, StringComparison.OrdinalIgnoreCase);

        if (!atServer)
        {
            if (query.TryGetValue("error", out var error))
            {
                return new(AuthorizeRedirectKind.Error, $"302 back to the app with error {error}",
                    $"The server refused the request and sends the browser back to the app with error \"{error}\".");
            }

            if (query.ContainsKey("code"))
            {
                return new(AuthorizeRedirectKind.BackToClient, "302 back to the app with a code",
                    "The server had nothing to ask the user and sends the browser straight back to the app with an authorization code.");
            }

            return new(AuthorizeRedirectKind.AnotherSite, $"302 to {target.Host}",
                $"The server sends the browser to another site, {target.Host}: for example an identity provider where the user signs in.");
        }

        if (Has(path, "useridtoken", "id_token", "idtoken"))
        {
            return new(AuthorizeRedirectKind.IdentityTokenSignIn, $"302 to {path}, not the login page",
                $"The server sends the browser to {path}: its step that signs the user in from the identity token it verified with the pushed request. The user will not see a login page.");
        }

        if (Has(path, "login", "logon", "signin", "sign-in"))
        {
            return identityTokenSent
                ? new(AuthorizeRedirectKind.LoginPage, $"302 to {path}, the login page",
                    $"The server sends the browser to {path}, its login page. It did not sign the user in from the identity token: it may not accept one, or could not match the user to its own records.")
                : new(AuthorizeRedirectKind.LoginPage, $"302 to {path}, the login page",
                    $"The server sends the browser to {path}, its login page, where the user signs in.");
        }

        if (Has(path, "consent"))
        {
            return new(AuthorizeRedirectKind.ConsentPage, $"302 to {path}, the consent page",
                $"The server sends the browser to {path}, its consent page.");
        }

        if (Has(path, "error"))
        {
            return new(AuthorizeRedirectKind.Error, $"302 to {path}, an error page",
                $"The server sends the browser to {path}, an error page: it refused the request.");
        }

        return new(AuthorizeRedirectKind.Unknown, $"302 to {path}",
            $"The server sends the browser to {path}. UdapEd does not recognise this page, so it cannot say what the server decided.");
    }

    private static bool Has(string path, params string[] words) =>
        words.Any(word => path.Contains(word, StringComparison.OrdinalIgnoreCase));

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            values[Uri.UnescapeDataString(parts[0])] = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty;
        }

        return values;
    }
}
