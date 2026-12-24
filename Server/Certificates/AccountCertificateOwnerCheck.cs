#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Session;
using Microsoft.Extensions.Options;

namespace UdapEd.Server.Certificates;

/// <summary>
/// A person's own client certificate is theirs, not the browser's. The session remembers whose it is, and
/// this drops it from the session at the first request that is not from that person: they signed out
/// somewhere else, their sign-in ran out, or someone else signed in in the same browser.
/// <para>
/// It costs nothing where there is nothing to guard. A request without the session cookie has no session to
/// look in, and a session whose certificate came from a file or a packaged test certificate is left alone.
/// Nothing is read from the database.
/// </para>
/// Goes after the session and after authentication: it needs both.
/// </summary>
public sealed class AccountCertificateOwnerCheck(RequestDelegate next, IOptions<SessionOptions> session)
{
    private readonly string _cookie = session.Value.Cookie.Name ?? SessionDefaults.CookieName;

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Cookies.ContainsKey(_cookie))
        {
            await context.Session.LoadAsync(context.RequestAborted);

            var signedIn = context.User.Identity?.IsAuthenticated == true;
            var issuer = signedIn ? context.User.FindFirst("iss")?.Value : null;
            var subject = signedIn ? context.User.FindFirst("sub")?.Value : null;

            if (!context.Session.ClientCertificateMayStay(issuer, subject))
            {
                context.Session.ClearClientCertificate();
            }
        }

        await next(context);
    }
}

public static class AccountCertificateOwnerCheckSetup
{
    public static IApplicationBuilder UseAccountCertificateOwnerCheck(this IApplicationBuilder app) =>
        app.UseMiddleware<AccountCertificateOwnerCheck>();
}
