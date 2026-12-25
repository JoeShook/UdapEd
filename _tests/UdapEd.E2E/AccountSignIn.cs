#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Playwright;

namespace UdapEd.E2E;

/// <summary>Signing in to a UdapEd through the accounts server it sends people to.</summary>
public static class AccountSignIn
{
    /// <summary>Signs in and waits until the browser is back at that UdapEd, with a session there.</summary>
    public static async Task SignInAsync(IPage page, string udapEdUrl, string email, string password)
    {
        await SubmitAsync(page, udapEdUrl, email, password);
        await ReturnToUdapEdAsync(page, udapEdUrl);
    }

    /// <summary>
    /// Waits, after the sign-in form was sent, until the browser is back at that UdapEd. On the way the accounts
    /// server may offer the account a passkey of its own; the test says "not now".
    /// </summary>
    public static async Task ReturnToUdapEdAsync(IPage page, string udapEdUrl)
    {
        await page.WaitForURLAsync(url => IsAt(url, udapEdUrl) || IsPasskeyOffer(url), new PageWaitForURLOptions { Timeout = 60_000 });

        if (IsPasskeyOffer(page.Url))
        {
            await page.GetByTestId("security-skip").ClickAsync();
        }

        await page.WaitForURLAsync(url => IsAt(url, udapEdUrl), new PageWaitForURLOptions { Timeout = 60_000 });
    }

    /// <summary>
    /// Starts at UdapEd's sign-in address and sends the accounts server's sign-in form. Where the browser ends up
    /// says how it went: back at UdapEd, or still on the sign-in page.
    /// </summary>
    public static async Task SubmitAsync(IPage page, string udapEdUrl, string email, string password)
    {
        await page.GotoAsync($"{udapEdUrl}/account/sign-in?returnUrl=%2F");
        await page.GetByTestId("login-email").FillAsync(email);
        await page.GetByTestId("login-password").FillAsync(password);
        await page.GetByTestId("login-submit").ClickAsync();
    }

    /// <summary>
    /// Signs the browser in to the UdapEd under test: with the sign-in form of its accounts server, or, for a UdapEd
    /// started by its own test host (<see cref="E2ESettings.SignInHeader"/>), by sending the header that names the
    /// person with every request to that UdapEd and to nowhere else.
    /// </summary>
    public static async Task SignInToUdapEdUnderTestAsync(IPage page)
    {
        var udapEdUrl = E2ESettings.UdapEdUrl!;

        if (E2ESettings.SignInHeader is { } header)
        {
            await page.Context.RouteAsync(url => IsAt(url, udapEdUrl), route => route.ContinueAsync(new RouteContinueOptions
            {
                Headers = new Dictionary<string, string>(route.Request.Headers) { [header.Key] = header.Value }
            }));

            return;
        }

        await SignInAsync(page, udapEdUrl, E2ESettings.CertificateIssuerEmail!, E2ESettings.CertificateIssuerPassword!);
    }

    /// <summary>False when there is neither an account nor a test host's header to sign in with.</summary>
    public static bool CanSignInToUdapEdUnderTest =>
        E2ESettings.SignInHeader != null || (E2ESettings.CertificateIssuerEmail != null && E2ESettings.CertificateIssuerPassword != null);

    /// <summary>What a request made outside the page (not through the browser's own loading) needs to be the same person.</summary>
    public static IEnumerable<KeyValuePair<string, string>> HeadersOutsideThePage =>
        E2ESettings.SignInHeader is { } header ? [header] : [];

    public static bool IsAt(string url, string udapEdUrl) => url.StartsWith(udapEdUrl, StringComparison.OrdinalIgnoreCase);

    /// <summary>The accounts server's page that offers a passkey on the way in from a password.</summary>
    private static bool IsPasskeyOffer(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var address) && address.AbsolutePath.Equals("/Account/Security", StringComparison.OrdinalIgnoreCase);
}
