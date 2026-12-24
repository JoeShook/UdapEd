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

    public static bool IsAt(string url, string udapEdUrl) => url.StartsWith(udapEdUrl, StringComparison.OrdinalIgnoreCase);
}
