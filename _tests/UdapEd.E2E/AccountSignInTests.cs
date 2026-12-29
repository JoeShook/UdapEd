#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Microsoft.Playwright;
using Xunit.Abstractions;

namespace UdapEd.E2E;

/// <summary>
/// Signing in to UdapEd through the accounts server as a person who is not an administrator, and the accounts
/// server's own pages on the way: creating an account, confirming the address, and a forgotten password.
/// </summary>
/// <remarks>
/// Two ways to run, by what the environment offers:
/// <list type="bullet">
/// <item>A mail inbox the test can read (<see cref="IAccountMailbox"/>; Mailpit, <c>UDAPED_MAILPIT_URL</c>): a new account is made each run and
/// the whole path is walked, forgotten password included. This is the local run.</item>
/// <item>An account that already exists (<c>UDAPED_ACCOUNT_EMAIL</c>, <c>UDAPED_ACCOUNT_PASSWORD</c>): sign in and
/// out only. This is the run against a deployed UdapEd, where the test cannot read anyone's mail.</item>
/// </list>
/// </remarks>
[Trait("Category", "AccountSignIn")]
public class AccountSignInTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [MailboxFact]
    public async Task A_New_Person_Creates_An_Account_Signs_In_And_Recovers_A_Forgotten_Password()
    {
        var mailbox = E2ESettings.AccountMailbox!;
        var page = await browser.NewPageAsync();
        var email = $"regression-{DateTime.UtcNow:yyyyMMdd-HHmmss}@udaped.dev.localhost";
        var firstPassword = "first " + Guid.NewGuid().ToString("N");
        var secondPassword = "second " + Guid.NewGuid().ToString("N");

        try
        {
            var accounts = await AccountsOriginAsync(page);
            output.WriteLine($"UdapEd {E2ESettings.UdapEdUrl} signs people in at {accounts}; the new account is {email}");

            // A visitor to the certificate pages is asked to sign in or create an account, and takes the second.
            // Nobody can sign in with the new account until its address is confirmed.
            await page.GotoAsync("/tools/certificates/ssraa", new PageGotoOptions { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90_000 });
            await page.GetByTestId("certificates-create-account").ClickAsync(new LocatorClickOptions { Timeout = 120_000 });
            await page.GetByTestId("register-name").FillAsync("Regression Person");
            await page.GetByTestId("register-email").FillAsync(email);
            await page.GetByTestId("register-password").FillAsync(firstPassword);
            await page.GetByTestId("register-password-again").FillAsync(firstPassword);
            await page.GetByTestId("register-submit").ClickAsync();
            await Assertions.Expect(page.GetByTestId("register-sent")).ToBeVisibleAsync();

            await ExpectRefusedAsync(page, email, firstPassword);
            output.WriteLine("Before the address is confirmed, sign-in is refused.");

            // The link in the email confirms the address and offers the way back to UdapEd. Taking it asks for
            // the new password once and ends on the page the person started from, signed in.
            await page.GotoAsync(await mailbox.LinkAsync(email, "ConfirmEmail", alreadyRead: 0));

            // The link alone confirms nothing: the page asks for the password the account was created with.
            await page.GetByTestId("confirm-password").FillAsync(firstPassword);
            await page.GetByTestId("confirm-submit").ClickAsync();
            await Assertions.Expect(page.GetByTestId("confirm-ok")).ToBeVisibleAsync();
            await page.GetByTestId("confirm-continue").ClickAsync();
            await page.GetByTestId("login-email").FillAsync(email);
            await page.GetByTestId("login-password").FillAsync(firstPassword);
            await page.GetByTestId("login-submit").ClickAsync();
            await AccountSignIn.ReturnToUdapEdAsync(page, E2ESettings.UdapEdUrl!);
            await page.WaitForURLAsync(url => url.StartsWith($"{E2ESettings.UdapEdUrl}/tools/certificates/ssraa", StringComparison.OrdinalIgnoreCase), new PageWaitForURLOptions { Timeout = 60_000 });
            output.WriteLine("Confirming the address led back to the UdapEd page the person started from.");

            // Not an administrator, and the certificate pages open.
            await ExpectSignedInAsNonAdministratorAsync(page, email);

            await SignOutAsync(page);

            // Forgotten password: ask for the link, follow it, choose a new password.
            await page.GotoAsync($"{accounts}/Account/ForgotPassword");
            await page.GetByTestId("forgot-email").FillAsync(email);
            await page.GetByTestId("forgot-submit").ClickAsync();
            await Assertions.Expect(page.GetByTestId("forgot-sent")).ToBeVisibleAsync();

            await page.GotoAsync(await mailbox.LinkAsync(email, "ResetPassword", alreadyRead: 1));
            await page.GetByTestId("reset-password").FillAsync(secondPassword);
            await page.GetByTestId("reset-password-again").FillAsync(secondPassword);
            await page.GetByTestId("reset-submit").ClickAsync();
            await Assertions.Expect(page.GetByTestId("reset-done")).ToBeVisibleAsync();

            // The old password no longer works; the new one does.
            await ExpectRefusedAsync(page, email, firstPassword);
            await SignInAsync(page, email, secondPassword);
            await ExpectSignedInAsNonAdministratorAsync(page, email);
            await SignOutAsync(page);
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(A_New_Person_Creates_An_Account_Signs_In_And_Recovers_A_Forgotten_Password));
            throw;
        }
    }

    [AccountFact]
    public async Task A_Person_Who_Is_Not_An_Administrator_Signs_In_And_Out()
    {
        var page = await browser.NewPageAsync();

        try
        {
            await AccountsOriginAsync(page);
            await SignInAsync(page, E2ESettings.AccountEmail!, E2ESettings.AccountPassword!);
            await ExpectSignedInAsNonAdministratorAsync(page, E2ESettings.AccountEmail!);
            await SignOutAsync(page);
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(A_Person_Who_Is_Not_An_Administrator_Signs_In_And_Out));
            throw;
        }
    }

    /// <summary>Where UdapEd sends people to sign in: the origin of the page its sign-in address leads to.</summary>
    private static async Task<string> AccountsOriginAsync(IPage page)
    {
        var account = await AccountAsync(page);
        Assert.True(account.GetProperty("signInAvailable").GetBoolean(), $"{E2ESettings.UdapEdUrl} has no sign-in: it is not connected to an accounts server.");

        await page.GotoAsync("/account/sign-in?returnUrl=%2F");
        await page.GetByTestId("login-email").WaitForAsync();

        return new Uri(page.Url).GetLeftPart(UriPartial.Authority);
    }

    /// <summary>A sign-in that must go through.</summary>
    private static Task SignInAsync(IPage page, string email, string password) =>
        AccountSignIn.SignInAsync(page, E2ESettings.UdapEdUrl!, email, password);

    /// <summary>A sign-in that must be refused: the browser stays on the sign-in page and UdapEd has no session.</summary>
    private static async Task ExpectRefusedAsync(IPage page, string email, string password)
    {
        await AccountSignIn.SubmitAsync(page, E2ESettings.UdapEdUrl!, email, password);
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        Assert.False(AccountSignIn.IsAt(page.Url, E2ESettings.UdapEdUrl!), "Sign-in went through with a password that must be refused.");
        await Assertions.Expect(page.GetByTestId("login-email")).ToBeVisibleAsync();
        Assert.False((await AccountAsync(page)).TryGetProperty("signedIn", out var signedIn) && signedIn.GetBoolean(), "UdapEd reports a session after a refused sign-in.");
    }

    private async Task ExpectSignedInAsNonAdministratorAsync(IPage page, string email)
    {
        var account = await AccountAsync(page);
        Assert.True(account.GetProperty("signedIn").GetBoolean(), "UdapEd does not report a session after sign-in.");
        Assert.False(account.TryGetProperty("isAdmin", out var admin) && admin.GetBoolean(), $"{email} must not be an administrator of UdapEd.");

        // The administrator's addresses do not exist for this person.
        var keys = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/api/admin/sigyll-keys");
        Assert.Equal(404, keys.Status);

        // The name menu is in the bar, and the certificate pages are open rather than asking for sign-in.
        await page.GotoAsync("/tools/certificates", new PageGotoOptions { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90_000 });
        await Assertions.Expect(page.GetByTestId("toolbar-account")).ToBeVisibleAsync(new LocatorAssertionsToBeVisibleOptions { Timeout = 120_000 });
        await Assertions.Expect(page.GetByTestId("certificates-sign-in")).ToHaveCountAsync(0);
        output.WriteLine($"{email} is signed in to UdapEd and is not an administrator.");
    }

    /// <summary>Sign out from the name menu in UdapEd's bar; the accounts server may ask once to confirm.</summary>
    private async Task SignOutAsync(IPage page)
    {
        await page.GotoAsync("/", new PageGotoOptions { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90_000 });
        await page.GetByTestId("toolbar-account").ClickAsync(new LocatorClickOptions { Timeout = 120_000 });
        await page.GetByTestId("toolbar-sign-out").ClickAsync();

        var confirm = page.GetByTestId("sign-out-confirm");
        var signIn = page.GetByTestId("toolbar-sign-in");
        await confirm.Or(signIn).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

        if (await confirm.IsVisibleAsync())
        {
            await confirm.ClickAsync();
            await page.WaitForURLAsync(url => url.StartsWith(E2ESettings.UdapEdUrl!, StringComparison.OrdinalIgnoreCase), new PageWaitForURLOptions { Timeout = 60_000 });
        }

        Assert.False((await AccountAsync(page)).TryGetProperty("signedIn", out var signedIn) && signedIn.GetBoolean(), "UdapEd still reports a session after sign-out.");

        // The accounts server's own session ended too: UdapEd's sign-in address asks for the password again.
        await page.GotoAsync("/account/sign-in?returnUrl=%2F");
        await Assertions.Expect(page.GetByTestId("login-email")).ToBeVisibleAsync();
        output.WriteLine("Signed out of UdapEd and of the accounts server.");
    }

    /// <summary>What UdapEd says about who is signed in, asked with the browser's own cookies.</summary>
    private static async Task<JsonElement> AccountAsync(IPage page)
    {
        var response = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/api/account");
        Assert.True(response.Ok, $"api/account answered {response.Status}.");

        return (await response.JsonAsync())!.Value;
    }
}

/// <summary>A test that reads the accounts server's emails. Skipped unless UDAPED_URL is set and there is a mailbox to read (UDAPED_MAILPIT_URL).</summary>
public sealed class MailboxFactAttribute : FactAttribute
{
    public MailboxFactAttribute()
    {
        if (E2ESettings.UdapEdUrl == null || E2ESettings.AccountMailbox == null)
        {
            Skip = "Set UDAPED_URL, and UDAPED_MAILPIT_URL to the Mailpit inbox the accounts server sends to (http://localhost:8025), to run this test.";
        }
    }
}

/// <summary>A test that signs in with an account that already exists. Skipped unless UDAPED_URL, UDAPED_ACCOUNT_EMAIL and UDAPED_ACCOUNT_PASSWORD are set.</summary>
public sealed class AccountFactAttribute : FactAttribute
{
    public AccountFactAttribute()
    {
        if (E2ESettings.UdapEdUrl == null || E2ESettings.AccountEmail == null || E2ESettings.AccountPassword == null)
        {
            Skip = "Set UDAPED_URL, UDAPED_ACCOUNT_EMAIL and UDAPED_ACCOUNT_PASSWORD (an account that is not an administrator and has no second step) to run this test.";
        }
    }
}
