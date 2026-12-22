#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Playwright;
using Xunit.Abstractions;

namespace UdapEd.E2E;

/// <summary>
/// Drives UdapEd through UDAP discovery, dynamic client registration for authorization_code, the authorization
/// server's sign-in and consent pages, and the code-for-token exchange against the deployed FhirLabs servers.
/// </summary>
public class AuthorizationCodeTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [E2EFact]
    public Task Register_Sign_In_And_Get_Access_Token() =>
        RunAsync(nameof(Register_Sign_In_And_Get_Access_Token), pushed: false);

    /// <summary>
    /// The same flow with a Pushed Authorization Request (RFC 9126): the authorization request goes to the
    /// server's PAR endpoint first, and the browser carries only client_id and request_uri.
    /// </summary>
    [E2EFact]
    public Task Register_Push_Sign_In_And_Get_Access_Token() =>
        RunAsync(nameof(Register_Push_Sign_In_And_Get_Access_Token), pushed: true);

    private async Task RunAsync(string testName, bool pushed)
    {
        var certificate = await E2ECertificate.EnsureAsync(output.WriteLine);
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            await ui.DiscoverAsync();
            output.WriteLine($"Discovered UDAP metadata for {E2ESettings.FhirBaseUrl} in {E2ESettings.Community}");

            // Registration: authorization_code with user-level scopes, which selects the B2B page as redirect URI.
            var clientId = await ui.RegisterAsync(certificate, "authorization_code", E2ESettings.AuthorizationCodeSan,
                () => ui.SelectAsync(ui.Hook("registration-scope-level", ui.FieldLabeled("Level")), "user"));
            output.WriteLine($"Registered client_id {clientId} for {E2ESettings.AuthorizationCodeSan}");

            // Authorize: build the request and send the browser to the authorization server.
            await ui.NavigateAsync("udapBusinessToBusiness", "client-select");
            await ui.SelectAsync("client-select", clientId);

            if (pushed)
            {
                // Only available when the server's signed metadata has a PAR endpoint.
                // The switch sits above the step panels, and once the page has scrolled it can lie under the app bar,
                // where a forced click lands on the bar instead. Clicking it in the DOM does not depend on position.
                var parSwitch = ui.CheckBoxOf("authorize-par-switch");
                await Assertions.Expect(parSwitch).ToBeEnabledAsync();
                await parSwitch.EvaluateAsync("e => e.click()");
                await Assertions.Expect(parSwitch).ToBeCheckedAsync();

                // With PAR one step builds the authorization request, signs for it and pushes it.
                await Assertions.Expect(ui.ByTestId("b2b-step-code-request")).ToHaveCountAsync(0);
                await ui.ExpandAsync("b2b-step-par");
                // SSRAA 2.0 requires PKCE (S256); the authorization server rejects an authorize request without it.
                await ui.CheckAsync(ui.CheckBoxOf("b2b-code-pkce"));
                await ui.ByTestId("b2b-par-build").First.ClickAsync();
                // The client assertion is signed by a server round trip.
                await ui.WaitForTextAsync("b2b-par-request", "POST ");
                // The request's parameters are field values, not text, so look at the fields.
                await page.WaitForFunctionAsync(
                    "() => [...document.querySelectorAll(\"[data-testid='b2b-par-parameters'] input\")]" +
                    ".some(e => (e.value || '').includes('code_challenge='))",
                    null,
                    new PageWaitForFunctionOptions { Timeout = 60_000 });
                await ui.ByTestId("b2b-par-push").First.ClickAsync();
                var requestUri = await ui.WaitForTextAsync("b2b-par-request-uri", "urn:ietf:params:oauth:request_uri:");
                output.WriteLine($"Pushed the authorization request; the server answered with {requestUri.Trim()}");
            }
            else
            {
                await ui.ExpandAsync("b2b-step-code-request");
                // SSRAA 2.0 requires PKCE (S256); the authorization server rejects an authorize request without it.
                await ui.CheckAsync(ui.Either(ui.CheckBoxOf("b2b-code-pkce"), ui.CheckBoxLabeled("Enable PKCE")));
                await ui.Hook("b2b-code-build-authorize",
                    page.GetByRole(AriaRole.Button, new PageGetByRoleOptions { Name = "Build Access Code Request" })).ClickAsync();
            }

            var launchPanel = ui.Hook("b2b-step-code-launch", ui.PanelTitled("5. Run Authorize Code Request"));
            await ui.ExpandAsync(launchPanel);
            var launch = ui.Hook("b2b-code-launch",
                launchPanel.GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Run Authorize Code Request" }));
            await Assertions.Expect(launch).ToBeEnabledAsync();
            await launch.ClickAsync();

            // Sign in with one of the authorization server's test accounts, then allow consent if it is asked.
            await ui.SignInWithTestAccountAsync();
            output.WriteLine("Signed in at the authorization server with a test account");

            var allow = page.Locator("button[name='Input.Button' i][value='yes']");
            var tokenRequestPanel = ui.Hook("b2b-step-code-token-request", ui.PanelTitled("6. Build Access Token Request"));
            var backInUdapEd = ui.Hook("b2b-code-build-token-request",
                tokenRequestPanel.GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Build Access Token Request" }));
            await allow.Or(backInUdapEd).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            if (await allow.IsVisibleAsync())
            {
                output.WriteLine("Allowing consent");
                await allow.ClickAsync();
            }

            // Back in UdapEd with the authorization code: exchange it for tokens.
            await backInUdapEd.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            Assert.Contains("code=", page.Url);
            output.WriteLine("Returned to UdapEd with an authorization code");

            await ui.ExpandAsync(tokenRequestPanel);
            await backInUdapEd.ClickAsync();
            // The signed client assertion is built by a server round trip; Get Access Token sends it.
            await ui.WaitForTextAsync(tokenRequestPanel, "client_assertion=ey");

            var token = await ui.GetAccessTokenAsync();
            Assert.Contains("access_token", token);
            output.WriteLine(pushed
                ? "Received an access token after a pushed authorization request"
                : "Received an access token for the authorization_code registration");

            // Sign out at the data holder: the server ends the login session and sends the browser back to this
            // page, which the registration named in post_logout_redirect_uris. A deploy without the button, or a
            // token response without an identity token, leaves this out.
            var signOut = ui.ByTestId("b2b-data-holder-sign-out").First;

            if (await signOut.CountAsync() > 0 && await signOut.IsEnabledAsync())
            {
                var visited = new List<string>();
                page.FrameNavigated += (_, frame) =>
                {
                    if (frame == page.MainFrame)
                    {
                        visited.Add(frame.Url.Split('?')[0]);
                    }
                };

                await signOut.ClickAsync();
                await page.WaitForURLAsync(
                    url => url.Contains("/udapBusinessToBusiness") && !url.Contains("code="),
                    new PageWaitForURLOptions { Timeout = 120_000 });
                await ui.ByTestId("client-select").First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

                output.WriteLine($"Signed out at the data holder by way of {string.Join(" -> ", visited)}");
                Assert.Contains(visited, url => !url.StartsWith(E2ESettings.UdapEdUrl!, StringComparison.OrdinalIgnoreCase));
                await Assertions.Expect(ui.ByTestId("b2b-data-holder-sign-out-error")).ToHaveCountAsync(0);
            }
            else
            {
                output.WriteLine(await signOut.CountAsync() == 0
                    ? "No sign-out button on this deploy"
                    : "The token response had no identity token, so sign out at the data holder is not offered");
            }
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, testName);
            throw;
        }
    }
}
