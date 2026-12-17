#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using System.Text.Json;
using Microsoft.Playwright;
using Xunit.Abstractions;

namespace UdapEd.E2E;

/// <summary>
/// Drives the consumer-app flow where the user proves who they are at an identity provider first: sign in at the
/// identity provider from the Consumer page, then push an authorization request whose client assertion carries
/// the identity token in the udap-user-id-token extension.
/// </summary>
public class IdentityProviderSignInTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    private const string ExtensionName = "udap-user-id-token";

    [E2EFact]
    public async Task Sign_In_At_Identity_Provider_And_Push_Identity_Token()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            // The identity providers are part of the host's configuration. A UdapEd without any (or one built
            // before this flow existed) has nothing to drive.
            var (provider, udapCommunity) = await FirstIdentityProviderAsync(page);
            if (provider == null)
            {
                output.WriteLine($"{E2ESettings.UdapEdUrl} lists no identity providers; nothing to test.");
                return;
            }

            var certificate = await E2ECertificate.EnsureAsync(output.WriteLine);
            await ui.DiscoverAsync();

            // Registration: authorization_code with patient-level scopes, which selects the Consumer page as
            // redirect URI. It shares the authorization_code flow's subject alt name; each test registers anew.
            var clientId = await ui.RegisterAsync(certificate, "authorization_code", E2ESettings.AuthorizationCodeSan,
                () => ui.SelectAsync(ui.ByTestId("registration-scope-level").First, "patient"));
            output.WriteLine($"Registered client_id {clientId} for {E2ESettings.AuthorizationCodeSan}");

            await ui.NavigateAsync("udapConsumer", "client-select");

            // Sign in at the identity provider. The browser leaves UdapEd and comes back to the Consumer page.
            await ui.ByTestId($"consumer-idp-sign-in-{provider}").First.ClickAsync();
            await ui.SignInWithTestAccountAsync();
            output.WriteLine("Signed in at the identity provider with a test account");

            var signedIn = ui.ByTestId("consumer-idp-signed-in").First;
            var allow = page.Locator("button[name='Input.Button' i][value='yes']");
            await allow.Or(signedIn).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            if (await allow.IsVisibleAsync())
            {
                output.WriteLine("Allowing consent at the identity provider");
                await allow.ClickAsync();
            }

            await signedIn.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            await Assertions.Expect(ui.ByTestId("consumer-idp-error")).ToHaveCountAsync(0);
            output.WriteLine((await signedIn.InnerTextAsync()).Trim());

            if (udapCommunity != null)
            {
                // The app registered itself at the identity provider with UDAP; the card shows how.
                await ui.ByTestId("consumer-idp-udap-toggle").First.ClickAsync();
                var registration = await ui.WaitForTextAsync("consumer-idp-udap", "client_id");
                Assert.Contains(udapCommunity, registration);
                Assert.Matches("\"token_endpoint_auth_method\"\\s*:\\s*\"private_key_jwt\"", registration);
                output.WriteLine($"UdapEd registered itself at the identity provider with UDAP in {udapCommunity}");
            }

            // Authorize with a pushed request.
            await ui.ByTestId("client-select").First.WaitForAsync();
            await ui.SelectAsync("client-select", clientId);
            await ui.ExpandAsync("consumer-step-code-request");
            await ui.CheckAsync(ui.CheckBoxOf("consumer-code-pkce"));

            // Clicked in the DOM: the switch can lie under the app bar once the page has scrolled.
            var parSwitch = ui.CheckBoxOf("authorize-par-switch");
            await Assertions.Expect(parSwitch).ToBeEnabledAsync();
            if (!await parSwitch.IsCheckedAsync())
            {
                await parSwitch.EvaluateAsync("e => e.click()");
            }
            await Assertions.Expect(parSwitch).ToBeCheckedAsync();

            await ui.ByTestId("consumer-code-build-authorize").First.ClickAsync();
            await page.WaitForFunctionAsync(
                "() => [...document.querySelectorAll(\"[data-testid='consumer-step-code-request'] input, [data-testid='consumer-step-code-request'] textarea\")]" +
                ".some(e => (e.value || '').includes('response_type=code'))",
                null,
                new PageWaitForFunctionOptions { Timeout = 60_000 });

            await ui.ExpandAsync("consumer-step-par");
            await ui.WaitForTextAsync("consumer-par-page-extensions", ExtensionName);
            await ui.ByTestId("consumer-par-build").First.ClickAsync();
            // The client assertion is signed by a server round trip.
            await ui.WaitForTextAsync("consumer-par-request", "POST ");

            // The signed client assertion carries the identity token the identity provider issued.
            var assertion = await page.Locator("[data-testid='consumer-par-assertion'] .x5c-full").First.TextContentAsync();
            Assert.False(string.IsNullOrWhiteSpace(assertion), "No client assertion in the pushed request.");
            using var claims = JsonDocument.Parse(DecodePayload(assertion!));
            var extension = claims.RootElement.GetProperty("extensions").GetProperty(ExtensionName);
            Assert.Equal("1", extension.GetProperty("version").GetString());
            var idToken = extension.GetProperty("id_token").GetString();
            Assert.False(string.IsNullOrWhiteSpace(idToken), "The extension has no id_token.");

            using var identity = JsonDocument.Parse(DecodePayload(idToken!));
            Assert.False(string.IsNullOrWhiteSpace(identity.RootElement.GetProperty("sub").GetString()));
            output.WriteLine($"The client assertion carries {ExtensionName} with an identity token from " +
                             $"{identity.RootElement.GetProperty("iss").GetString()}");

            await ui.ByTestId("consumer-par-push").First.ClickAsync();
            var requestUri = await ui.WaitForTextAsync("consumer-par-request-uri", "urn:ietf:params:oauth:request_uri:");
            output.WriteLine($"Pushed the authorization request; the server answered with {requestUri.Trim()}");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Sign_In_At_Identity_Provider_And_Push_Identity_Token));
            throw;
        }
    }

    /// <summary>
    /// The name of the first identity provider the UdapEd under test offers, or null when it offers none, and
    /// the UDAP community UdapEd registers itself in there, if it does.
    /// </summary>
    private static async Task<(string? Name, string? UdapCommunity)> FirstIdentityProviderAsync(IPage page)
    {
        var response = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider");
        if (!response.Ok || !(response.Headers.TryGetValue("content-type", out var type) && type.Contains("json")))
        {
            return (null, null);
        }

        using var providers = JsonDocument.Parse(await response.TextAsync());

        if (providers.RootElement.ValueKind != JsonValueKind.Array || providers.RootElement.GetArrayLength() == 0)
        {
            return (null, null);
        }

        var first = providers.RootElement[0];

        return (first.GetProperty("name").GetString(),
            first.TryGetProperty("udapCommunity", out var community) && community.ValueKind == JsonValueKind.String
                ? community.GetString()
                : null);
    }

    private static string DecodePayload(string jwt)
    {
        var payload = jwt.Trim().Split('.')[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');

        return Encoding.UTF8.GetString(Convert.FromBase64String(payload));
    }
}
