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
    /// UdapEd's host becomes a client of the identity provider by registering itself with UDAP. This checks what
    /// the host sent and what came back: a software statement signed with the community's kind of key (ML-DSA in
    /// the post-quantum community), this host's own redirect URI in it, and an identity token issued to the
    /// client that registration produced.
    /// </summary>
    [E2EFact]
    public async Task Host_Registers_At_Identity_Provider_With_Udap_And_Gets_An_Identity_Token()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            var (provider, udapCommunity) = await FirstIdentityProviderAsync(page);
            if (provider == null || udapCommunity == null)
            {
                output.WriteLine($"{E2ESettings.UdapEdUrl} has no identity provider it registers at with UDAP; nothing to test.");
                return;
            }

            // The host starts the sign-in: it registers, then sends the browser to the identity provider.
            await page.GotoAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider/SignIn?name={Uri.EscapeDataString(provider)}&returnPath=/udapConsumer");
            await ui.SignInWithTestAccountAsync();

            var allow = page.Locator("button[name='Input.Button' i][value='yes']");
            var signedIn = ui.ByTestId("consumer-idp-signed-in").First;
            await allow.Or(signedIn).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            if (await allow.IsVisibleAsync())
            {
                await allow.ClickAsync();
            }

            await signedIn.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

            // What the host holds for this browser session.
            var response = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider/Current");
            Assert.True(response.Ok, $"IdentityProvider/Current answered {response.Status}.");
            using var status = JsonDocument.Parse(await response.TextAsync());
            var signIn = status.RootElement.GetProperty("signIn");
            Assert.True(signIn.ValueKind == JsonValueKind.Object, $"No sign-in is held: {status.RootElement}");

            var udap = signIn.GetProperty("udap");
            Assert.True(udap.ValueKind == JsonValueKind.Object, "The host signed in without a UDAP registration.");
            Assert.Equal(udapCommunity, udap.GetProperty("community").GetString());
            Assert.InRange(udap.GetProperty("registrationStatus").GetInt32(), 200, 201);
            Assert.False(string.IsNullOrWhiteSpace(udap.GetProperty("anchor").GetString()), "No trust anchor is reported.");

            var clientId = udap.GetProperty("clientId").GetString();
            Assert.False(string.IsNullOrWhiteSpace(clientId), "The registration has no client_id.");
            Assert.Equal(clientId, signIn.GetProperty("clientId").GetString());

            // The software statement the host posted.
            var softwareStatement = udap.GetProperty("softwareStatement").GetString();
            Assert.False(string.IsNullOrWhiteSpace(softwareStatement), "No software statement is reported.");

            using var header = JsonDocument.Parse(DecodePart(softwareStatement!, 0));
            var algorithm = header.RootElement.GetProperty("alg").GetString();
            Assert.True(header.RootElement.GetProperty("x5c").GetArrayLength() > 0, "The software statement has no x5c.");
            if (udapCommunity.Contains("pqc", StringComparison.OrdinalIgnoreCase))
            {
                Assert.StartsWith("ML-DSA-", algorithm);
            }
            output.WriteLine($"Registered in {udapCommunity} as {clientId}; the software statement is signed with {algorithm}");

            using var statement = JsonDocument.Parse(DecodePayload(softwareStatement!));
            var claims = statement.RootElement;
            Assert.Equal(claims.GetProperty("iss").GetString(), claims.GetProperty("sub").GetString());
            Assert.Contains($"{E2ESettings.UdapEdUrl}/IdentityProvider/Callback",
                claims.GetProperty("redirect_uris").EnumerateArray().Select(u => u.GetString()));
            Assert.Contains("authorization_code", claims.GetProperty("grant_types").EnumerateArray().Select(g => g.GetString()));
            Assert.Equal("private_key_jwt", claims.GetProperty("token_endpoint_auth_method").GetString());
            var scopes = (claims.GetProperty("scope").GetString() ?? string.Empty).Split(' ');
            Assert.Contains("openid", scopes);
            Assert.Contains("udap", scopes);

            // The identity token was issued by that identity provider to the client the registration produced.
            using var identity = JsonDocument.Parse(DecodePayload(signIn.GetProperty("idToken").GetString()!));
            var token = identity.RootElement;
            Assert.Equal(signIn.GetProperty("issuer").GetString(), token.GetProperty("iss").GetString());
            var audience = token.GetProperty("aud");
            var audiences = audience.ValueKind == JsonValueKind.Array
                ? audience.EnumerateArray().Select(a => a.GetString()).ToList()
                : [audience.GetString()];
            Assert.Contains(clientId, audiences);
            Assert.False(string.IsNullOrWhiteSpace(token.GetProperty("sub").GetString()));
            Assert.True(DateTimeOffset.FromUnixTimeSeconds(token.GetProperty("exp").GetInt64()) > DateTimeOffset.UtcNow,
                "The identity token has already expired.");
            output.WriteLine($"The identity token is from {token.GetProperty("iss").GetString()}, issued to {clientId}");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Host_Registers_At_Identity_Provider_With_Udap_And_Gets_An_Identity_Token));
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

    private static string DecodePayload(string jwt) => DecodePart(jwt, 1);

    private static string DecodePart(string jwt, int part)
    {
        var payload = jwt.Trim().Split('.')[part].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');

        return Encoding.UTF8.GetString(Convert.FromBase64String(payload));
    }
}
