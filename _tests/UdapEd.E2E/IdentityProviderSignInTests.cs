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
/// identity provider from the Consumer page, push an authorization request whose client assertion carries the
/// identity token in the udap-user-id-token extension, then authorize with it and get an access token.
/// </summary>
public class IdentityProviderSignInTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    private const string ExtensionName = "udap-user-id-token";

    [E2EFact]
    public async Task Sign_In_At_Identity_Provider_Push_Identity_Token_And_Get_Access_Token()
    {
        var page = await browser.NewPageAsync();

        try
        {
            await PushIdentityTokenAndGetAccessTokenAsync(page, mustNotSignInAgain: false);
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Sign_In_At_Identity_Provider_Push_Identity_Token_And_Get_Access_Token));
            throw;
        }
    }

    /// <summary>
    /// The data holder's authorization server trusts the identity provider, so the identity token in the pushed
    /// request signs the user in there: the user signs in once, at the identity provider, and is never shown the
    /// data holder's sign-in page.
    /// </summary>
    [E2EFact]
    public async Task Identity_Token_In_Pushed_Request_Signs_The_User_In_At_The_Data_Holder_Without_A_Second_Sign_In()
    {
        if (!E2ESettings.DataHolderSignsInFromIdentityToken)
        {
            output.WriteLine("UDAPED_DATA_HOLDER_SIGNS_IN=0: the data holder is not expected to sign the user in from the identity token.");
            return;
        }

        var page = await browser.NewPageAsync();

        try
        {
            await PushIdentityTokenAndGetAccessTokenAsync(page, mustNotSignInAgain: true);
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Identity_Token_In_Pushed_Request_Signs_The_User_In_At_The_Data_Holder_Without_A_Second_Sign_In));
            throw;
        }
    }

    /// <summary>
    /// Sign in at the identity provider, push an authorization request that carries the identity token, authorize
    /// with it and get an access token. The browser starts with no session at the data holder. A data holder that
    /// trusts the identity provider signs the user in from the token; any other shows its sign-in page, which
    /// <paramref name="mustNotSignInAgain"/> turns into a failure.
    /// </summary>
    /// <summary>
    /// The data holder accepts the identity provider only at certain assurance levels (acr). A user below them is
    /// refused at the push, before the browser is sent anywhere.
    /// </summary>
    [E2EFact]
    public async Task Identity_Token_Below_The_Required_Assurance_Level_Is_Refused_At_The_Push()
    {
        if (string.IsNullOrEmpty(E2ESettings.RefusedIdentityProviderAccount))
        {
            output.WriteLine("UDAPED_IDP_REFUSED_ACCOUNT is not set: no account is expected to be refused.");
            return;
        }

        var page = await browser.NewPageAsync();

        try
        {
            await PushIdentityTokenAndGetAccessTokenAsync(page, mustNotSignInAgain: false,
                account: E2ESettings.RefusedIdentityProviderAccount, refusedWith: "acr is not accepted");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Identity_Token_Below_The_Required_Assurance_Level_Is_Refused_At_The_Push));
            throw;
        }
    }

    private async Task PushIdentityTokenAndGetAccessTokenAsync(IPage page, bool mustNotSignInAgain,
        string? account = null, string? refusedWith = null)
    {
        account ??= E2ESettings.IdentityProviderAccount;

        var ui = new UdapEdPage(page);

        // The identity providers are part of the host's configuration. A UdapEd without any (or one built
        // before this flow existed) has nothing to drive.
        var provider = await FirstIdentityProviderAsync(page);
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
        await ui.SelectAsync("client-select", clientId);

        // Sign in at the identity provider. The browser leaves UdapEd and comes back to the Consumer page.
        await ShowIdentitySignInAsync(ui, provider);
        await ui.ByTestId($"consumer-idp-sign-in-{provider}").First.ClickAsync();
        await ui.SignInWithTestAccountAsync(account);
        output.WriteLine($"Signed in at the identity provider with {account ?? "its first test account"}");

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

        // Authorize with a pushed request.
        await ui.ByTestId("client-select").First.WaitForAsync();
        await ui.SelectAsync("client-select", clientId);

        // Clicked in the DOM: the switch can lie under the app bar once the page has scrolled.
        var parSwitch = ui.CheckBoxOf("authorize-par-switch");
        await Assertions.Expect(parSwitch).ToBeEnabledAsync();
        if (!await parSwitch.IsCheckedAsync())
        {
            await parSwitch.EvaluateAsync("e => e.click()");
        }
        await Assertions.Expect(parSwitch).ToBeCheckedAsync();

        // With PAR one step builds the authorization request, signs for it and pushes it.
        await ui.ExpandAsync("consumer-step-par");
        await ui.CheckAsync(ui.CheckBoxOf("consumer-code-pkce"));
        await ui.WaitForTextAsync("consumer-par-page-extensions", ExtensionName);
        await ui.ByTestId("consumer-par-build").First.ClickAsync();
        // The client assertion is signed by a server round trip.
        await ui.WaitForTextAsync("consumer-par-request", "POST ");
        await page.WaitForFunctionAsync(
            "() => [...document.querySelectorAll(\"[data-testid='consumer-par-parameters'] input\")]" +
            ".some(e => (e.value || '').includes('response_type=code'))",
            null,
            new PageWaitForFunctionOptions { Timeout = 60_000 });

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

        if (refusedWith != null)
        {
            var refusal = await ui.WaitForTextAsync("consumer-par-response-error", refusedWith);
            await Assertions.Expect(ui.ByTestId("consumer-par-request-uri")).ToHaveCountAsync(0);
            output.WriteLine($"The server refused the pushed request: {refusal.Trim()} " +
                             $"(acr {(identity.RootElement.TryGetProperty("acr", out var acr) ? acr.GetString() : "absent")})");
            return;
        }

        var requestUri = await ui.WaitForTextAsync("consumer-par-request-uri", "urn:ietf:params:oauth:request_uri:");
        output.WriteLine($"Pushed the authorization request; the server answered with {requestUri.Trim()}");

        // Authorize with the pushed request. The pages the browser is sent to on the way are noted, without
        // their query strings.
        var visited = new List<string>();
        page.Request += (_, request) =>
        {
            if (request.IsNavigationRequest && Uri.TryCreate(request.Url, UriKind.Absolute, out var url))
            {
                visited.Add(url.GetLeftPart(UriPartial.Path));
            }
        };

        await ui.ExpandAsync("consumer-step-code-launch");
        var launch = ui.ByTestId("consumer-code-launch").First;
        await Assertions.Expect(launch).ToBeEnabledAsync();
        await launch.ClickAsync();

        // What comes next is the data holder's sign-in page, its consent page, or UdapEd with a code.
        var signInPage = page.Locator("button.sc-account, [data-test-account='true']").First;
        var backInUdapEd = ui.ByTestId("consumer-code-build-token-request").First;
        await signInPage.Or(allow).Or(backInUdapEd).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

        if (await signInPage.IsVisibleAsync())
        {
            if (mustNotSignInAgain)
            {
                Assert.Fail("The data holder's authorization server asked the user to sign in again, although the pushed " +
                            $"request carried an identity token from {identity.RootElement.GetProperty("iss").GetString()} " +
                            $"issued to {AudienceOf(identity.RootElement)}. It signs the user in from the token only " +
                            "when that issuer is one of its trusted identity services, signing the user in is switched on, " +
                            $"and any audiences it restricts the issuer to include this one. The browser was sent to:\n{string.Join("\n", visited)}");
            }

            await ui.SignInWithTestAccountAsync();
            output.WriteLine("Signed in at the data holder's authorization server with a test account");
        }
        else
        {
            output.WriteLine("The data holder signed the user in from the identity token: no second sign-in. " +
                             $"The browser was sent to:\n{string.Join("\n", visited)}");
        }

        await allow.Or(backInUdapEd).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
        if (await allow.IsVisibleAsync())
        {
            output.WriteLine("Allowing consent at the data holder");
            await allow.ClickAsync();
        }

        await backInUdapEd.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
        Assert.Contains("code=", page.Url);
        output.WriteLine("Returned to UdapEd with an authorization code");

        // The page reloaded on the way back and the identity provider sign-in was reported again. The pushed
        // request is the record of what was sent, so it is still there (and the flow diagram still marks it done).
        await ui.ExpandAsync("consumer-step-par");
        await ui.ByTestId("consumer-idp-signed-in").First.WaitForAsync(new LocatorWaitForOptions { Timeout = 60_000 });
        await ui.WaitForTextAsync("consumer-par-request-uri", requestUri.Trim());

        // Exchange the code for tokens.
        await ui.ExpandAsync("consumer-step-code-token-request");
        await backInUdapEd.ClickAsync();
        await ui.WaitForTextAsync("consumer-step-code-token-request", "client_assertion=ey");

        var token = await ui.GetAccessTokenAsync("consumer");
        Assert.Contains("access_token", token);
        output.WriteLine("Received an access token after the pushed request that carried the identity token");
    }

    private static string AudienceOf(JsonElement identityToken) =>
        identityToken.TryGetProperty("aud", out var audience)
            ? audience.ValueKind == JsonValueKind.Array
                ? string.Join(" ", audience.EnumerateArray().Select(a => a.GetString()))
                : audience.GetString() ?? string.Empty
            : string.Empty;

    /// <summary>
    /// The user builds the authorization request first and only then signs in at the identity provider. The
    /// browser leaves the page for that; the request built before must still be there to push afterwards.
    /// </summary>
    [E2EFact]
    public async Task Request_Built_Before_Identity_Provider_Sign_In_Is_Built_Again_And_Pushed()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            var provider = await FirstIdentityProviderAsync(page);
            if (provider == null)
            {
                output.WriteLine($"{E2ESettings.UdapEdUrl} lists no identity providers; nothing to test.");
                return;
            }

            var certificate = await E2ECertificate.EnsureAsync(output.WriteLine);
            await ui.DiscoverAsync();
            var clientId = await ui.RegisterAsync(certificate, "authorization_code", E2ESettings.AuthorizationCodeSan,
                () => ui.SelectAsync(ui.ByTestId("registration-scope-level").First, "patient"));

            await ui.NavigateAsync("udapConsumer", "client-select");
            await ui.SelectAsync("client-select", clientId);

            var parSwitch = ui.CheckBoxOf("authorize-par-switch");
            await Assertions.Expect(parSwitch).ToBeEnabledAsync();
            if (!await parSwitch.IsCheckedAsync())
            {
                await parSwitch.EvaluateAsync("e => e.click()");
            }
            await Assertions.Expect(parSwitch).ToBeCheckedAsync();

            await ui.ExpandAsync("consumer-step-par");
            await ui.CheckAsync(ui.CheckBoxOf("consumer-code-pkce"));
            await ui.ByTestId("consumer-par-build").First.ClickAsync();
            await ui.WaitForTextAsync("consumer-par-request", "POST ");
            const string requestIsBuilt =
                "() => [...document.querySelectorAll(\"[data-testid='consumer-par-parameters'] input\")]" +
                ".some(e => (e.value || '').includes('response_type=code'))";
            await page.WaitForFunctionAsync(requestIsBuilt, null, new PageWaitForFunctionOptions { Timeout = 60_000 });
            output.WriteLine("Built the pushed request before signing in");

            // Now sign in at the identity provider; the browser leaves UdapEd and comes back.
            await ShowIdentitySignInAsync(ui, provider);
            await ui.ByTestId($"consumer-idp-sign-in-{provider}").First.ClickAsync();
            await ui.SignInWithTestAccountAsync();
            var signedIn = ui.ByTestId("consumer-idp-signed-in").First;
            var allow = page.Locator("button[name='Input.Button' i][value='yes']");
            await allow.Or(signedIn).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            if (await allow.IsVisibleAsync())
            {
                await allow.ClickAsync();
            }

            await signedIn.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

            // The request built before the sign-in was signed without the identity token, so it is gone. Building
            // again signs one that carries the token, and that one can be pushed.
            await ui.ExpandAsync("consumer-step-par");
            await ui.WaitForTextAsync("consumer-par-page-extensions", ExtensionName);
            await Assertions.Expect(ui.ByTestId("consumer-par-request")).ToHaveCountAsync(0);
            await ui.ByTestId("consumer-par-build").First.ClickAsync();
            await ui.WaitForTextAsync("consumer-par-request", "POST ");
            await page.WaitForFunctionAsync(requestIsBuilt, null, new PageWaitForFunctionOptions { Timeout = 60_000 });
            await Assertions.Expect(ui.ByTestId("consumer-par-error")).ToHaveCountAsync(0);

            await ui.ByTestId("consumer-par-push").First.ClickAsync();
            var requestUri = await ui.WaitForTextAsync("consumer-par-request-uri", "urn:ietf:params:oauth:request_uri:");
            output.WriteLine($"Pushed a request built after the sign-in; the server answered with {requestUri.Trim()}");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Request_Built_Before_Identity_Provider_Sign_In_Is_Built_Again_And_Pushed));
            throw;
        }
    }

    /// <summary>
    /// To the user an identity provider is one this app is already set up with. However the host became its
    /// client, the page and the host's answers say nothing about it; they show the sign-in and the identity token,
    /// which is issued to this app's client at that identity provider.
    /// </summary>
    [E2EFact]
    public async Task Identity_Provider_Sign_In_Shows_A_Ready_Made_Client_And_Its_Identity_Token()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            var listing = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider");
            var provider = await FirstIdentityProviderAsync(page);
            if (provider == null)
            {
                output.WriteLine($"{E2ESettings.UdapEdUrl} lists no identity providers; nothing to test.");
                return;
            }

            AssertSaysNothingAboutRegistration(await listing.TextAsync(), "The list of identity providers");

            // The host starts the sign-in and sends the browser to the identity provider.
            await page.GotoAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider/SignIn?name={Uri.EscapeDataString(provider)}&returnPath=/udapConsumer");
            await ui.SignInWithTestAccountAsync();

            // Back on the Consumer page. The sign-in is shown inside the PAR step, and this browser has no
            // client to push with, so the page is only known to be back by its client selection.
            var allow = page.Locator("button[name='Input.Button' i][value='yes']");
            var back = ui.ByTestId("client-select").First;
            await allow.Or(back).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            if (await allow.IsVisibleAsync())
            {
                await allow.ClickAsync();
            }

            await back.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
            await Assertions.Expect(ui.ByTestId("consumer-idp-error")).ToHaveCountAsync(0);

            // The sign-in on the page, where it is shown.
            if (await ui.ByTestId("consumer-idp").CountAsync() > 0)
            {
                var card = await ui.ByTestId("consumer-idp").First.InnerTextAsync();
                Assert.DoesNotContain("registr", card, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("software statement", card, StringComparison.OrdinalIgnoreCase);
            }

            // What the host holds for this browser session.
            var response = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider/Current");
            Assert.True(response.Ok, $"IdentityProvider/Current answered {response.Status}.");
            var held = await response.TextAsync();
            using var status = JsonDocument.Parse(held);
            var signIn = status.RootElement.GetProperty("signIn");
            Assert.True(signIn.ValueKind == JsonValueKind.Object, $"No sign-in is held: {status.RootElement}");

            var idToken = signIn.GetProperty("idToken").GetString();
            Assert.False(string.IsNullOrWhiteSpace(idToken), "The sign-in holds no identity token.");
            AssertSaysNothingAboutRegistration(held.Replace(idToken!, string.Empty), "The sign-in the host holds");

            var clientId = signIn.GetProperty("clientId").GetString();
            Assert.False(string.IsNullOrWhiteSpace(clientId), "The sign-in has no client_id.");

            // The identity token was issued by that identity provider to this app's client there.
            using var identity = JsonDocument.Parse(DecodePayload(idToken!));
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

            // Where the sign-in is shown, the token is there as header, claims and signature, with a note that
            // the signature was checked. (Inside the PAR step it is not shown here: this browser has no client.)
            var showToken = ui.ByTestId("consumer-idp-show-token").First;
            if (await showToken.CountAsync() > 0)
            {
                await showToken.ClickAsync();
                await Assertions.Expect(ui.ByTestId("consumer-idp-token-header").First).ToContainTextAsync("\"alg\"");
                await Assertions.Expect(ui.ByTestId("consumer-idp-token-claims").First).ToContainTextAsync("\"iss\"");
                Assert.Equal(idToken!.Split('.')[2], (await ui.ByTestId("consumer-idp-token-signature").First.InnerTextAsync()).Trim());
                await Assertions.Expect(ui.ByTestId("consumer-idp-token-verified").First).ToBeVisibleAsync();
            }
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Identity_Provider_Sign_In_Shows_A_Ready_Made_Client_And_Its_Identity_Token));
            throw;
        }
    }

    private static void AssertSaysNothingAboutRegistration(string json, string what)
    {
        foreach (var word in new[] { "udapCommunity", "\"udap\"", "softwareStatement", "registration", "anchor" })
        {
            Assert.False(json.Contains(word, StringComparison.OrdinalIgnoreCase), $"{what} mentions {word}: {json}");
        }
    }

    /// <summary>The name of the first identity provider the UdapEd under test offers, or null when it offers none.</summary>
    /// <summary>
    /// Brings the identity provider sign-in into view: PAR on, its step open, and the User identity switch on.
    /// On a deploy from before the sign-in moved into the PAR step it is a card at the top of the page, and
    /// there is no switch to turn.
    /// </summary>
    private static async Task ShowIdentitySignInAsync(UdapEdPage ui, string provider)
    {
        var parSwitch = ui.CheckBoxOf("authorize-par-switch");
        await Assertions.Expect(parSwitch).ToBeEnabledAsync();
        if (!await parSwitch.IsCheckedAsync())
        {
            await parSwitch.EvaluateAsync("e => e.click()");
        }

        await ui.ExpandAsync("consumer-step-par");

        var signIn = ui.ByTestId($"consumer-idp-sign-in-{provider}").First;
        var identitySwitch = ui.CheckBoxOf("consumer-idp-switch");
        await signIn.Or(identitySwitch).First.WaitForAsync(new LocatorWaitForOptions { State = WaitForSelectorState.Attached, Timeout = 60_000 });

        if (await identitySwitch.CountAsync() > 0 && !await identitySwitch.IsCheckedAsync())
        {
            await identitySwitch.EvaluateAsync("e => e.click()");
        }

        await signIn.WaitForAsync(new LocatorWaitForOptions { Timeout = 60_000 });
    }

    private static async Task<string?> FirstIdentityProviderAsync(IPage page)
    {
        var response = await page.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/IdentityProvider");
        if (!response.Ok || !(response.Headers.TryGetValue("content-type", out var type) && type.Contains("json")))
        {
            return null;
        }

        using var providers = JsonDocument.Parse(await response.TextAsync());

        if (providers.RootElement.ValueKind != JsonValueKind.Array || providers.RootElement.GetArrayLength() == 0)
        {
            return null;
        }

        return providers.RootElement[0].GetProperty("name").GetString();
    }

    private static string DecodePayload(string jwt)
    {
        var payload = jwt.Trim().Split('.')[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');

        return Encoding.UTF8.GetString(Convert.FromBase64String(payload));
    }
}
