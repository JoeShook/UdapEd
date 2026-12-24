#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Microsoft.Playwright;

namespace UdapEd.E2E;

/// <summary>
/// Helpers for driving UdapEd's MudBlazor UI by its data-testid hooks.
/// </summary>
public sealed class UdapEdPage(IPage page)
{
    public IPage Page { get; } = page;

    public ILocator ByTestId(string testId) => Page.Locator($"[data-testid='{testId}']");

    /// <summary>
    /// The element with a data-testid, or, in a UdapEd built before that hook existed, the element found by its
    /// visible label. Lets the tests run against an older deployment.
    /// </summary>
    public ILocator Hook(string testId, ILocator fallback) => Either(ByTestId(testId).First, fallback);

    /// <summary>
    /// The hooked locator, or the label-based fallback when the hook is absent. With UDAPED_STRICT_HOOKS=1 the
    /// fallback is not used, so a missing data-testid fails the test instead of passing silently.
    /// </summary>
    public ILocator Either(ILocator hooked, ILocator fallback) =>
        E2ESettings.StrictHooks ? hooked : hooked.Or(fallback).First;

    /// <summary>A MudExpansionPanel found by the text of its header, e.g. "5. Run Authorize Code Request".</summary>
    public ILocator PanelTitled(string title) =>
        Page.Locator(".mud-expand-panel").Filter(new LocatorFilterOptions
        {
            Has = Page.Locator(".mud-expand-panel-header", new PageLocatorOptions { HasText = title })
        }).First;

    /// <summary>A MudBlazor input control (select, text field) found by its exact label text.</summary>
    public ILocator FieldLabeled(string label) =>
        Page.Locator($".mud-input-control:has(label:text-is('{label}'))").First;

    /// <summary>The checkbox input of a MudCheckBox found by its label text.</summary>
    public ILocator CheckBoxLabeled(string label) =>
        Page.Locator($"label.mud-checkbox:has-text('{label}') input[type='checkbox']").First;

    /// <summary>The input element of a MudBlazor field, whether the test id lands on the input or its wrapper.</summary>
    public ILocator InputOf(string testId) =>
        Page.Locator($"input[data-testid='{testId}'], [data-testid='{testId}'] input").First;

    /// <summary>Loads UdapEd at a page and waits for the WebAssembly app to render it.</summary>
    public async Task OpenAsync(string path, string readyTestId)
    {
        // The WebAssembly download can be slow (cold start, slow network): wait for the app to render,
        // not for every resource's load event.
        await Page.GotoAsync(path, new PageGotoOptions { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90_000 });
        await ByTestId(readyTestId).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });
    }

    /// <summary>
    /// Moves to another page through the navigation menu, so the Blazor app (and its state) stays loaded.
    /// </summary>
    public async Task NavigateAsync(string path, string readyTestId)
    {
        var link = Page.Locator($"a[href='{path}'], a[href='/{path}']").First;
        if (await link.CountAsync() > 0 && await link.IsVisibleAsync())
        {
            await link.ClickAsync();
        }
        else
        {
            await Page.EvaluateAsync("path => Blazor.navigateTo(path)", path);
        }

        await ByTestId(readyTestId).First.WaitForAsync();
    }

    /// <summary>Opens a MudExpansionPanel unless it is already expanded.</summary>
    public Task ExpandAsync(string panelTestId) => ExpandAsync(ByTestId(panelTestId).First);

    /// <summary>Opens a MudExpansionPanel unless it is already expanded.</summary>
    public async Task ExpandAsync(ILocator panel)
    {
        await panel.WaitForAsync();
        var classes = await panel.GetAttributeAsync("class") ?? string.Empty;
        if (!classes.Contains("mud-panel-expanded"))
        {
            await panel.Locator(".mud-expand-panel-header").First.ClickAsync();
        }
    }

    /// <summary>
    /// Ticks a MudCheckBox input unless it is already checked. MudCheckBox shows the new state when Blazor re-renders
    /// after the click; Playwright's CheckAsync looks right after clicking and fails when that render is slow (the page
    /// busy saving app state, say). So: click, then wait for the box to show as checked.
    /// A click can also be lost outright on a slow machine (the CI runner): the box is mid re-render, or its panel is
    /// still expanding, when the forced click lands. Nothing would retry it, so the box stayed unchecked and the test
    /// failed. So: if the box has not shown as checked a few seconds after a click, click again, until a deadline.
    /// </summary>
    public async Task CheckAsync(ILocator checkBoxInput)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < deadline)
        {
            if (await checkBoxInput.IsCheckedAsync())
            {
                return;
            }

            await checkBoxInput.ClickAsync(new LocatorClickOptions { Force = true });
            try
            {
                await Assertions.Expect(checkBoxInput).ToBeCheckedAsync(new LocatorAssertionsToBeCheckedOptions { Timeout = 3_000 });
                return;
            }
            catch (PlaywrightException)
            {
                // The click was lost or the render is slow; look again before clicking, so a late render isn't undone.
            }
        }

        await Assertions.Expect(checkBoxInput).ToBeCheckedAsync();
    }

    /// <summary>The checkbox input of a MudCheckBox with a data-testid, whether the id lands on the input or its wrapper.</summary>
    public ILocator CheckBoxOf(string testId) =>
        Page.Locator($"input[type='checkbox'][data-testid='{testId}'], [data-testid='{testId}'] input[type='checkbox']").First;

    /// <summary>Picks an option in a MudSelect by its visible text.</summary>
    public Task SelectAsync(string selectTestId, string optionText) => SelectAsync(ByTestId(selectTestId).First, optionText);

    /// <summary>Picks an option in a MudSelect by its visible text.</summary>
    public async Task SelectAsync(ILocator select, string optionText)
    {
        await select.ClickAsync();
        var option = Page.Locator(".mud-popover-open .mud-list-item").Filter(new LocatorFilterOptions { HasText = optionText }).First;
        await option.ClickAsync();
        await Page.Locator(".mud-popover-open").WaitForAsync(new LocatorWaitForOptions { State = WaitForSelectorState.Detached });
    }

    /// <summary>
    /// Opens UdapEd on the discovery page, loads the community's trust anchor, queries the FHIR server's UDAP
    /// metadata for the configured community, and requires the metadata to be trusted (no error alerts).
    /// </summary>
    public async Task DiscoverAsync()
    {
        // The Query button is hidden while a server's communities are listed, so wait on the Base URL field.
        await OpenAsync("/udapDiscovery", "discovery-base-url");

        // Trust anchor: UdapEd's pre-packaged anchor for the community (FhirLabs Test CA for udap://fhirlabs.net/).
        // Discovery lays the anchor out as a column; builds before that show it as a card.
        var anchorCard = Hook("anchor-certificate",
            Page.Locator(".mud-card:has-text('Choose Trust Anchor Certificate')").First);
        await anchorCard.GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Load Pre-packaged Anchor" }).ClickAsync();
        await Page.Locator(".mud-popover-open")
            .GetByText(E2ESettings.Anchor, new LocatorGetByTextOptions { Exact = true }).First.ClickAsync();
        await Assertions.Expect(anchorCard).ToContainTextAsync("Thumbprint", new LocatorAssertionsToContainTextOptions { Timeout = 30_000 });

        await InputOf("discovery-base-url").FillAsync(E2ESettings.FhirBaseUrl);
        await InputOf("discovery-community").FillAsync(E2ESettings.Community);
        // A server with listed communities (FhirLabs) is queried from the community's row; other servers, and
        // UdapEd builds from before the rows replaced it, use the page's Query button.
        var communityRowQuery = Page.Locator(
            $"[data-community='{E2ESettings.Community}'] [data-testid='community-scenario-query']");
        await ByTestId("discovery-query").Or(communityRowQuery).First.ClickAsync();
        await WaitForTextAsync("discovery-result", "registration_endpoint");

        // Untrusted metadata and signed-metadata token errors are shown as error alerts.
        var errors = Page.Locator(".mud-alert-text-error, .mud-alert-filled-error, .mud-alert-outlined-error");
        if (await errors.CountAsync() > 0)
        {
            Assert.Fail($"UDAP metadata for {E2ESettings.FhirBaseUrl} in {E2ESettings.Community} is not trusted with the " +
                        $"{E2ESettings.Anchor} anchor:\n{string.Join("\n", await errors.AllInnerTextsAsync())}");
        }
    }

    /// <summary>
    /// Loads a client certificate the way a user does: the Upload button, then the password dialog.
    /// Works on any page that shows the certificate loader.
    /// </summary>
    public async Task UploadCertificateAsync(string path, string password)
    {
        await Page.Locator("#fileInput").SetInputFilesAsync(path);
        await InputOf("cert-password").FillAsync(password);
        await ByTestId("cert-password-ok").ClickAsync();
        await ByTestId("cert-thumbprint").WaitForAsync();
    }

    /// <summary>
    /// Registers a client on the registration page and returns its client_id: uploads the certificate, picks the
    /// flow, subject alt name and RS256, builds the software statement and request body, and runs DCR.
    /// <paramref name="chooseScopes"/> runs inside the expanded "Build Software Statements" panel before the build.
    /// </summary>
    public async Task<string> RegisterAsync(string certificatePath, string flow, string subjectAltName, Func<Task>? chooseScopes = null)
    {
        await NavigateAsync("udapRegistration", "cert-prepackaged-menu");
        await UploadCertificateAsync(certificatePath, E2ESettings.CertificatePassword);

        return await RegisterLoadedCertificateAsync(flow, subjectAltName, "RS256", chooseScopes);
    }

    /// <summary>
    /// The rest of a registration, on the registration page with a client certificate already loaded there: picks
    /// the flow, subject alt name and signing algorithm, builds the software statement and request body, runs DCR
    /// and returns the client_id.
    /// </summary>
    public async Task<string> RegisterLoadedCertificateAsync(string flow, string subjectAltName, string algorithm, Func<Task>? chooseScopes = null)
    {
        await SelectAsync("registration-flow", flow);
        await SelectAsync("registration-san", subjectAltName);
        await SelectAsync("registration-alg", algorithm);

        await ExpandAsync("registration-step-statement");
        if (chooseScopes != null)
        {
            await chooseScopes();
        }

        await ByTestId("registration-build").ClickAsync();
        // Build Register fills the software statement asynchronously; the next step posts it.
        await Assertions.Expect(Page.Locator("#softwareStatementTextarea"))
            .ToHaveValueAsync(new Regex(Regex.Escape(subjectAltName)), new LocatorAssertionsToHaveValueOptions { Timeout = 30_000 });
        await Assertions.Expect(ByTestId("registration-statement-error")).ToHaveCountAsync(0);

        await ExpandAsync("registration-step-body");
        await ByTestId("registration-build-body").ClickAsync();
        // The signed request body is built by a server round trip; Register posts it. Wait for the generated
        // JSON key: the panel's static labels also say "software_statement" (without quotes).
        await WaitForTextAsync("registration-step-body", "\"software_statement\"");

        await ExpandAsync("registration-step-register");
        await ByTestId("registration-register").ClickAsync();
        var registration = await WaitForTextAsync("registration-result", "client_id");
        var clientId = Regex.Match(registration, "\"client_id\"\\s*:\\s*\"(?<id>[^\"]+)\"").Groups["id"].Value;
        Assert.False(string.IsNullOrEmpty(clientId), $"No client_id in the registration response:\n{registration}");

        return clientId;
    }

    /// <summary>
    /// Signs in on an authorization server or IdP sign-in page with its first test account. Handles both page styles:
    /// the SecuredControls one-click account buttons, and Udap.UI's fill-in buttons followed by Login.
    /// With <paramref name="account"/>, the test account whose button shows that name instead of the first.
    /// </summary>
    public async Task SignInWithTestAccountAsync(string? account = null)
    {
        var oneClick = Page.Locator("button.sc-account");
        var fillIn = Page.Locator("[data-test-account='true']");
        if (!string.IsNullOrEmpty(account))
        {
            var named = new LocatorFilterOptions { HasTextRegex = new Regex(Regex.Escape(account), RegexOptions.IgnoreCase) };
            oneClick = oneClick.Filter(named);
            fillIn = fillIn.Filter(named);
        }

        await oneClick.Or(fillIn).First.WaitForAsync(new LocatorWaitForOptions { Timeout = 60_000 });

        if (await oneClick.CountAsync() > 0)
        {
            await oneClick.First.ClickAsync();
        }
        else
        {
            await fillIn.First.ClickAsync();
            await Page.Locator("button[name='Input.Button'][value='login']").First.ClickAsync();
        }
    }

    /// <summary>
    /// On the B2B page: builds a client_credentials token request for a registered client, signed with the loaded
    /// certificate, sends it and returns the response text.
    /// </summary>
    public async Task<string> GetClientCredentialsTokenAsync(string clientId)
    {
        await NavigateAsync("udapBusinessToBusiness", "client-select");
        await SelectAsync("client-select", clientId);

        await ExpandAsync("b2b-step-cc-request");
        await ByTestId("b2b-cc-build-token-request").ClickAsync();
        // The signed client assertion is built by a server round trip; Get Access Token sends it.
        // "client_assertion=ey" is the start of the generated JWT, not a static label.
        await WaitForTextAsync("b2b-step-cc-request", "client_assertion=ey");

        return await GetAccessTokenAsync();
    }

    /// <summary>Requests the token on the B2B page's final step and returns the response text; fails on a token error.</summary>
    public async Task<string> GetAccessTokenAsync(string prefix = "b2b")
    {
        await ExpandAsync($"{prefix}-step-token");
        await ByTestId($"{prefix}-get-access-token").ClickAsync();

        var tokenOrError = Page.Locator($"[data-testid='{prefix}-access-token']:has-text('access_token'), [data-testid='{prefix}-token-error']").First;
        await tokenOrError.WaitForAsync(new LocatorWaitForOptions { Timeout = 60_000 });
        if (await ByTestId($"{prefix}-token-error").CountAsync() > 0)
        {
            Assert.Fail($"Token request failed:\n{await ByTestId($"{prefix}-token-error").InnerTextAsync()}");
        }

        return await ByTestId($"{prefix}-access-token").InnerTextAsync();
    }

    /// <summary>Waits until an element's text contains the given value and returns the text.</summary>
    public Task<string> WaitForTextAsync(string testId, string contains, float timeout = 60_000) =>
        WaitForTextAsync(ByTestId(testId).First, contains, timeout);

    /// <summary>Waits until an element's text contains the given value and returns the text.</summary>
    public async Task<string> WaitForTextAsync(ILocator locator, string contains, float timeout = 60_000)
    {
        await Assertions.Expect(locator).ToContainTextAsync(contains, new LocatorAssertionsToContainTextOptions { Timeout = timeout });
        return await locator.InnerTextAsync();
    }
}
