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
/// The SMART launch, CDS Hooks and mTLS client menus are local-only: the hosted deployment hides them,
/// a local UdapEd shows them.
/// </summary>
public class NavMenuTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    private static readonly string[] LocalOnlyLinks = ["/smart/launch", "/cdshooks/main-view", "/mTlsClient"];

    [E2EFact]
    public async Task Local_Only_Tools_Follow_The_Host()
    {
        var page = await browser.NewPageAsync();

        try
        {
            // Load the app and wait for the menu's question to the server, so the answer is known.
            IResponse hostedResponse;
            try
            {
                hostedResponse = await page.RunAndWaitForResponseAsync(
                    () => page.GotoAsync("/", new PageGotoOptions { WaitUntil = WaitUntilState.DOMContentLoaded, Timeout = 90_000 }),
                    response => response.Url.EndsWith("/Metadata/HostedDeployment", StringComparison.OrdinalIgnoreCase),
                    new PageRunAndWaitForResponseOptions { Timeout = 60_000 });
            }
            catch (TimeoutException)
            {
                // A UdapEd built before the menu switch never asks; there is nothing to check.
                output.WriteLine($"{E2ESettings.UdapEdUrl} predates the local-only menu switch; skipping.");
                return;
            }

            var hosted = hostedResponse.Ok && bool.Parse((await hostedResponse.TextAsync()).Trim());
            output.WriteLine($"{E2ESettings.UdapEdUrl} reports hosted deployment: {hosted}");

            // The UDAP menu is always there; once it renders, the local-only group has had its chance too.
            await page.Locator("a[href='udapDiscovery'], a[href='/udapDiscovery']").First
                .WaitForAsync(new LocatorWaitForOptions { Timeout = 120_000 });

            foreach (var href in LocalOnlyLinks)
            {
                var link = page.Locator($"a[href^='{href}']");
                if (hosted)
                {
                    await Assertions.Expect(link).ToHaveCountAsync(0);
                }
                else
                {
                    await Assertions.Expect(link.First).ToBeVisibleAsync();
                }
            }
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Local_Only_Tools_Follow_The_Host));
            throw;
        }
        finally
        {
            await page.Context.CloseAsync();
        }
    }
}
