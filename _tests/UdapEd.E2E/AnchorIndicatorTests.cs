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
/// The toolbar's anchor indicator shows what the server holds for the session, not what the browser remembers.
/// </summary>
public class AnchorIndicatorTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [E2EFact]
    public async Task Toolbar_Anchor_Follows_The_Server_Session()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            await ui.DiscoverAsync();

            var indicator = ui.ByTestId("toolbar-anchor").First;
            if (await indicator.CountAsync() == 0)
            {
                output.WriteLine($"{E2ESettings.UdapEdUrl} has no toolbar anchor indicator; skipping.");
                return;
            }

            await Assertions.Expect(indicator).ToContainTextAsync("Anchor:");

            // The server session ends (as it does on a timeout or a restart); the browser still remembers the anchor.
            await page.Context.ClearCookiesAsync();

            await ui.NavigateAsync("udapBusinessToBusiness", "client-select");
            await Assertions.Expect(indicator).ToContainTextAsync("No anchor", new LocatorAssertionsToContainTextOptions { Timeout = 30_000 });

            // Load one again, end the session again, and open the app fresh on a page other than Discovery.
            await ui.DiscoverAsync();
            await Assertions.Expect(indicator).ToContainTextAsync("Anchor:");
            await page.Context.ClearCookiesAsync();

            await ui.OpenAsync("udapBusinessToBusiness", "client-select");
            await Assertions.Expect(indicator).ToContainTextAsync("No anchor", new LocatorAssertionsToContainTextOptions { Timeout = 30_000 });
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Toolbar_Anchor_Follows_The_Server_Session));
            throw;
        }
        finally
        {
            await page.Context.CloseAsync();
        }
    }
}
