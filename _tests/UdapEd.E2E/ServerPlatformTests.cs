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
/// The Settings page says what UdapEd's server runs on. A Linux server must have every post-quantum algorithm
/// family, which takes OpenSSL 3.5 or newer: an image built on an older OpenSSL fails here before it is deployed.
/// </summary>
[Trait("Category", "ServerPlatform")]
public class ServerPlatformTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [E2EFact]
    public async Task Settings_Show_The_Server_Platform_With_Post_Quantum_Support()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            await ui.OpenAsync("settings", "settings-outbound-tls");

            var platform = ui.ByTestId("settings-platform").First;
            if (!E2ESettings.StrictHooks && await platform.CountAsync() == 0)
            {
                output.WriteLine("This UdapEd does not show its server platform yet.");
                return;
            }

            var os = await ui.ByTestId("settings-platform-os").First.InnerTextAsync();
            var runtime = await ui.ByTestId("settings-platform-runtime").First.InnerTextAsync();
            var crypto = await ui.ByTestId("settings-platform-crypto").First.InnerTextAsync();
            var pqc = await ui.ByTestId("settings-platform-pqc").First.InnerTextAsync();
            output.WriteLine($"Server platform: {os}; {runtime}; {crypto}; post-quantum: {pqc.ReplaceLineEndings(" ")}");

            Assert.False(string.IsNullOrWhiteSpace(os));
            Assert.StartsWith(".NET", runtime);
            Assert.False(string.IsNullOrWhiteSpace(crypto));

            if (crypto.StartsWith("OpenSSL", StringComparison.Ordinal))
            {
                Assert.Contains("All available", pqc);
            }
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Settings_Show_The_Server_Platform_With_Post_Quantum_Support));
            throw;
        }
    }
}
