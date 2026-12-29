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
/// The registration page shares no client certificate of the FhirLabs or mock TEFCA community: people who share one
/// replace each other's registrations. A visitor, who has none of their own, is shown where to make one.
/// </summary>
[Trait("Category", "PrePackagedCertificates")]
public class PrePackagedCertificateTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [E2EFact]
    public async Task No_Shared_Community_Certificate_And_A_Way_To_Make_One()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            await ui.OpenAsync("udapRegistration", "cert-prepackaged-menu");
            await ui.ByTestId("cert-prepackaged-menu").First.ClickAsync();

            await Assertions.Expect(ui.ByTestId("cert-prepackaged-EMR Direct Default").First).ToBeVisibleAsync();
            await Assertions.Expect(ui.ByTestId("cert-prepackaged-FhirLabs Community")).ToHaveCountAsync(0);
            await Assertions.Expect(ui.ByTestId("cert-prepackaged-TEFCA Mock Cert")).ToHaveCountAsync(0);
            await page.Keyboard.PressAsync("Escape");

            await Assertions.Expect(ui.ByTestId("cert-create-own-ssraa").First).ToHaveAttributeAsync("href", "tools/certificates/ssraa");
            await Assertions.Expect(ui.ByTestId("cert-create-own-tefca").First).ToHaveAttributeAsync("href", "tools/certificates/tefca");
            output.WriteLine("No shared FhirLabs or mock TEFCA certificate is offered; the page points to the Certificates page.");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(No_Shared_Community_Certificate_And_A_Way_To_Make_One));
            throw;
        }
    }
}
