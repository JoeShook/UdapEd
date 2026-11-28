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
/// Loads a pre-packaged client certificate. Those certificates carry private keys and are not in git, so a deployed
/// image has them only when the build copied them in. The deploy gate's candidate image is built without them on
/// purpose, so the gate skips this category and the post-deploy smoke run checks it.
/// </summary>
[Trait("Category", "PrePackagedCertificates")]
public class PrePackagedCertificateTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    [E2EFact]
    public async Task Load_FhirLabs_Community_Certificate()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);

        try
        {
            await ui.OpenAsync("udapRegistration", "cert-prepackaged-menu");
            await ui.ByTestId("cert-prepackaged-menu").First.ClickAsync();
            await ui.ByTestId("cert-prepackaged-FhirLabs Community").First.ClickAsync();

            var thumbprint = ui.ByTestId("cert-thumbprint").First;
            await Assertions.Expect(thumbprint).Not.ToBeEmptyAsync(new LocatorAssertionsToBeEmptyOptions { Timeout = 30_000 });
            output.WriteLine($"Loaded the pre-packaged FhirLabs Community certificate, thumbprint {await thumbprint.InnerTextAsync()}");
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(Load_FhirLabs_Community_Certificate));
            throw;
        }
    }
}
