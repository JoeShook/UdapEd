#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Playwright;
using Xunit.Abstractions;

namespace UdapEd.E2E;

/// <summary>
/// A signed-in person asks for a client certificate of their own, reads how it was issued, uses it and revokes it.
/// </summary>
/// <remarks>
/// This issues a real certificate at the certificate service the UdapEd under test is connected to, so it runs
/// only when UDAPED_E2E_ORDER_CERTIFICATE=true. It asks for exactly one certificate and never asks again: the
/// certificate service limits how many certificates an app may have in an hour, and a test must not use them up.
/// Whatever happens after the order, the certificate is revoked before the test ends.
/// </remarks>
[Trait("Category", "MyCertificates")]
public partial class MyCertificatesTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    private const string Certificates = "api/my-certificates";

    [OwnCertificateFact]
    public async Task A_Person_Asks_For_A_Certificate_Uses_It_And_Revokes_It()
    {
        var page = await browser.NewPageAsync();
        var ui = new UdapEdPage(page);
        var label = $"E2E {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z";
        var ordered = false;
        var revoked = false;

        try
        {
            await AccountSignIn.SignInToUdapEdUnderTestAsync(page);
            // A certificate is asked for on the card of its community, and kept under My certificates.
            await ui.OpenAsync("/tools/certificates/ssraa", "certificate-order");

            // Ask: one kind, one name, one click. A refusal fails the test; nothing here asks a second time.
            if (E2ESettings.CertificateKind is { } kind)
            {
                await ui.ByTestId("my-certificates-profile").First.ClickAsync();
                await page.Locator("[data-testid^='my-certificates-profile-']")
                    .Filter(new LocatorFilterOptions { HasText = kind }).First.ClickAsync();
            }

            await ui.InputOf("my-certificates-label").FillAsync(label);

            // Tab in the empty name field takes the name the page suggests from the label.
            var name = ui.InputOf("my-certificates-san");
            await name.FocusAsync();
            await name.PressAsync("Tab");
            await Assertions.Expect(name).Not.ToHaveValueAsync(string.Empty);
            var askedName = await name.InputValueAsync();
            output.WriteLine($"Subject alternative name asked for: {askedName}");
            ordered = true;
            await ui.ByTestId("my-certificates-order").ClickAsync();
            await ui.ByTestId("certificate-order-issued").WaitForAsync(new LocatorWaitForOptions { Timeout = 90_000 });

            // How it was issued: every step is there, and nothing in it could be used again.
            var mechanics = ui.ByTestId("certificate-order").Locator("[data-testid='certificate-mechanics']");
            await ui.ExpandAsync(mechanics);
            foreach (var step in new[] { "certificate-mechanics-key", "certificate-mechanics-request", "sigyll-mechanics-step", "certificate-mechanics-certificate" })
            {
                await Assertions.Expect(mechanics.Locator($"[data-testid='{step}']").First).ToBeVisibleAsync();
            }

            // All of it, the parts folded away included.
            var shown = await mechanics.TextContentAsync() ?? string.Empty;
            Assert.Contains(askedName, shown);
            Assert.DoesNotContain("PRIVATE KEY", shown);
            Assert.DoesNotMatch(WholeJwt(), shown);
            Assert.DoesNotMatch(TokenInAHeader(), shown);
            output.WriteLine("The steps of the order are shown, without a private key, a token or a whole JWT.");

            // The new certificate is in the person's list, issued.
            await ui.NavigateAsync("tools/certificates/mine", "my-certificates");
            var row = page.Locator($"[data-testid^='my-certificate-'][data-certificate-label='{label}']");
            await row.WaitForAsync(new LocatorWaitForOptions { Timeout = 90_000 });
            var id = (await row.GetAttributeAsync("data-testid"))!["my-certificate-".Length..];
            var keyAlgorithm = await row.GetAttributeAsync("data-key-algorithm") ?? string.Empty;
            // Its name and thumbprint are part of its details, which open with a click.
            var opened = ui.ByTestId($"my-certificate-details-shown-{id}");

            if (await opened.CountAsync() == 0)
            {
                await ui.ByTestId($"my-certificate-details-{id}").ClickAsync();
                await Assertions.Expect(opened).ToBeVisibleAsync();
            }

            var subjectAltName = (await ui.ByTestId($"my-certificate-san-{id}").InnerTextAsync()).Trim();
            var thumbprint = (await ui.ByTestId($"my-certificate-thumbprint-{id}").InnerTextAsync()).Trim();
            await Assertions.Expect(ui.ByTestId($"my-certificate-state-{id}")).ToHaveTextAsync("Issued");
            output.WriteLine($"Issued \"{label}\": {subjectAltName}, {keyAlgorithm} key, thumbprint {thumbprint}");

            Assert.Equal(askedName, subjectAltName);

            // Details: the certificate read apart, with the name it was issued for.
            var details = ui.ByTestId($"my-certificate-details-shown-{id}").Locator("[data-testid='certificate-details']");
            await Assertions.Expect(details).ToContainTextAsync(subjectAltName);

            // A server that is not handed the chain finds the issuer through the certificate, and checks revocation
            // through it: a certificate without the two addresses registers nowhere that looks.
            foreach (var address in new[] { "Revocation list (CRL)", "Issuer's certificate (AIA)" })
            {
                var value = (await DetailAsync(details, address)).Trim();
                Assert.True(Uri.TryCreate(value.Split('\n')[0].Trim(), UriKind.Absolute, out _), $"{address} of the issued certificate is \"{value}\", not an address.");
                output.WriteLine($"{address}: {value}");
            }

            // The authority at the top is the one this kind of certificate is expected to come from.
            var chain = details.Locator("[data-testid='certificate-details-chain-entry']");
            Assert.True(await chain.CountAsync() > 0, "The certificate service gave no certificates of the authorities above the issued one.");
            var top = (await chain.Last.Locator("code").First.InnerTextAsync()).Trim();
            output.WriteLine($"The chain ends at {top}");

            if (E2ESettings.CertificateRoot is { } expected)
            {
                Assert.Contains(expected, top, StringComparison.OrdinalIgnoreCase);
            }

            if (E2ESettings.RegisterWithOwnCertificate)
            {
                // Discovery loads the page afresh; the certificate is chosen after it, on the registration page.
                await ui.DiscoverAsync();
            }

            // Registration page: the certificate is offered, and using it loads it with its key.
            await ui.NavigateAsync("udapRegistration", "cert-mine-select");
            // The headings of the list belong to the open list alone: none of them shows in the page while it is closed.
            await Assertions.Expect(ui.ByTestId("cert-mine-community").First).Not.ToBeVisibleAsync();
            await ui.ByTestId("cert-mine-select").First.ClickAsync();
            await Assertions.Expect(ui.ByTestId("cert-mine-community").First).ToBeVisibleAsync();
            await ui.ByTestId($"cert-mine-{id}").ClickAsync();
            await Assertions.Expect(ui.ByTestId("cert-mine-community").First).Not.ToBeVisibleAsync();
            // Choosing it loads it; older deploys had a button to press after the choice.
            if (await ui.ByTestId("cert-mine-use").CountAsync() > 0)
            {
                await ui.ByTestId("cert-mine-use").ClickAsync();
            }

            await Assertions.Expect(ui.ByTestId("cert-thumbprint")).ToHaveTextAsync(thumbprint, new LocatorAssertionsToHaveTextOptions { Timeout = 30_000 });
            await Assertions.Expect(ui.ByTestId("cert-subject-alt-names")).ToContainTextAsync(subjectAltName);
            output.WriteLine("The certificate is the browser session's client certificate.");

            if (E2ESettings.RegisterWithOwnCertificate)
            {
                var clientId = await ui.RegisterLoadedCertificateAsync("client_credentials", subjectAltName, SigningAlgorithm(keyAlgorithm));
                output.WriteLine($"Registered client_id {clientId} for {subjectAltName} at {E2ESettings.FhirBaseUrl}");
                Assert.Contains("access_token", await ui.GetClientCredentialsTokenAsync(clientId));
                output.WriteLine("Received an access token with the person's own certificate.");
            }

            // Revoke it, as the person would.
            await ui.NavigateAsync("tools/certificates/mine", "my-certificates");

            // What is done to a certificate now and then is in its menu; older deploys had a button for each.
            async Task<ILocator> InMenu(string action)
            {
                var item = ui.ByTestId($"my-certificate-{action}-{id}");
                var menu = ui.ByTestId($"my-certificate-menu-{id}");

                if (await item.CountAsync() == 0 && await menu.CountAsync() > 0)
                {
                    await menu.Locator("button").First.ClickAsync();
                    await page.WaitForTimeoutAsync(300);
                }

                return item;
            }
            await (await InMenu("revoke")).ClickAsync();
            await ui.ByTestId("my-certificate-revoke-confirm").ClickAsync();
            await Assertions.Expect(ui.ByTestId($"my-certificate-state-{id}")).ToHaveTextAsync("Revoked", new LocatorAssertionsToHaveTextOptions { Timeout = 60_000 });
            revoked = true;
            output.WriteLine("Revoked.");

            // Delete it, so that the runs do not fill the account's list. A deploy from before certificates
            // could be deleted has no such button, and leaves the revoked certificate behind as it always did.
            var delete = await InMenu("delete");

            if (await delete.CountAsync() > 0)
            {
                await delete.ClickAsync();
                await ui.ByTestId("my-certificate-delete-confirm").ClickAsync();
                await Assertions.Expect(ui.ByTestId($"my-certificate-{id}")).ToHaveCountAsync(0, new LocatorAssertionsToHaveCountOptions { Timeout = 60_000 });
                output.WriteLine("Deleted.");
            }
        }
        catch
        {
            await BrowserFixture.SaveTraceAsync(page, nameof(A_Person_Asks_For_A_Certificate_Uses_It_And_Revokes_It));
            throw;
        }
        finally
        {
            if (ordered && !revoked)
            {
                await RevokeWhatWasIssuedAsync(page, label);
            }
        }
    }

    /// <summary>
    /// When the test stopped before it revoked: asks the server, as the same person, for the certificate with this
    /// run's name and revokes it there. The page is not used, since the page may be what failed.
    /// </summary>
    private async Task RevokeWhatWasIssuedAsync(IPage page, string label)
    {
        try
        {
            var options = new APIRequestContextOptions { Headers = AccountSignIn.HeadersOutsideThePage, IgnoreHTTPSErrors = true };
            var listed = await page.Context.APIRequest.GetAsync($"{E2ESettings.UdapEdUrl}/{Certificates}", options);

            if (!listed.Ok)
            {
                output.WriteLine($"CLEAN UP BY HAND: the list of certificates answered {listed.Status}. If a certificate named \"{label}\" was issued, revoke it on the Certificates page.");
                return;
            }

            foreach (var certificate in JsonDocument.Parse(await listed.TextAsync()).RootElement.EnumerateArray())
            {
                if (certificate.GetProperty("label").GetString() != label || certificate.GetProperty("state").GetString() == "revoked")
                {
                    continue;
                }

                var id = certificate.GetProperty("id").GetString();
                var answer = await page.Context.APIRequest.PostAsync($"{E2ESettings.UdapEdUrl}/{Certificates}/{id}/revoke", options);
                output.WriteLine(answer.Ok
                    ? $"The test did not finish; the certificate \"{label}\" was revoked afterwards."
                    : $"CLEAN UP BY HAND: revoking \"{label}\" answered {answer.Status}. Revoke it on the Certificates page.");
            }
        }
        catch (Exception ex) when (ex is PlaywrightException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            output.WriteLine($"CLEAN UP BY HAND: could not check for a certificate named \"{label}\" ({ex.Message}). Revoke it on the Certificates page if it is there.");
        }
    }

    /// <summary>The value the details show under a name, or an empty string when the name is not there.</summary>
    private static async Task<string> DetailAsync(ILocator details, string name)
    {
        var value = details.Locator("dt").GetByText(name, new LocatorGetByTextOptions { Exact = true }).Locator("xpath=following-sibling::dd[1]");
        return await value.CountAsync() == 0 ? string.Empty : await value.First.InnerTextAsync();
    }

    /// <summary>The JWT signing algorithm that goes with the key UdapEd made for the certificate.</summary>
    private static string SigningAlgorithm(string keyAlgorithm) => keyAlgorithm switch
    {
        "ECDSA-P256" => "ES256",
        "ECDSA-P384" => "ES384",
        "ECDSA-P521" => "ES512",
        _ when keyAlgorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase) => "RS256",
        _ => throw new InvalidOperationException($"This test does not know which signing algorithm goes with a {keyAlgorithm} key.")
    };

    /// <summary>Three base64url parts joined by dots, the first a JSON object: a JWT with its signature.</summary>
    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")]
    private static partial Regex WholeJwt();

    /// <summary>An Authorization header that still carries its token.</summary>
    [GeneratedRegex(@"\b(Bearer|DPoP)\s+[A-Za-z0-9_-]{16,}", RegexOptions.IgnoreCase)]
    private static partial Regex TokenInAHeader();
}

/// <summary>
/// A test that has a real certificate issued. Skipped unless UDAPED_URL is set, UDAPED_E2E_ORDER_CERTIFICATE is
/// true and there is a way to sign in.
/// </summary>
public sealed class OwnCertificateFactAttribute : FactAttribute
{
    public OwnCertificateFactAttribute()
    {
        if (E2ESettings.UdapEdUrl == null)
        {
            Skip = "Set UDAPED_URL to the UdapEd under test to run end-to-end tests.";
        }
        else if (!E2ESettings.OrderCertificate)
        {
            Skip = "This test has a real certificate issued and revokes it. Set UDAPED_E2E_ORDER_CERTIFICATE=true to run it.";
        }
        else if (!AccountSignIn.CanSignInToUdapEdUnderTest)
        {
            Skip = "Set UDAPED_CERT_ISSUER_EMAIL and UDAPED_CERT_ISSUER_PASSWORD (or UDAPED_ACCOUNT_EMAIL and UDAPED_ACCOUNT_PASSWORD) to an account at the UdapEd under test.";
        }
    }
}
