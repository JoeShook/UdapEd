#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Playwright;

namespace UdapEd.E2E;

/// <summary>
/// The FhirLabs client certificate the E2E tests register with: one certificate, one SAN per flow,
/// issued by the SureFhirLabs CA through UdapEd's "Build FhirLabs Community Certificates" endpoint.
/// </summary>
public static class E2ECertificate
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly TimeSpan RequestPatience = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Returns the certificate file, issuing a new one when it is missing, expires within a day,
    /// or does not carry the configured SANs.
    /// </summary>
    public static async Task<string> EnsureAsync(Action<string> log)
    {
        await Gate.WaitAsync();
        try
        {
            var path = E2ESettings.CertificatePath;
            if (IsUsable(path))
            {
                return path;
            }

            log($"Issuing the E2E certificate from {E2ESettings.CertificateIssuerUrl} with SANs: {string.Join(", ", E2ESettings.CertificateSans)}");

            var query = string.Join("&", E2ESettings.CertificateSans.Select(san => $"subjAltNames={Uri.EscapeDataString(san)}"));
            // The endpoint returns the zip as base64 text.
            var base64Zip = (await PackAsync(
                $"{E2ESettings.CertificateIssuerUrl}/Infrastructure/BuildMyTestCertificatePackage?{query}&validityDays=30", log)).Trim().Trim('"');

            using var zip = new ZipArchive(new MemoryStream(Convert.FromBase64String(base64Zip)));
            var entry = zip.GetEntry("fhirlabs_client_rsa.p12")
                        ?? throw new InvalidOperationException("The certificate pack has no fhirlabs_client_rsa.p12");

            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await using (var file = File.Create(path))
            await using (var stream = entry.Open())
            {
                await stream.CopyToAsync(file);
            }

            if (!IsUsable(path))
            {
                throw new InvalidOperationException($"The issued certificate at {path} is not usable");
            }

            log($"Saved the E2E certificate to {path}");
            return path;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>
    /// Asks the issuer for the certificate pack. An issuer with sign-in hands certificates only to people who are
    /// signed in: it answers 401, and the request is made again from a browser signed in as the test account.
    /// </summary>
    private static async Task<string> PackAsync(string url, Action<string> log)
    {
        using var http = new HttpClient { Timeout = RequestPatience };
        using var answer = await http.GetAsync(url);

        if (answer.StatusCode != HttpStatusCode.Unauthorized)
        {
            answer.EnsureSuccessStatusCode();

            return await answer.Content.ReadAsStringAsync();
        }

        if (E2ESettings.CertificateIssuerEmail is not { } email || E2ESettings.CertificateIssuerPassword is not { } password)
        {
            throw new InvalidOperationException(
                $"{E2ESettings.CertificateIssuerUrl} issues certificates only to people who are signed in. " +
                "Set UDAPED_CERT_ISSUER_EMAIL and UDAPED_CERT_ISSUER_PASSWORD (or UDAPED_ACCOUNT_EMAIL and UDAPED_ACCOUNT_PASSWORD) to an account there that has no second step.");
        }

        log($"Signing in at {E2ESettings.CertificateIssuerUrl} as {email} for the certificate.");

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync();
        await using var context = await browser.NewContextAsync(new BrowserNewContextOptions { IgnoreHTTPSErrors = true });

        await AccountSignIn.SignInAsync(await context.NewPageAsync(), E2ESettings.CertificateIssuerUrl, email, password);

        // The same cookies as the page: the session just made.
        var signedIn = await context.APIRequest.GetAsync(url, new APIRequestContextOptions { Timeout = (float)RequestPatience.TotalMilliseconds });

        return signedIn.Ok
            ? await signedIn.TextAsync()
            : throw new InvalidOperationException($"{E2ESettings.CertificateIssuerUrl} answered {signedIn.Status} to the certificate request of {email}.");
    }

    private static bool IsUsable(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12FromFile(path, E2ESettings.CertificatePassword);
            var sans = UriSubjectAltNames(certificate);

            return certificate.NotAfter > DateTime.Now.AddDays(1)
                   && E2ESettings.CertificateSans.All(san => sans.Contains(san));
        }
        catch
        {
            return false;
        }
    }

    // GeneralNames ::= SEQUENCE OF GeneralName; uniformResourceIdentifier is [6] IA5String (RFC 5280 4.2.1.6).
    private static List<string> UriSubjectAltNames(X509Certificate2 certificate)
    {
        var uris = new List<string>();
        var extension = certificate.Extensions["2.5.29.17"];
        if (extension == null)
        {
            return uris;
        }

        var uriTag = new Asn1Tag(TagClass.ContextSpecific, 6);
        var names = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
        while (names.HasData)
        {
            if (names.PeekTag().HasSameClassAndValue(uriTag))
            {
                uris.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, uriTag));
            }
            else
            {
                names.ReadEncodedValue();
            }
        }

        return uris;
    }
}
