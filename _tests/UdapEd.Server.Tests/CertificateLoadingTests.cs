#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Server.Controllers;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Server.Tests;

/// <summary>The names a page may post for a packaged test certificate, and the files they stand for.</summary>
public class PackagedCertificateNameTests
{
    private static readonly string Folder = Path.Combine(Path.GetTempPath(), "udaped-store");

    [Fact]
    public void EveryPackagedEntryIsAFileDirectlyInTheFolder()
    {
        var packaged = new PackagedCertificates(Folder);
        var names = PrePackagedClientCerts.Entries.Select(e => e.CertificateName)
            .Concat(PrePackagedCertificationCerts.Entries.Select(e => e.CertificateName))
            .Append(PrePackagedClientCerts.MutualTls)
            .Distinct()
            .ToList();

        packaged.Names.Order().ShouldBe(names.Order());

        foreach (var name in names)
        {
            var path = packaged.PathOf(name).ShouldNotBeNull();
            Path.GetDirectoryName(path).ShouldBe(Folder);
            Path.GetFileName(path).ShouldBe(Path.GetFileName(name));
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("nope.pfx")]
    [InlineData("fhirlabs.net.client.pfx")]
    [InlineData("certificatestore/fhirlabs.net.client.pfx")]
    [InlineData("CertificateStore/fhirlabs.net.client.pfx ")]
    [InlineData("CertificateStore\\fhirlabs.net.client.pfx")]
    [InlineData("./CertificateStore/fhirlabs.net.client.pfx")]
    [InlineData("CertificateStore/../CertificateStore/fhirlabs.net.client.pfx")]
    [InlineData("..\\..\\appsettings.json")]
    [InlineData("../../appsettings.json")]
    [InlineData("CertificateStore/../appsettings.json")]
    [InlineData("%2e%2e%2f%2e%2e%2fappsettings.json")]
    [InlineData("CertificateStore%2Ffhirlabs.net.client.pfx")]
    [InlineData("/etc/passwd")]
    [InlineData("C:\\Windows\\win.ini")]
    [InlineData("\\\\elsewhere\\share\\a.pfx")]
    [InlineData("file:///etc/passwd")]
    public void ANameThatIsNotOnTheListStandsForNoFile(string? posted) =>
        new PackagedCertificates(Folder).PathOf(posted).ShouldBeNull();
}

/// <summary>
/// Loading a certificate into a browser session: the packaged ones by name only, and the issuers a
/// certificate points at fetched without the call failing or hanging when they cannot be reached.
/// </summary>
public sealed class CertificateLoadingTests : IDisposable
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private readonly string _folder = Directory.CreateTempSubdirectory("udaped-packaged-").FullName;
    private readonly string _outside = Directory.CreateTempSubdirectory("udaped-outside-").FullName;
    private readonly TestCertificateAuthority _authority = new() { NamesAddresses = true };
    private readonly IssuerAddresses _addresses = new();
    private readonly WebApplicationFactory<Program> _server;

    public CertificateLoadingTests()
    {
        _server = ServerFactory.Create().WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<PackagedCertificates>();
            services.AddSingleton(new PackagedCertificates(_folder));
            services.RemoveAll<IInfrastructure>();
            services.AddScoped<IInfrastructure>(provider =>
                ActivatorUtilities.CreateInstance<UdapEd.Shared.Services.Infrastructure>(provider, new HttpClient(_addresses, disposeHandler: false)));
        }));
    }

    public void Dispose()
    {
        _server.Dispose();
        _authority.Dispose();
        Directory.Delete(_folder, recursive: true);
        Directory.Delete(_outside, recursive: true);
    }

    /// <summary>What answers at the address a certificate gives for its issuer's certificate.</summary>
    private sealed class IssuerAddresses : HttpMessageHandler
    {
        public Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> Answer { get; set; } =
            (_, _) => throw new HttpRequestException("No such host is known.");

        public List<string> Asked { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            Asked.Add(request.RequestUri!.ToString());
            return Answer(request, cancel);
        }
    }

    /// <summary>A self-signed certificate as a PKCS#12 with the password the packaged ones have.</summary>
    private static (byte[] Pkcs12, string Thumbprint) Packaged(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        return (certificate.Export(X509ContentType.Pkcs12, "udap-test"), certificate.Thumbprint);
    }

    public static TheoryData<string, string, string> PackagedEntries()
    {
        var entries = new TheoryData<string, string, string>();

        foreach (var entry in PrePackagedClientCerts.Entries)
        {
            entries.Add("Register/UploadTestClientCertificate", "Register/IsClientCertificateLoaded", entry.CertificateName);
        }

        foreach (var entry in PrePackagedCertificationCerts.Entries)
        {
            entries.Add("Certifications/LoadTestCertificate", "Certifications/IsClientCertificateLoaded", entry.CertificateName);
        }

        entries.Add("MutualTLS/UploadTestClientCertificate", "MutualTLS/IsClientCertificateLoaded", PrePackagedClientCerts.MutualTls);

        return entries;
    }

    [Theory]
    [MemberData(nameof(PackagedEntries))]
    public async Task EveryPackagedEntryLoadsByTheNameThePagePosts(string load, string status, string name)
    {
        using var browser = _server.Visitor();

        // Where the file is not there, as on a machine without the packaged files, the answer is what it always was.
        var absent = await browser.PutAsJsonAsync(load, name);
        absent.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await absent.Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web))!.CertLoaded.ShouldBe(CertLoadedEnum.InvalidPassword);

        var (pkcs12, thumbprint) = Packaged("packaged");
        await File.WriteAllBytesAsync(Path.Combine(_folder, Path.GetFileName(name)), pkcs12);

        var loaded = await browser.PutAsJsonAsync(load, name);
        loaded.StatusCode.ShouldBe(HttpStatusCode.OK);
        var shown = (await loaded.Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web))!;
        shown.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
        shown.Thumbprint.ShouldBe(thumbprint);
        (await browser.GetFromJsonAsync<CertificateStatusViewModel>(status, Web))!.Thumbprint.ShouldBe(thumbprint);
    }

    [Theory]
    [InlineData("Register/UploadTestClientCertificate", "Register/IsClientCertificateLoaded")]
    [InlineData("Certifications/LoadTestCertificate", "Certifications/IsClientCertificateLoaded")]
    [InlineData("MutualTLS/UploadTestClientCertificate", "MutualTLS/IsClientCertificateLoaded")]
    public async Task APathTheCallerMadeUpIsRefusedAndNoFileIsOpened(string load, string status)
    {
        using var browser = _server.Visitor();

        // Real certificates with the well-known password, each where a made-up path could reach it: outside
        // the folder, one level above it, and inside it under a name that is not on the list.
        var (pkcs12, _) = Packaged("not packaged");
        var outside = Path.Combine(_outside, "elsewhere.pfx");
        var above = Path.Combine(Path.GetDirectoryName(_folder)!, $"udaped-above-{Guid.NewGuid():N}.pfx");
        await File.WriteAllBytesAsync(outside, pkcs12);
        await File.WriteAllBytesAsync(above, pkcs12);
        await File.WriteAllBytesAsync(Path.Combine(_folder, "unlisted.pfx"), pkcs12);

        try
        {
            string[] madeUp =
            [
                outside,
                above,
                new Uri(outside).AbsoluteUri,
                "..\\..\\appsettings.json",
                "../../appsettings.json",
                "appsettings.json",
                "%2e%2e%2f%2e%2e%2fappsettings.json",
                Uri.EscapeDataString(outside),
                $"CertificateStore/../{Path.GetFileName(above)}",
                "CertificateStore/unlisted.pfx",
                "unlisted.pfx",
                "nope.pfx",
                ""
            ];

            foreach (var name in madeUp)
            {
                var refused = await browser.PutAsJsonAsync(load, name);

                refused.StatusCode.ShouldBe(HttpStatusCode.BadRequest, name);
                (await refused.Content.ReadAsStringAsync()).ShouldContain(PackagedCertificates.Refusal);
            }

            // Nothing was opened: the session holds no certificate.
            (await browser.GetFromJsonAsync<CertificateStatusViewModel>(status, Web))!.CertLoaded.ShouldBe(CertLoadedEnum.Negative);
        }
        finally
        {
            File.Delete(above);
        }
    }

    /// <summary>A browser whose session holds a client certificate from the test authority, uploaded as a file is.</summary>
    private async Task<HttpClient> WithClientCertificate(bool issuerInTheFile)
    {
        using var key = CertificateKeys.Create(CertificateKeys.EcdsaP384);
        var names = JsonDocument.Parse("""[{"type":"uri","value":"https://client.example/app"}]""").RootElement;
        using var issued = _authority.Issue(
            CertificateKeys.SigningRequestPem(key, "A client", "https://client.example/app"), names, DateTimeOffset.UtcNow)!;
        using var withKey = CertificateKeys.WithPrivateKey(issued.ExportCertificatePem(), key.Pkcs8Pem());
        var file = new X509Certificate2Collection(withKey);

        if (issuerInTheFile)
        {
            file.Add(_authority.Intermediate);
        }

        var browser = _server.Visitor();
        (await browser.PostAsJsonAsync("Register/UploadClientCertificate", Convert.ToBase64String(file.Export(X509ContentType.Pkcs12, "secret")!)))
            .StatusCode.ShouldBe(HttpStatusCode.OK);
        var loaded = await (await browser.PostAsJsonAsync("Register/ValidateCertificate", "secret")).Content.ReadFromJsonAsync<CertificateStatusViewModel>(Web);
        loaded!.CertLoaded.ShouldBe(CertLoadedEnum.Positive);

        return browser;
    }

    private static async Task<List<string>> Issuers(HttpClient browser)
    {
        var response = await browser.GetAsync("Infrastructure/ResolveAiaIntermediates");
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<List<string>>(body, Web)!;
    }

    [Fact]
    public async Task AnIssuerThatCanBeFetchedIsFetchedAsBefore()
    {
        _addresses.Answer = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(_authority.Intermediate.RawData)
        });
        using var browser = await WithClientCertificate(issuerInTheFile: false);

        (await Issuers(browser)).ShouldBe([Convert.ToBase64String(_authority.Intermediate.RawData)]);
        _addresses.Asked.ShouldBe([TestCertificateAuthority.IssuerAddress]);
    }

    [Fact]
    public async Task AnIssuerAddressThatCannotBeReachedIsLeftOutAndTheCallStillAnswers()
    {
        // Nothing answers at the address, and the file brought no issuer: there is none to add, and that is the answer.
        using var alone = await WithClientCertificate(issuerInTheFile: false);
        (await Issuers(alone)).ShouldBeEmpty();
        _addresses.Asked.ShouldBe([TestCertificateAuthority.IssuerAddress]);

        // The issuer that came in the file is still used. Before, the failed fetch threw it away with a 500.
        using var withIssuer = await WithClientCertificate(issuerInTheFile: true);
        (await Issuers(withIssuer)).ShouldBe([Convert.ToBase64String(_authority.Intermediate.RawData)]);

        // What is at the address is not a certificate: the same.
        _addresses.Answer = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>not here</html>") });
        using var page = await WithClientCertificate(issuerInTheFile: true);
        (await Issuers(page)).ShouldBe([Convert.ToBase64String(_authority.Intermediate.RawData)]);

        // And the status every page polls answers as for any loaded certificate.
        var status = (await withIssuer.GetFromJsonAsync<CertificateStatusViewModel>("Register/IsClientCertificateLoaded", Web))!;
        status.CertLoaded.ShouldBe(CertLoadedEnum.Positive);
    }

    [Fact]
    public async Task AnIssuerAddressThatNeverAnswersCostsAFewSecondsAndNoMore()
    {
        _addresses.Answer = async (_, cancel) =>
        {
            await Task.Delay(Timeout.Infinite, cancel);
            return new HttpResponseMessage(HttpStatusCode.OK);
        };
        using var browser = await WithClientCertificate(issuerInTheFile: true);
        var started = System.Diagnostics.Stopwatch.StartNew();

        (await Issuers(browser)).ShouldBe([Convert.ToBase64String(_authority.Intermediate.RawData)]);

        started.Elapsed.ShouldBeGreaterThan(InfrastructureController.AiaTimeout - TimeSpan.FromSeconds(1));
        started.Elapsed.ShouldBeLessThan(InfrastructureController.AiaTimeout + TimeSpan.FromSeconds(10));
    }
}
