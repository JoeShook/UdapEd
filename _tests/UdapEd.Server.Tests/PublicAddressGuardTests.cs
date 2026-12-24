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
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Microsoft.IdentityModel.Tokens;
using UdapEd.Server.Services.Outbound;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>Which addresses count as the public internet.</summary>
public class PublicAddressRangeTests
{
    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("9.255.255.255")]
    [InlineData("11.0.0.0")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.0")]
    [InlineData("126.255.255.255")]
    [InlineData("128.0.0.1")]
    [InlineData("169.253.255.255")]
    [InlineData("169.255.0.0")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.0")]
    [InlineData("192.167.255.255")]
    [InlineData("192.169.0.0")]
    [InlineData("223.255.255.255")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("64:ff9b::808:808")]
    public void APublicAddressIsAllowed(string address) =>
        PublicAddressGuard.IsPublic(IPAddress.Parse(address)).ShouldBeTrue();

    [Theory]
    // Loopback
    [InlineData("127.0.0.1")]
    [InlineData("127.255.255.254")]
    [InlineData("::1")]
    // Private
    [InlineData("10.0.0.1")]
    [InlineData("10.255.255.255")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.1")]
    [InlineData("192.168.255.255")]
    // Link-local, where the cloud metadata service answers
    [InlineData("169.254.169.254")]
    [InlineData("169.254.0.1")]
    [InlineData("fe80::1")]
    [InlineData("febf::1")]
    // Carrier-grade NAT
    [InlineData("100.64.0.1")]
    [InlineData("100.127.255.255")]
    // "This network", multicast, reserved and broadcast
    [InlineData("0.0.0.0")]
    [InlineData("0.1.2.3")]
    [InlineData("224.0.0.1")]
    [InlineData("239.255.255.255")]
    [InlineData("240.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("ff02::1")]
    // Unique local and site-local
    [InlineData("fc00::1")]
    [InlineData("fd12:3456:789a::1")]
    [InlineData("fec0::1")]
    // An IPv4 address carried inside an IPv6 one is judged as the IPv4 address
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:10.1.2.3")]
    [InlineData("::ffff:172.16.5.5")]
    [InlineData("::ffff:192.168.1.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::ffff:100.64.0.1")]
    [InlineData("::ffff:0.0.0.0")]
    [InlineData("::ffff:224.0.0.1")]
    [InlineData("::ffff:255.255.255.255")]
    [InlineData("::127.0.0.1")]
    [InlineData("64:ff9b::a9fe:a9fe")]
    [InlineData("64:ff9b::7f00:1")]
    public void AnAddressInsideANetworkIsRefused(string address) =>
        PublicAddressGuard.IsPublic(IPAddress.Parse(address)).ShouldBeFalse();
}

/// <summary>The "Outbound:AllowPrivateAddresses" setting and what it is when nothing sets it.</summary>
public class OutboundOptionsTests
{
    [Theory]
    [InlineData("Development", null, true)]
    [InlineData("Production", null, false)]
    [InlineData("Staging", null, false)]
    [InlineData("Development", "false", false)]
    [InlineData("Production", "true", true)]
    public void PrivateAddressesAreAllowedOnADevelopersMachineUnlessTheSettingSaysOtherwise(string environment, string? setting, bool allowed)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Outbound:AllowPrivateAddresses"] = setting })
            .Build();

        OutboundOptions.AllowsPrivateAddresses(configuration, new Environment(environment)).ShouldBe(allowed);
    }

    private sealed class Environment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "UdapEd";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}

/// <summary>
/// The clients UdapEd's own server makes do not connect to addresses inside its network, whether the address is
/// given outright, hides behind a name, or is where another server redirects to.
/// </summary>
public class PublicAddressGuardTests
{
    /// <summary>Clients a visitor's address reaches: the plain one controllers are given, and the typed ones.</summary>
    public static TheoryData<string> VisitorFacingClients => new([.. OutsideARequest, "FhirClientWithUrlProvider"]);

    /// <summary>
    /// The same without FhirClientWithUrlProvider, whose handlers record each answer on the request UdapEd is
    /// serving and so cannot finish a call outside one.
    /// </summary>
    public static TheoryData<string> ClientsThatWorkOutsideARequest => new(OutsideARequest);

    private static readonly string[] OutsideARequest = ["", "IUdapClient", "CertificateDownloadCache", "ICdsService", "IServiceExchange"];

    private static WebApplicationFactory<Program> App(bool allowPrivateAddresses, Action<IServiceCollection>? services = null) =>
        ServerFactory.Create().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Outbound:AllowPrivateAddresses", allowPrivateAddresses ? "true" : "false");
            builder.ConfigureTestServices(collection => services?.Invoke(collection));
        });

    private static HttpClient Client(WebApplicationFactory<Program> app, string name = "") =>
        app.Services.GetRequiredService<IHttpClientFactory>().CreateClient(name);

    private static async Task ShouldBeRefusedAsync(HttpClient client, string url, string host)
    {
        var refusal = await Should.ThrowAsync<OutboundAddressRefusedException>(() => client.GetAsync(url));
        refusal.Message.ShouldBe($"UdapEd does not fetch from addresses inside its own network ({host}).");
        refusal.Host.ShouldBe(host);
    }

    [Theory]
    [MemberData(nameof(VisitorFacingClients))]
    public async Task ALoopbackAddressIsRefusedAndNeverContacted(string name)
    {
        await using var target = await LoopbackServer.StartAsync();
        await using var app = App(allowPrivateAddresses: false);

        await ShouldBeRefusedAsync(Client(app, name), $"http://127.0.0.1:{target.Port}/", "127.0.0.1");

        target.Requests.ShouldBe(0);
    }

    [Fact]
    public async Task TheCloudMetadataAddressIsRefused()
    {
        await using var app = App(allowPrivateAddresses: false);

        await ShouldBeRefusedAsync(Client(app), "http://169.254.169.254/computeMetadata/v1/", "169.254.169.254");
    }

    [Fact]
    public async Task ANameThatResolvesToLoopbackIsRefused()
    {
        await using var target = await LoopbackServer.StartAsync();
        await using var app = App(allowPrivateAddresses: false);

        await ShouldBeRefusedAsync(Client(app), $"http://localhost:{target.Port}/", "localhost");

        target.Requests.ShouldBe(0);
    }

    [Fact]
    public async Task AnIpv6LoopbackAddressIsRefused()
    {
        await using var app = App(allowPrivateAddresses: false);

        await ShouldBeRefusedAsync(Client(app), "http://[::1]:8080/", "[::1]");
        await ShouldBeRefusedAsync(Client(app), "http://[::ffff:127.0.0.1]:8080/", "[::ffff:127.0.0.1]");
    }

    [Theory]
    [MemberData(nameof(ClientsThatWorkOutsideARequest))]
    public async Task ALoopbackServerIsReachedWhenPrivateAddressesAreAllowed(string name)
    {
        await using var target = await LoopbackServer.StartAsync();
        await using var app = App(allowPrivateAddresses: true);

        (await Client(app, name).GetStringAsync($"http://127.0.0.1:{target.Port}/")).ShouldBe("ok");
        (await Client(app, name).GetStringAsync($"http://localhost:{target.Port}/")).ShouldBe("ok");
    }

    [Fact]
    public async Task ARedirectToAnAddressInsideTheNetworkIsRefused()
    {
        await using var inside = await LoopbackServer.StartAsync();
        var destination = "";
        await using var allowed = await LoopbackServer.StartAsync(context =>
        {
            if (context.Request.Path == "/hop")
            {
                context.Response.Redirect(destination);
                return Task.CompletedTask;
            }

            return context.Response.WriteAsync("ok");
        });

        // One loopback port stands for a server on the public internet; every other address is judged as usual.
        await using var app = App(allowPrivateAddresses: false, services => services.AddSingleton<OutboundAddressPolicy>(
            endpoint => (IPAddress.IsLoopback(endpoint.Address) && endpoint.Port == allowed.Port) || PublicAddressGuard.PublicOnly(endpoint)));
        var client = Client(app);

        (await client.GetStringAsync($"http://127.0.0.1:{allowed.Port}/")).ShouldBe("ok");

        destination = $"http://127.0.0.1:{inside.Port}/";
        await ShouldBeRefusedAsync(client, $"http://127.0.0.1:{allowed.Port}/hop", "127.0.0.1");
        inside.Requests.ShouldBe(0);

        destination = "http://169.254.169.254/computeMetadata/v1/";
        await ShouldBeRefusedAsync(client, $"http://127.0.0.1:{allowed.Port}/hop", "169.254.169.254");

        destination = $"http://localhost:{inside.Port}/";
        await ShouldBeRefusedAsync(client, $"http://127.0.0.1:{allowed.Port}/hop", "localhost");
        inside.Requests.ShouldBe(0);
    }

    [Fact]
    public async Task AnAddressIsLookedAtOncePerConnectionNotOncePerRequest()
    {
        await using var target = await LoopbackServer.StartAsync();
        var looks = 0;
        await using var app = App(allowPrivateAddresses: false, services => services.AddSingleton<OutboundAddressPolicy>(_ =>
        {
            Interlocked.Increment(ref looks);
            return true;
        }));
        var client = Client(app);

        for (var request = 0; request < 5; request++)
        {
            (await client.GetStringAsync($"http://127.0.0.1:{target.Port}/")).ShouldBe("ok");
        }

        target.Requests.ShouldBe(5);
        looks.ShouldBe(1);
    }

    [Fact]
    public async Task AHandlerMadeByHandIsGuardedToo()
    {
        await using var target = await LoopbackServer.StartAsync();
        await using var app = App(allowPrivateAddresses: false);
        var guard = app.Services.GetRequiredService<PublicAddressGuard>();

        using var client = new HttpClient(guard.Pipeline(new SocketsHttpHandler()));

        await ShouldBeRefusedAsync(client, $"http://127.0.0.1:{target.Port}/", "127.0.0.1");
        await ShouldBeRefusedAsync(client, "http://169.254.169.254/", "169.254.169.254");
        target.Requests.ShouldBe(0);
    }

    [Fact]
    public async Task AClientForAnAddressTheOperatorChoseIsNotGuarded()
    {
        await using var target = await LoopbackServer.StartAsync();
        await using var app = App(allowPrivateAddresses: false, services => services.AddHttpClient("operator").CallsOperatorChosenAddress());

        (await Client(app, "operator").GetStringAsync($"http://127.0.0.1:{target.Port}/")).ShouldBe("ok");
    }

    [Fact]
    public void WithPrivateAddressesAllowedAHandlerIsLeftAsItWas()
    {
        var handler = new PublicAddressGuard(null).Protect(new SocketsHttpHandler());

        handler.ConnectCallback.ShouldBeNull();
    }
}

/// <summary>The pages that fetch an address for a visitor say why, in their usual way, when it is refused.</summary>
public class OutboundRefusalOnThePagesTests : IAsyncLifetime
{
    private const string Inside = "http://169.254.169.254/x";
    private const string Refusal = "UdapEd does not fetch from addresses inside its own network (169.254.169.254).";

    private readonly WebApplicationFactory<Program> _app = ServerFactory.Create();
    private HttpClient _visitor = null!;

    public Task InitializeAsync()
    {
        _visitor = _app.Visitor();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync() => await _app.DisposeAsync();

    private static string Query(string url) => Uri.EscapeDataString(url);

    [Fact]
    public async Task ACertificateAddressShowsTheRefusalWhereTheCertificateWouldBe()
    {
        var response = await _visitor.GetAsync($"Infrastructure/GetX509ViewModel?url={Query(Inside)}");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain(Refusal);
    }

    [Fact]
    public async Task ARevocationListAddressShowsTheRefusalWhereTheListWouldBe()
    {
        var response = await _visitor.GetAsync($"Infrastructure/GetCrldata?url={Query(Inside)}");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain(Refusal);
    }

    [Fact]
    public async Task AnIssuerAddressIsABadRequestThatSaysWhy()
    {
        var response = await _visitor.GetAsync($"Infrastructure/AddIntermediateX509?url={Query(Inside)}");

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldBe(Refusal);
    }

    [Fact]
    public async Task DiscoveryShowsTheRefusalAmongItsFindings()
    {
        using var key = RSA.Create(2048);
        using var anchor = new CertificateRequest("CN=anchor", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        (await _visitor.PostAsJsonAsync("Metadata/UploadAnchorCertificate", Convert.ToBase64String(anchor.RawData))).EnsureSuccessStatusCode();

        var response = await _visitor.GetAsync($"Metadata?metadataUrl={Query("https://169.254.169.254/fhir")}&community=");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain(Refusal);
    }

    [Theory]
    [InlineData("Metadata/UnValidated?metadataUrl={0}&community=", HttpStatusCode.OK)]
    [InlineData("Metadata/Communities?metadataUrl={0}", HttpStatusCode.OK)]
    [InlineData("Metadata/Smart?metadataUrl={0}", HttpStatusCode.NoContent)]
    [InlineData("Metadata/metadata?metadataUrl={0}", HttpStatusCode.BadRequest)]
    public async Task AProbeOfAnAddressInsideTheNetworkFindsNothing(string path, HttpStatusCode expected)
    {
        var response = await _visitor.GetAsync(string.Format(path, Query("https://169.254.169.254/fhir")));

        response.StatusCode.ShouldBe(expected);
    }

    [Theory]
    [InlineData("Access/RequestToken/client_credentials")]
    [InlineData("Access/RequestToken/authorization_code")]
    public async Task ATokenRequestShowsTheRefusalAsItsError(string path)
    {
        var response = await _visitor.PostAsJsonAsync(path, new
        {
            Address = Inside,
            Version = "1.1",
            ClientAssertion = new { Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", Value = "assertion" },
            Code = "code",
            RedirectUri = "https://client.example/callback"
        });

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var token = await response.Content.ReadFromJsonAsync<TokenResponseModel>();
        token!.IsError.ShouldBeTrue();
        token.Error.ShouldBe(Refusal);
    }

    [Fact]
    public async Task ARegistrationIsABadRequestThatSaysWhy()
    {
        var response = await _visitor.PostAsJsonAsync("Register/Register",
            new RegistrationRequest { RegistrationEndpoint = Inside, UdapRegisterRequest = new() });

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldBe(Refusal);
    }

    [Fact]
    public async Task AnAuthorizeRequestIsABadRequestThatSaysWhy()
    {
        var response = await _visitor.GetAsync($"Access/{Base64UrlEncoder.Encode(Inside + "?response_type=code")}?method=Get");

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldBe(Refusal);
    }

    [Fact]
    public async Task AFhirReadSaysWhyInItsUsualResourceServerError()
    {
        var response = await _visitor.PostAsJsonAsync("Fhir/Get", Inside);

        response.StatusCode.ShouldBe(HttpStatusCode.BadGateway);
        (await response.Content.ReadAsStringAsync()).ShouldContain(Refusal);
    }

    [Fact]
    public async Task AFhirSearchIsABadRequestThatSaysWhy()
    {
        var response = await _visitor.PostAsJsonAsync("Fhir/PostSearch",
            new SearchForm { Url = Inside, Resource = "Patient", FormUrlEncoded = ["name=x"] });

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldBe(Refusal);
    }
}

/// <summary>The mutual TLS client still presents its certificate and trusts only the roots it is given.</summary>
public class MutualTlsHandlerTests
{
    [Fact]
    public async Task TheClientCertificateIsPresentedAndTheGivenRootIsTrusted()
    {
        using var serverCertificate = SelfSigned("CN=localhost", server: true);
        using var clientCertificate = SelfSigned("CN=mtls-client", server: false);
        await using var server = await LoopbackServer.StartAsync(
            context => context.Response.WriteAsync(context.Connection.ClientCertificate?.Thumbprint ?? "none"), serverCertificate);

        using var handler = MutualTlsHandler.Create(clientCertificate, [serverCertificate], NullLogger.Instance);
        using var client = new HttpClient(new PublicAddressGuard(null).Pipeline(handler));

        (await client.GetStringAsync($"https://localhost:{server.Port}/")).ShouldBe(clientCertificate.Thumbprint);
    }

    [Fact]
    public async Task AServerThatDoesNotChainToTheGivenRootIsNotTrusted()
    {
        using var serverCertificate = SelfSigned("CN=localhost", server: true);
        using var anotherRoot = SelfSigned("CN=another root", server: true);
        using var clientCertificate = SelfSigned("CN=mtls-client", server: false);
        await using var server = await LoopbackServer.StartAsync(certificate: serverCertificate);

        using var handler = MutualTlsHandler.Create(clientCertificate, [anotherRoot], NullLogger.Instance);
        using var client = new HttpClient(handler);

        await Should.ThrowAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{server.Port}/"));
        server.Requests.ShouldBe(0);
    }

    private static X509Certificate2 SelfSigned(string subject, bool server)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(server, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")], false));

        if (server)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());
        }

        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

        // Windows TLS cannot use a key that lives only in memory, so the certificate goes through a PKCS #12.
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }
}
