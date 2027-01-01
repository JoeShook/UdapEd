#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using UdapEd.Shared.Model;
using Hl7.Fhir.Rest;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.Options;
using Serilog;
using Serilog.Events;
using Serilog.Sinks.SystemConsole.Themes;
using System.Net;
using System.Text.Json.Serialization;
using Udap.CdsHooks.Model;
using Udap.Client;
using Udap.Client.Configuration;
using Microsoft.Extensions.Http;
using Udap.Common.Certificates;
using UdapEd.Server;
using UdapEd.Server.Accounts;
using UdapEd.Server.Certificates;
using UdapEd.Server.Data;
using UdapEd.Server.Extensions;
using UdapEd.Server.Rest;
using UdapEd.Server.Services.Authentication;
using UdapEd.Server.Services.Outbound;
using UdapEd.Server.Sigyll;
using UdapEd.Server.Services.Fhir;
using UdapEd.Shared.Services;
using UdapEd.Shared.Services.Authentication;
using UdapEd.Shared.Services.Cds;
using UdapEd.Shared.Services.Fhir;
using CdsService = UdapEd.Shared.Services.Cds.CdsService;
using FhirClientWithUrlProvider = UdapEd.Shared.Services.FhirClientWithUrlProvider;
using IBaseUrlProvider = UdapEd.Shared.Services.IBaseUrlProvider;

// A second copy of this server, started by the first, forwards the HTTPS requests of sessions that require hybrid
// post-quantum TLS. See HybridPqcForwarder.
if (args.Contains(HybridPqcForwarder.ModeArgument))
{
    return await HybridPqcForwarder.RunAsync();
}

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Host.UseSerilog((ctx, lc) => lc
    .MinimumLevel.Debug()
    .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
    .MinimumLevel.Override("Microsoft.Hosting.Lifetime", LogEventLevel.Information)
    .MinimumLevel.Override("Microsoft.AspNetCore.Authentication", LogEventLevel.Information)
    .MinimumLevel.Override("IdentityModel", LogEventLevel.Debug)
    .MinimumLevel.Override("Duende.Bff", LogEventLevel.Debug)
    .Enrich.FromLogContext()
    .WriteTo.Console(
        outputTemplate:
        "[{Timestamp:HH:mm:ss} {Level}] {SourceContext}{NewLine}{Message:lj}{NewLine}{Exception}{NewLine}",
        theme: AnsiConsoleTheme.Code));

// Mount Cloud Secrets
builder.Configuration.AddJsonFile("/secret/udapEdAppsettings", true, false);

// Identity services a consumer app signs the user in at before it asks a data holder for access.
builder.Services.Configure<List<UdapEd.Server.Controllers.IdentityProviderOptions>>(
    builder.Configuration.GetSection("IdentityProviders"));
builder.Services.Configure<UdapEd.Server.Controllers.IdentityProviderClientOptions>(
    builder.Configuration.GetSection("IdentityProviderClient"));
builder.Services.Configure<UdapEd.Server.Services.IdentityProviderClientIssuerOptions>(
    builder.Configuration.GetSection("IdentityProviderClientIssuer"));
builder.Services.AddSingleton<UdapEd.Server.Services.IdentityProviderClientCertificates>();
builder.Services.AddSingleton<UdapEd.Server.Services.IdentityProviderClientIssuer>();

// Outbound TLS ("Tls" settings): TLS 1.3 only, or hybrid post-quantum key exchange only. Verify stops startup when
// hybrid PQC is required but this runtime can't enforce it.
OutboundTls.Configure(builder.Configuration.GetSection("Tls").Get<OutboundTlsOptions>() ?? new OutboundTlsOptions());
Console.WriteLine(OutboundTls.Verify());
// Every client from IHttpClientFactory gets those TLS settings and the outbound address guard ("Outbound" settings):
// away from a developer's machine UdapEd does not connect to loopback, private or link-local addresses, whatever
// address a visitor gives it. Handlers created by hand get both from PublicAddressGuard.Pipeline.
var allowPrivateAddresses = builder.AddOutboundAddressGuard();
// The Settings page's "Require hybrid post-quantum TLS" switch: every client gets the per-session switch handler, and
// the forwarder process starts wherever OpenSSL has ML-KEM.
builder.Services.AddSingleton<IHttpMessageHandlerBuilderFilter, HybridPqcHandlerFilter>();
var hybridSwitchProblem = OutboundTls.SessionSwitchProblem();
if (!OutboundTls.Options.RequireHybridPqc && hybridSwitchProblem == null)
{
    HybridPqcForwarder.Start(OutboundTls.Options.HybridPqcConfig, allowPrivateAddresses);
}
else if (hybridSwitchProblem != null)
{
    Console.WriteLine($"Hybrid post-quantum session switch unavailable: {hybridSwitchProblem}");
}

builder.Services.AddSingleton<CrlCacheService>();

builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromMinutes(60);
    options.Cookie.SameSite = SameSiteMode.None;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.Name = ".FhirLabs.UdapEd";
    options.Cookie.IsEssential = true;
});

builder.Services.AddControllersWithViews(options =>
{
    // options.Filters.Add(new UserPreferenceFilter());
    options.Filters.Add(new OutboundRefusalFilter());
})
.AddJsonOptions(options =>
{
    options.JsonSerializerOptions.Converters.Add(new FhirResourceConverter());
    options.JsonSerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingDefault;
});

builder.Services.AddRazorPages();
// builder.Services.AddBff();

//
// builder.Services.AddAuthentication(options =>
//     {
//         options.DefaultScheme = "cookie";
//         options.DefaultChallengeScheme = "oidc";
//         options.DefaultSignOutScheme = "oidc";
//     })
//     .AddCookie("cookie", options =>
//     {
//         options.Cookie.Name = "__UdapClientBackend";
//         options.Cookie.SameSite = SameSiteMode.Strict;
//     })
//     .AddOpenIdConnect("oidc", options =>
//     {
//         options.Authority = "https://loclahost:5002";
//
//         // Udap Authorization code flow
//         options.ClientId = "interactive.confidential";  //TODO Dynamic
//         options.ClientSecret = "secret";
//         options.ResponseType = "code";
//         options.ResponseMode = "query";
//
//         options.MapInboundClaims = false;
//         options.GetClaimsFromUserInfoEndpoint = true;
//         options.SaveTokens = true;
//
//         // request scopes + refresh tokens
//         options.Scope.Clear();
//         options.Scope.Add("openid");
//         options.Scope.Add("profile");
//         options.Scope.Add("api");
//         options.Scope.Add("offline_access");
//
//     });

builder.Services.AddSingleton<CertificateCacheSettings>();
builder.Services.AddUdapCertificateCache();
builder.Services.AddHttpClient<CertificateDownloadCache>();
builder.Services.AddSingleton<CertificateDownloadCache>();
builder.Services.AddSingleton<ICertificateDownloadCache>(sp =>
    new ConditionalCertificateDownloadCache(
        sp.GetRequiredService<CertificateDownloadCache>(),
        sp.GetRequiredService<CertificateCacheSettings>()));
builder.Services.AddScoped<TrustChainValidator>();
builder.Services.AddScoped<UdapClientDiscoveryValidator>();
builder.Services.AddHttpClient<IUdapClient, UdapClient>()
    .AddHttpMessageHandler(sp => new HeaderAugmentationHandler(sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>()));

builder.Services.AddScoped<IBaseUrlProvider, BaseUrlProvider>();
builder.Services.AddScoped<IAccessTokenProvider, AccessTokenProvider>();
builder.Services.AddSingleton<IFhirClientOptionsProvider, FhirClientOptionsProvider>();
builder.Services.AddSingleton<CustomDecompressionHandler>(sp =>
{
    var handler = new CustomDecompressionHandler(
        sp.GetRequiredService<IFhirClientOptionsProvider>(),
        sp.GetRequiredService<IHttpContextAccessor>());
    handler.InnerHandler = sp.GetRequiredService<PublicAddressGuard>().Pipeline(new SocketsHttpHandler());
    return handler;
});

// builder.Services.AddHttpClient("FhirClient")
//     .AddHttpMessageHandler<CustomDecompressionHandler>();

builder.Services.AddHttpClient<FhirClientWithUrlProvider>((sp, httpClient) =>
{ })
    .AddHttpMessageHandler(sp => new AuthTokenHttpMessageHandler(sp.GetRequiredService<IAccessTokenProvider>()))
    .AddHttpMessageHandler(sp => new DPoPResourceHandler(
        sp.GetRequiredService<IHttpContextAccessor>(),
        sp.GetRequiredService<ILogger<DPoPResourceHandler>>()))
    .AddHttpMessageHandler(sp => new HeaderAugmentationHandler(sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>()))
    .AddHttpMessageHandler(sp => new UnauthorizedResponseHandler(sp.GetRequiredService<IHttpContextAccessor>()))
    .AddHttpMessageHandler(sp => new CustomDecompressionHandler(
        sp.GetRequiredService<IFhirClientOptionsProvider>(),
        sp.GetRequiredService<IHttpContextAccessor>()))
    .AddHttpMessageHandler(sp => new RequestCaptureHandler(
        sp.GetRequiredService<IHttpContextAccessor>()));

builder.Services.AddTransient<IClientCertificateProvider, ClientCertificateProvider>();
builder.Services.AddScoped<IInfrastructure, Infrastructure>();
builder.Services.AddSingleton(new PackagedCertificates(Path.Combine(builder.Environment.ContentRootPath, PackagedCertificates.Folder)));
builder.Services.AddHttpClient<ICdsService, CdsService>();
builder.Services.AddHttpClient<IServiceExchange, ServiceExchange>();


//
// This does not allow you to let the client dynamically load new mTLS certificates.  The HttpHandler doesn't reenter.
//

// builder.Services.AddHttpClient<FhirMTlsClientWithUrlProvider>((sp, httpClient) =>
//     {})
//     .AddHttpMessageHandler(sp => new HeaderAugmentationHandler(sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>()))
//     .ConfigurePrimaryHttpMessageHandler((sp) =>
//     {
//         var certificateProvider = sp.GetRequiredService<IClientCertificateProvider>();
//         var httpClientHandler = new HttpClientHandler();
//         var certificate = certificateProvider.GetClientCertificate(default);
//         if (certificate != null)
//         {
//             Log.Logger.Information($"mTLS Client: {certificate.Thumbprint}");
//             httpClientHandler.ClientCertificates.Add(certificate);
//         }
//         return httpClientHandler;
//     });

//
// Could take some effort to implement a pool based on thumbprint of the client certificate,
// but we won't exhaust ports when it is just a client tool.  
// I could cache Handlers.  After all there won't be a DNS issue because the IPs for this sort
// of mTLS relationship is typically static.
//
//
builder.Services.AddTransient<FhirMTlsClientWithUrlProvider>(sp =>
{
    var baeUrlProvider = sp.GetRequiredService<IBaseUrlProvider>();
    var certificateProvider = sp.GetRequiredService<IClientCertificateProvider>();
    var certificate = certificateProvider.GetClientCertificate();
    var anchorCertificate = certificateProvider.GetAnchorCertificates();
    // var intermediateCertificate = new X509Certificate2Collection(new X509Certificate2("SureFhirmTLS_Intermediate.cer"));
    
    if (certificate != null)
    {
        Log.Logger.Information($"mTLS Client: {certificate.Thumbprint}");
    }

    // A SocketsHttpHandler, so the outbound address guard can vet the address it connects to.
    var httpClientHandler = MutualTlsHandler.Create(certificate, anchorCertificate, sp.GetRequiredService<ILogger<Program>>());
    
    var fhirMTlsProvider = new FhirMTlsClientWithUrlProvider(
        baeUrlProvider, 
        new HttpClient(sp.GetRequiredService<PublicAddressGuard>().Pipeline(httpClientHandler)),
        new FhirClientSettings(){PreferredFormat = ResourceFormat.Json});

    return fhirMTlsProvider;
});



var url = builder.Configuration["FHIR_TERMINOLOGY_ROOT_URL"];

var settings = new FhirClientSettings
{
    PreferredFormat = ResourceFormat.Json,
    VerifyFhirVersion = false,
};


// The terminology server is the operator's choice (FHIR_TERMINOLOGY_ROOT_URL), never a visitor's: its own handler,
// without the outbound address guard.
builder.Services.AddHttpClient("FhirTerminologyClient")
    .ConfigurePrimaryHttpMessageHandler(() => OutboundTls.Apply(new HttpClientHandler()
    {
        AutomaticDecompression = DecompressionMethods.Deflate | DecompressionMethods.GZip
    }));

builder.Services.AddTransient(ctx => {

    var httpClient = ctx.GetRequiredService<IHttpClientFactory>().CreateClient("FhirTerminologyClient");
    return new FhirClient(url, httpClient, settings);
});



builder.Services.AddHttpContextAccessor();

builder.AddRateLimiting();

// Configure OpenTelemetry
builder.AddOpenTelemetry();

builder.Services.AddResponseCompression(options =>
{
    // If you want to reorder the compression providers, you can do so here.
    // options.Providers.Clear();
    // options.Providers.Add<GzipCompressionProvider>();
    // options.Providers.Add<BrotliCompressionProvider>();

    options.EnableForHttps = true;
    options.MimeTypes = ResponseCompressionDefaults.MimeTypes.Concat(new[] { "application/json" });
});

// UdapEd's own database is optional. Without it, everything stays in the browser, as it always has.
var hasDatabase = builder.AddUdapEdDatabase();

// Calling the Sigyll certificate API needs the client key the database records. It stays off without its settings.
if (hasDatabase)
{
    builder.AddSigyllConnection();

    // A signed-in person's own client certificates are ordered from Sigyll and recorded in the database.
    builder.AddAccountCertificates();

    // What people do is noted for the administrators' activity page.
    builder.AddActivityLog();
}

// Signing in to UdapEd itself is optional too. Without the "Accounts" settings everyone is a visitor.
var hasAccounts = builder.AddUdapEdAccounts();

var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName("UdapEd"); // Use a consistent app name across instances

if (!hasDatabase)
{
    dataProtection.PersistKeysToFileSystem(new DirectoryInfo(@"/var/keys/")); // Use a shared folder
}

var app = builder.Build();

OutboundTls.HttpContextAccessor = app.Services.GetRequiredService<IHttpContextAccessor>();
app.Lifetime.ApplicationStopping.Register(HybridPqcForwarder.Stop);

if (hasAccounts)
{
    app.UseForwardedHeaders();
}

app.UseSerilogRequestLogging();
app.UseResponseCompression();


// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseWebAssemblyDebugging();
}
else
{
    app.UseExceptionHandler("/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseBlazorFrameworkFiles();
app.UseStaticFiles();

app.UseRouting();
app.UseRateLimiter(); //after routing

app.UseSession();
app.UseAuthentication();
app.UseAuthorization();

if (hasDatabase)
{
    // A person's own client certificate does not stay in a browser session that is no longer theirs.
    app.UseAccountCertificateOwnerCheck();
}

app.MapRazorPages();
app.MapControllers().RequireRateLimiting(RateLimitExtensions.Policy);

app.MapFallbackToFile("index.html");
    

//
// Created to route traffic through AEGIS Touchstone via a Nginx reverse proxy in my cloud environment.
// Touchstone is also a proxy used to surveil traffic for testing and certification.  
//
if (Environment.GetEnvironmentVariable("proxy-hosts") != null)
{
    var hostMaps = Environment.GetEnvironmentVariable("proxy-hosts")?.Split(";");
    foreach (var hostMap in hostMaps!)
    {
        Log.Information($"Adding host map: {hostMap}");
        File.AppendAllText("/etc/hosts", hostMap + Environment.NewLine);
    }
}

app.Run();
return 0;

/// <summary>Named so the tests can start the server in memory.</summary>
public partial class Program;
