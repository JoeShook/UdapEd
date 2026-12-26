#region (c) 2024-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Blazored.LocalStorage;
using CommunityToolkit.Maui;
using Ganss.Xss;
using Hl7.Fhir.Rest;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Maui.LifecycleEvents;
using MudBlazor.Services;
using Serilog;
using Serilog.Events;
using System.Net;
using System.Reflection;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Certificates;
using UdapEd.Shared.Services;
using UdapEd.Shared.Services.Authentication;
using UdapEd.Shared.Services.Cds;
using UdapEd.Shared.Services.Fhir;
using UdapEd.Shared.Services.Search;
using UdapEdAppMaui.Services;
using UdapEdAppMaui.Services.Authentication;
using UdapEdAppMaui.Services.Fhir;
using UdapEdAppMaui.Services.Search;
using AuthTokenHttpMessageHandler = UdapEd.Shared.Services.Authentication.AuthTokenHttpMessageHandler;
using IAccessTokenProvider = UdapEd.Shared.Services.Authentication.IAccessTokenProvider;
using Infrastructure = UdapEdAppMaui.Services.Infrastructure;

namespace UdapEdAppMaui;
public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        // Note: Velopack's VelopackApp.Build().Run() bootstrap lives in the Windows
        // entry point (Platforms/Windows/App.xaml.cs ctor), which is the earliest
        // authored code. The background update check is kicked off below.
        var builder = MauiApp.CreateBuilder();
        builder.UseMauiCommunityToolkit();
        var flushInterval = new TimeSpan(0, 0, 1);
        
        #if MACCATALYST
            var file = Path.Combine(FileSystem.AppDataDirectory, "Application Support", "UdapEdAppMaui.log");    
        #else
            var file = Path.Combine(FileSystem.AppDataDirectory, "UdapEdAppMaui.log");
        #endif
        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .MinimumLevel.Override("Microsoft.AspNetCore.Components.RenderTree.Renderer", LogEventLevel.Warning)
            .MinimumLevel.Override("Microsoft.AspNetCore.Components.WebView", LogEventLevel.Verbose)
            .Enrich.FromLogContext()
            // .WriteTo.Console(
            //     outputTemplate:
            //     "[{Timestamp:HH:mm:ss} {Level}] {SourceContext}{NewLine}{Message:lj}{NewLine}{Exception}{NewLine}",
            //     theme: AnsiConsoleTheme.Code)
            .WriteTo.File(file,
                flushToDiskInterval: flushInterval,
                encoding: System.Text.Encoding.UTF8, 
                rollingInterval: RollingInterval.Day, 
                retainedFileCountLimit: 22,
                outputTemplate: "[{Timestamp:HH:mm:ss} {Level}] {SourceContext}{NewLine}{Message:lj}{NewLine}{Exception}")
            .CreateLogger();

        builder.Logging.AddSerilog(dispose: true);

        builder.Services.AddLogging(logging => { logging.AddDebug(); });

        builder
            .UseMauiApp<App>()
            .ConfigureFonts(fonts =>
            {
                fonts.AddFont("OpenSans-Regular.ttf", "OpenSansRegular");
            });
        
#if MACCATALYST || ANDROID
    using var stream = FileSystem.OpenAppPackageFileAsync("appsettings.json").Result;
    var config = new ConfigurationBuilder()
        .AddJsonStream(stream)
        .Build();
    builder.Configuration.AddConfiguration(config);
#endif
#if IOS
        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream("UdapEdAppMaui.appsettings.json");
        var config = new ConfigurationBuilder()
            .AddJsonStream(stream)
            .Build();
        builder.Configuration.AddConfiguration(config);
#endif
#if WINDOWS
            // Just so I can use the secrets.json on Windows.  Convenient for loading EMR Direct cert quickly.
            

        var a = Assembly.GetExecutingAssembly();
        using var stream = a.GetManifestResourceStream("UdapEdAppMaui.appsettings.json");
        var configuration = new ConfigurationBuilder()
            .AddJsonFile("appsettings.json", optional: true, reloadOnChange: true)
            .AddJsonStream(stream)
            .AddUserSecrets<RegisterService>() 
            .Build();

        builder.Configuration.AddConfiguration(configuration);

        // Register services
        builder.Services.AddSingleton<IConfiguration>(configuration);
#endif
        builder.Services.AddSingleton<CrlCacheService>();
        builder.Services.AddMauiBlazorWebView();
        builder.Services.AddScoped(sp => new HttpClient());
        builder.Services.AddMudServices();
        builder.Services.AddBlazoredLocalStorage();

        builder.Services.AddSingleton<AppSharedState>();
        builder.Services.AddSingleton<ActivityIndicator>();
        builder.Services.AddSingleton<UdapClientState>(); //Singleton in Blazor wasm and Scoped in Blazor Server
        builder.Services.AddScoped<IRegisterService, RegisterService>();
        builder.Services.AddScoped<ICertificationService, CertificationService>();
        builder.Services.AddScoped<IAccessService, AccessService>();
        builder.Services.AddSingleton<IIdentityProviderService, NullIdentityProviderService>();
        builder.Services.AddTransient<IFhirService, FhirService>();

        
        

        builder.Services.AddHttpClient("UdapEdServer", client =>
        {
            client.BaseAddress = new Uri("https://udaped.fhirlabs.net/");
        });



#if IOS
        builder.Services.AddScoped<IInfrastructure>(sp =>
            new UdapEdAppMaui.Services.IOS.Infrastructure(
                sp.GetRequiredService<IHttpClientFactory>().CreateClient("UdapEdServer"),
                sp.GetRequiredService<CertificateCacheSettings>(),
                sp.GetRequiredService<ICertificateDownloadCache>(),
                sp.GetRequiredService<ILogger<UdapEdAppMaui.Services.IOS.Infrastructure>>()
            )
        );

        builder.Services.AddScoped<IDiscoveryService>(sp =>
            new UdapEdAppMaui.Services.IOS.DiscoveryService(
                sp.GetRequiredService<IHttpClientFactory>().CreateClient("UdapEdServer"),
                sp.GetRequiredService<ILogger<UdapEdAppMaui.Services.IOS.DiscoveryService>>()
            )
        );

        builder.Services.AddSingleton<IDeviceOrientationService, DeviceOrientationService>();
#else
        builder.Services.AddScoped<IInfrastructure, Infrastructure>();
        builder.Services.AddScoped<IDiscoveryService, DiscoveryService>();
#endif

        builder.Services.AddHttpClient<ICdsService, CdsService>();
        builder.Services.AddHttpClient<IServiceExchange, ServiceExchange>();

        builder.Services.AddSingleton<CertificateCacheSettings>();
        builder.Services.AddUdapCertificateCache();
        builder.Services.AddHttpClient<CertificateDownloadCache>();
        builder.Services.AddSingleton<CertificateDownloadCache>();
        builder.Services.AddSingleton<ICertificateDownloadCache>(sp =>
            new ConditionalCertificateDownloadCache(
                sp.GetRequiredService<CertificateDownloadCache>(),
                sp.GetRequiredService<CertificateCacheSettings>()));
        builder.Services.AddTransient<TrustChainValidator>();
        builder.Services.AddTransient<UdapClientDiscoveryValidator>();
        builder.Services.AddHttpClient<IUdapClient, UdapClient>()
            .AddHttpMessageHandler(sp => new HeaderAugmentationHandler(sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>()));
        builder.Services.AddSingleton<ICapabilityLookup, CapabilityLookup>();
        builder.Services.AddScoped<IClipboardService, ClipboardService>();
        builder.Services.AddScoped<IMutualTlsService, MutualTlsService>();

        builder.Services.AddTransient<IBaseUrlProvider, BaseUrlProvider>();
        builder.Services.AddScoped<IAccessTokenProvider, AccessTokenProvider>();
        builder.Services.AddSingleton<IFhirClientOptionsProvider, FhirClientOptionsProvider>();
        builder.Services.AddTransient<HttpResponseHandler>();
        builder.Services.AddTransient<UdapEdAppMaui.Services.Authentication.DPoPResourceHandler>();

        builder.Services.AddHttpClient<FhirClientWithUrlProvider>((sp, httpClient) =>
                { })
            .AddHttpMessageHandler(sp => new AuthTokenHttpMessageHandler(sp.GetRequiredService<IAccessTokenProvider>()))
            .AddHttpMessageHandler<UdapEdAppMaui.Services.Authentication.DPoPResourceHandler>()
            .AddHttpMessageHandler(sp => new HeaderAugmentationHandler(sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>()))
            .AddHttpMessageHandler(sp => new CustomDecompressionHandler(
                sp.GetRequiredService<IFhirClientOptionsProvider>(),
                sp.GetRequiredService<ILogger<CustomDecompressionHandler>>()
            ))
            .AddHttpMessageHandler<HttpResponseHandler>();

        builder.Services.AddTransient<IClientCertificateProvider, ClientCertificateProvider>();

        builder.Services.AddTransient<FhirMTlsClientWithUrlProvider>(sp =>
        {
            var baeUrlProvider = sp.GetRequiredService<IBaseUrlProvider>();
            var httpClientHandler = new System.Net.Http.HttpClientHandler();
            var certificateProvider = sp.GetRequiredService<IClientCertificateProvider>();
            var certificate = certificateProvider.GetClientCertificate();
            var anchorCertificate = certificateProvider.GetAnchorCertificates();

            if (certificate != null)
            {
                Log.Logger.Information($"mTLS Client: {certificate.Thumbprint}");
                httpClientHandler.ClientCertificates.Add(certificate);
            }

            if (anchorCertificate != null)
            {
                // httpClientHandler.CheckCertificateRevocationList = true;
                // httpClientHandler.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                var logger = sp.GetRequiredService<ILogger<HttpClientHandler>>();
                httpClientHandler.ServerCertificateCustomValidationCallback =
                    HttpClientHandlerExtension.CreateCustomRootValidator(anchorCertificate, logger);
            }

            var fhirMTlsProvider = new FhirMTlsClientWithUrlProvider(
                baeUrlProvider,
                new HttpClient(httpClientHandler),
                new FhirClientSettings() { PreferredFormat = ResourceFormat.Json });

            return fhirMTlsProvider;
        });

        var url = builder.Configuration["FHIR_TERMINOLOGY_ROOT_URL"];

        var settings = new FhirClientSettings
        {
            PreferredFormat = ResourceFormat.Json,
            VerifyFhirVersion = false
        };


        builder.Services.AddHttpClient("FhirTerminologyClient")
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler()
            {
                AutomaticDecompression = DecompressionMethods.Deflate | DecompressionMethods.GZip
            });

        builder.Services.AddTransient(ctx => {

            var httpClient = ctx.GetRequiredService<IHttpClientFactory>().CreateClient("FhirTerminologyClient");
            return new FhirClient(url, httpClient, settings);
        });

        builder.Services.AddSingleton<HtmlSanitizer>();

#if WINDOWS
        builder.Services.AddSingleton<IExternalWebAuthenticator, WebAuthenticatorForWindows>();
        builder.Services.AddSingleton<IPlatformResourceLoader, MauiPlatformResourceLoader>();

        // Caption buttons (minimize/maximize/close) can render with a foreground that
        // matches the title-bar background in unpackaged builds, making them appear
        // invisible until hovered. Force a theme-contrasting glyph color per window.
        builder.ConfigureLifecycleEvents(events =>
        {
            events.AddWindows(windows => windows.OnWindowCreated(nativeWindow =>
            {
                var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(nativeWindow);

                // Win11: force a visible window border on all edges (including the top,
                // which otherwise blends into a dark title bar, hiding where the window
                // ends on a dark background). DWMWA_BORDER_COLOR = 34; COLORREF = 0x00BBGGRR.
                try
                {
                    var accent = new Windows.UI.ViewManagement.UISettings()
                        .GetColorValue(Windows.UI.ViewManagement.UIColorType.Accent);
                    int borderColor = accent.R | (accent.G << 8) | (accent.B << 16);
                    _ = DwmSetWindowAttribute(hwnd, 34, ref borderColor, sizeof(int));
                }
                catch
                {
                    // Attribute unsupported on older Windows; ignore.
                }

                if (!Microsoft.UI.Windowing.AppWindowTitleBar.IsCustomizationSupported())
                {
                    return;
                }

                var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
                var titleBar = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId).TitleBar;

                void ApplyCaptionButtonColors()
                {
                    var isDark = Microsoft.Maui.Controls.Application.Current?.RequestedTheme
                                 == Microsoft.Maui.ApplicationModel.AppTheme.Dark;
                    var glyph = isDark ? Microsoft.UI.Colors.White : Microsoft.UI.Colors.Black;
                    titleBar.ButtonForegroundColor = glyph;
                    titleBar.ButtonInactiveForegroundColor = glyph;
                    titleBar.ButtonHoverForegroundColor = glyph;
                    titleBar.ButtonPressedForegroundColor = glyph;
                    // Leave the hover/pressed *background* at the system default so the
                    // highlight still looks native; only the rest state is transparent.
                    titleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
                    titleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;
                }

                ApplyCaptionButtonColors();

                if (Microsoft.Maui.Controls.Application.Current is { } app)
                {
                    app.RequestedThemeChanged += (_, _) => ApplyCaptionButtonColors();
                }
            }));
        });
#else
        builder.Services.AddSingleton<IExternalWebAuthenticator, WebAuthenticatorForDevice>();
#endif

#if DEBUG
        builder.Services.AddBlazorWebViewDeveloperTools();
		builder.Logging.AddDebug();
#endif
        
        builder.Services.AddSingleton<IMainPageService, UdapEdAppMaui.Services.MainPageService>();
        builder.Services.AddSingleton<IFileSaveService, FileSaveService>();
        builder.Services.AddSingleton<IAccountService, NullAccountService>();
        builder.Services.AddSingleton<IAdminService, NullAdminService>();
        builder.Services.AddSingleton<ISigyllConnectionService, NullSigyllConnectionService>();
        builder.Services.AddSingleton<IMyCertificateService, NullMyCertificateService>();
        builder.Services.AddSingleton<IMyCertificateSetService, NullMyCertificateSetService>();

#if WINDOWS && !DEBUG
        // Fire-and-forget: check GitHub Releases for a newer Velopack release and
        // stage it to apply on next launch (no forced restart). Release-only.
        _ = CheckForUpdatesAsync();
#endif

        return builder.Build();
    }

#if WINDOWS
    [System.Runtime.InteropServices.DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
#endif

#if WINDOWS && !DEBUG
    private static async Task CheckForUpdatesAsync()
    {
        try
        {
            var mgr = new Velopack.UpdateManager(
                new Velopack.Sources.GithubSource("https://github.com/JoeShook/UdapEd", null, false));

            if (!mgr.IsInstalled)
            {
                return; // running unpackaged (dev) — nothing to update
            }

            var updates = await mgr.CheckForUpdatesAsync();
            if (updates is null)
            {
                return; // already on the latest release
            }

            await mgr.DownloadUpdatesAsync(updates);
            mgr.WaitExitThenApplyUpdates(updates); // applied on next launch, no surprise restart
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Velopack update check failed");
        }
    }
#endif
}
