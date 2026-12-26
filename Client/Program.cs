#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Blazored.LocalStorage;
using Ganss.Xss;
using Hl7.Fhir.FhirPath;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using MudBlazor.Services;
using UdapEd.Client.Services;
using UdapEd.Client.Services.Search;
using UdapEd.Shared;
using UdapEd.Shared.Services;
using UdapEd.Shared.Services.Search;
using CdsService = UdapEd.Client.Services.CdsService;


var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");


// Every call to the server goes through this one client, so every one of them shows as waiting.
builder.Services.AddSingleton<ActivityIndicator>();
builder.Services.AddSingleton(sp => new HttpClient(new ActivityHandler(sp.GetRequiredService<ActivityIndicator>()) { InnerHandler = new HttpClientHandler() })
{
    BaseAddress = new Uri(builder.HostEnvironment.BaseAddress)
});

builder.Services.AddMudServices();
builder.Services.AddBlazoredLocalStorage();

builder.Services.AddSingleton<IExternalWebAuthenticator, NullExternalWebAuthenticator>();
builder.Services.AddSingleton<AppSharedState>();
builder.Services.AddScoped<IRegisterService, RegisterService>();
builder.Services.AddScoped<ICertificationService, CertificationService>();
builder.Services.AddScoped<IDiscoveryService, DiscoveryService>();
builder.Services.AddScoped<IAccessService, AccessService>();
builder.Services.AddScoped<IIdentityProviderService, IdentityProviderService>();
builder.Services.AddScoped<IFhirService, FhirService>();
builder.Services.AddScoped<IInfrastructure, UdapEd.Client.Services.Infrastructure>();
builder.Services.AddSingleton<ICapabilityLookup, CapabilityLookup>();
builder.Services.AddScoped<IClipboardService, ClipboardService>();
builder.Services.AddScoped<IMutualTlsService, MutualTlsService>();
builder.Services.AddScoped<ICdsService, CdsService>();
builder.Services.AddSingleton<HtmlSanitizer>();
builder.Services.AddScoped<IPlatformResourceLoader, WasmPlatformResourceLoader>();
builder.Services.AddSingleton<IMainPageService, NullMainPageService>();
builder.Services.AddScoped<IFileSaveService, FileSaveService>();
builder.Services.AddSingleton<IAccountService, AccountService>();
builder.Services.AddSingleton<IAdminService, AdminService>();
builder.Services.AddSingleton<ISigyllConnectionService, SigyllConnectionService>();
builder.Services.AddSingleton<IMyCertificateService, MyCertificateService>();
builder.Services.AddSingleton<IMyCertificateSetService, MyCertificateSetService>();

// Add this so that the resolve() extension will be available when including in FhirPath
Hl7.FhirPath.FhirPathCompiler.DefaultSymbolTable.AddFhirExtensions();

await builder.Build().RunAsync();