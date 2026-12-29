#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Shouldly;
using UdapEd.Server.Admin;
using UdapEd.Server.Certificates;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>A test that needs the throwaway Sigyll of tools/sigyll-e2e/sigyll-e2e.ps1. It is skipped where none is up.</summary>
public sealed class RealSigyllFactAttribute : FactAttribute
{
    public RealSigyllFactAttribute()
    {
        if (RealSigyll.Folder == null)
        {
            Skip = $"Needs a real Sigyll: run tools/sigyll-e2e/sigyll-e2e.ps1, which sets {RealSigyll.Variable}.";
        }
    }
}

/// <summary>
/// UdapEd's server connected to a real Sigyll on this machine, once for all tests of a class: an administrator
/// makes UdapEd's key, the key is registered as an app of the portal, and the administrator saves the address
/// and the client id. Only sign-in and the key vault are stand-ins; every call to Sigyll is a real one.
/// </summary>
public sealed class RealSigyll(DatabaseFixture database) : IAsyncLifetime
{
    /// <summary>Names the folder in which the throwaway Sigyll describes itself.</summary>
    public const string Variable = "UDAPED_SIGYLL_LAB";

    private static readonly TimeSpan RegistrationLimit = TimeSpan.FromMinutes(2);

    private WebApplicationFactory<Program>? _server;

    public static string? Folder => Environment.GetEnvironmentVariable(Variable) is { Length: > 0 } folder ? folder : null;

    /// <summary>What Sigyll was set up with.</summary>
    public Lab Sigyll { get; private set; } = null!;

    public X509Certificate2 Root { get; private set; } = null!;

    public X509Certificate2 Issuing { get; private set; } = null!;

    public WebApplicationFactory<Program> Server => _server ?? throw new InvalidOperationException($"{Variable} is not set.");

    /// <summary>A person who has never been here, signed in.</summary>
    public HttpClient NewPerson() => Server.SignedIn("person-" + Guid.NewGuid().ToString("N"));

    public HttpClient Administrator() => Server.SignedIn("admin", "admin");

    public async Task InitializeAsync()
    {
        if (Folder is not { } folder)
        {
            return;
        }

        Sigyll = JsonSerializer.Deserialize<Lab>(await File.ReadAllTextAsync(Path.Combine(folder, "lab.json")), JsonSerializerOptions.Web)!;
        Root = X509Certificate2.CreateFromPem(Sigyll.RootPem);
        Issuing = X509Certificate2.CreateFromPem(Sigyll.IssuingPem);
        await ForgetConnectionAsync();
        _server = Create(Sigyll);

        using var admin = Administrator();
        var key = (await (await admin.PostAsync("api/admin/sigyll-keys", null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        var clientId = await RegisterAsync(folder, key.PublicJwk);
        (await admin.PostAsync($"api/admin/sigyll-keys/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var saved = await admin.PutAsJsonAsync(
            "api/admin/sigyll-connection", new SigyllConnectionSettings { BaseAddress = Sigyll.PortalUrl, ClientId = clientId });
        saved.StatusCode.ShouldBe(HttpStatusCode.OK, await saved.Content.ReadAsStringAsync());
    }

    public async Task DisposeAsync()
    {
        if (_server == null)
        {
            return;
        }

        await _server.DisposeAsync();
        // The other tests of this database start without a key and a connection.
        await ForgetConnectionAsync();
        Root.Dispose();
        Issuing.Dispose();
    }

    private WebApplicationFactory<Program> Create(Lab sigyll) =>
        ServerFactory.Create(database.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AccountCertificates:ReadyMade:TrustDomainId", sigyll.TrustDomainId);
            builder.UseSetting("AccountCertificates:ReadyMade:RecipeId", sigyll.RecipeId);
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<PrivateKeyVaults>();
                services.AddSingleton(new PrivateKeyVaults(new Dictionary<string, IPrivateKeyVault>
                {
                    [ApiClientKeyService.Sigyll] = new MemoryVault(),
                    [ApiClientKeyService.Accounts] = new MemoryVault(),
                    [AccountCertificateService.VaultPurpose] = new MemoryVault()
                }));
            });
        });

    private async Task ForgetConnectionAsync()
    {
        await using var owner = NpgsqlDataSource.Create(database.OwnerConnectionString);
        await using var command = owner.CreateCommand("DELETE FROM udaped.api_client_key; DELETE FROM udaped.sigyll_connection");
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>
    /// Has the portal's own services register the key and grant it what the lab offers; returns the client id.
    /// They need Sigyll's assemblies, so that is a program of its own (tools/sigyll-e2e/Setup).
    /// </summary>
    private async Task<string> RegisterAsync(string folder, string publicJwk)
    {
        var keyFile = Path.Combine(folder, $"app-{Guid.NewGuid():N}.jwk");
        var resultFile = Path.ChangeExtension(keyFile, ".id");
        await File.WriteAllTextAsync(keyFile, publicJwk);

        using var register = Process.Start(new ProcessStartInfo("dotnet", [Sigyll.SetupCommand, "register", folder, keyFile, resultFile])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true
        })!;
        using var limit = new CancellationTokenSource(RegistrationLimit);
        var output = register.StandardOutput.ReadToEndAsync(limit.Token);
        var errors = register.StandardError.ReadToEndAsync(limit.Token);
        await register.WaitForExitAsync(limit.Token);
        register.ExitCode.ShouldBe(0, $"UdapEd's key could not be registered at Sigyll:\n{await errors}\n{await output}");

        return await File.ReadAllTextAsync(resultFile);
    }

    /// <summary>The parts of <c>lab.json</c> a test needs.</summary>
    public sealed record Lab(
        string PortalUrl, string TrustDomainId, string TrustDomain, string ProfileId, string Profile, string RecipeId, string Recipe,
        string RootPem, string IssuingPem, string SetupCommand);
}
