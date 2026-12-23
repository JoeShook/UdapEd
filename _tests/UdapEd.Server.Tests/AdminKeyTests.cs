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
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Shouldly;
using UdapEd.Server.Admin;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>Keeps keys in memory and remembers which were disabled.</summary>
public sealed class MemoryVault : IPrivateKeyVault
{
    public Dictionary<string, string> Stored { get; } = [];
    public HashSet<string> Disabled { get; } = [];
    public string? Problem => null;

    public Task<string> StoreAsync(string pem, CancellationToken token = default)
    {
        var reference = "memory/" + Guid.NewGuid().ToString("N");
        Stored[reference] = pem;
        return Task.FromResult(reference);
    }

    public Task<string> ReadAsync(string reference, CancellationToken token = default) =>
        Disabled.Contains(reference) ? throw new InvalidOperationException("disabled") : Task.FromResult(Stored[reference]);

    public Task DisableAsync(string reference, CancellationToken token = default)
    {
        Disabled.Add(reference);
        return Task.CompletedTask;
    }
}

[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class AdminKeyTests(DatabaseFixture fixture) : IAsyncLifetime
{
    private const string Url = "api/admin/sigyll-keys";
    private readonly MemoryVault _vault = new();
    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        // Each test starts with no keys; the table is shared by the collection.
        await using var command = NpgsqlDataSource.Create(fixture.OwnerConnectionString).CreateCommand("DELETE FROM udaped.api_client_key");
        await command.ExecuteNonQueryAsync();

        _factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<IPrivateKeyVault>();
                services.AddSingleton<IPrivateKeyVault>(_vault);
            }));
    }

    public async Task DisposeAsync() => await _factory.DisposeAsync();

    private HttpClient Admin() => _factory.SignedIn("admin-" + Guid.NewGuid().ToString("N"), "admin");

    [Fact]
    public async Task OnlyAnAdministratorReachesTheKeys()
    {
        (await _factory.Visitor().GetAsync(Url)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _factory.SignedIn("someone").GetAsync(Url)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _factory.SignedIn("someone", "reviewer").PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        _vault.Stored.ShouldBeEmpty();

        (await Admin().GetAsync(Url)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ANewKeyShowsOnlyItsPublicHalfAndThePrivateHalfIsInTheVault()
    {
        using var admin = Admin();

        var response = await admin.PostAsync(Url, null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync();
        var key = JsonSerializer.Deserialize<ApiClientKey>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

        key.State.ShouldBe("new");
        key.Algorithm.ShouldBe("ES384");
        body.ShouldNotContain("PRIVATE");
        body.ShouldNotContain("memory/");

        using var jwk = JsonDocument.Parse(key.PublicJwk);
        jwk.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["kty", "crv", "x", "y", "kid", "alg", "use"], ignoreOrder: true);
        jwk.RootElement.GetProperty("kid").GetString().ShouldBe(key.KeyId);

        // The public key shown is the public half of the private key in the vault.
        using var stored = ECDsa.Create();
        stored.ImportFromPem(_vault.Stored.Values.Single());
        WebEncoders.Base64UrlEncode(stored.ExportParameters(false).Q.X!).ShouldBe(jwk.RootElement.GetProperty("x").GetString());

        var list = await admin.GetFromJsonAsync<ApiClientKeys>(Url);
        list!.Available.ShouldBeTrue();
        list.Keys.Single().KeyId.ShouldBe(key.KeyId);
    }

    [Fact]
    public async Task ASecondNewKeyIsRefusedWhileOneIsWaiting()
    {
        using var admin = Admin();
        (await admin.PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await admin.PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        _vault.Stored.Count.ShouldBe(1);
    }

    [Fact]
    public async Task ConfirmingAReplacementRetiresTheKeyInUseAndDisablesItInTheVault()
    {
        using var admin = Admin();
        var first = (await (await admin.PostAsync(Url, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await admin.PostAsync($"{Url}/{first.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        _vault.Disabled.ShouldBeEmpty();

        var second = (await (await admin.PostAsync(Url, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;

        // Until the replacement is confirmed the first key stays in use.
        var service = _factory.Services.GetRequiredService<ApiClientKeyService>();
        (await service.CurrentPrivateKeyAsync(ApiClientKeyService.Sigyll))!.Value.KeyId.ShouldBe(first.KeyId);

        (await admin.PostAsync($"{Url}/{second.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var keys = (await admin.GetFromJsonAsync<ApiClientKeys>(Url))!.Keys;
        keys.Single(k => k.KeyId == first.KeyId).State.ShouldBe("retired");
        keys.Single(k => k.KeyId == second.KeyId).State.ShouldBe("current");
        _vault.Disabled.Count.ShouldBe(1);
        (await service.CurrentPrivateKeyAsync(ApiClientKeyService.Sigyll))!.Value.KeyId.ShouldBe(second.KeyId);

        (await admin.PostAsync($"{Url}/{second.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ANewKeyCanBeDiscardedButAKeyInUseCannot()
    {
        using var admin = Admin();
        var first = (await (await admin.PostAsync(Url, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        await admin.PostAsync($"{Url}/{first.KeyId}/confirm", null);
        var second = (await (await admin.PostAsync(Url, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;

        (await admin.DeleteAsync($"{Url}/{first.KeyId}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.DeleteAsync($"{Url}/{second.KeyId}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var keys = (await admin.GetFromJsonAsync<ApiClientKeys>(Url))!.Keys;
        keys.Single().KeyId.ShouldBe(first.KeyId);
        _vault.Disabled.Count.ShouldBe(1);
    }
}
