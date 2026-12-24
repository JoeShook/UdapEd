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
    private const string AccountsUrl = "api/admin/accounts-keys";
    private readonly MemoryVault _vault = new();
    private readonly MemoryVault _accountsVault = new();
    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        // Each test starts with no keys; the table is shared by the collection.
        await using var command = NpgsqlDataSource.Create(fixture.OwnerConnectionString).CreateCommand("DELETE FROM udaped.api_client_key");
        await command.ExecuteNonQueryAsync();

        _factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<PrivateKeyVaults>();
                services.AddSingleton(new PrivateKeyVaults(new Dictionary<string, IPrivateKeyVault>
                {
                    [ApiClientKeyService.Sigyll] = _vault,
                    [ApiClientKeyService.Accounts] = _accountsVault
                }));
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
    public async Task TheSamePublicKeyComesAsAPemBlockToo()
    {
        using var admin = Admin();
        var key = (await (await admin.PostAsync(Url, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;

        key.PublicPem.ShouldStartWith("-----BEGIN PUBLIC KEY-----");
        key.ExpiresAt.ShouldBeNull();

        using var fromPem = ECDsa.Create();
        fromPem.ImportFromPem(key.PublicPem);
        using var jwk = JsonDocument.Parse(key.PublicJwk);
        WebEncoders.Base64UrlEncode(fromPem.ExportParameters(false).Q.X!).ShouldBe(jwk.RootElement.GetProperty("x").GetString());
        WebEncoders.Base64UrlEncode(fromPem.ExportParameters(false).Q.Y!).ShouldBe(jwk.RootElement.GetProperty("y").GetString());

        // It verifies what the private key in the vault signs.
        using var stored = ECDsa.Create();
        stored.ImportFromPem(_vault.Stored.Values.Single());
        var data = "signed"u8.ToArray();
        fromPem.VerifyData(data, stored.SignData(data, HashAlgorithmName.SHA384), HashAlgorithmName.SHA384).ShouldBeTrue();
    }

    [Fact]
    public async Task AKeyCanBeGivenADateToExpireWhichMustBeInTheFuture()
    {
        using var admin = Admin();
        var expires = DateTimeOffset.UtcNow.AddDays(90);

        (await admin.PostAsync($"{Url}?expires={Uri.EscapeDataString(DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"))}", null))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        _vault.Stored.ShouldBeEmpty();

        var response = await admin.PostAsync($"{Url}?expires={Uri.EscapeDataString(expires.ToString("O"))}", null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var key = (await response.Content.ReadFromJsonAsync<ApiClientKey>())!;
        key.ExpiresAt.ShouldNotBeNull();
        (key.ExpiresAt.Value - expires).Duration().ShouldBeLessThan(TimeSpan.FromSeconds(1));

        // The date stays with the key once it is in use; it does not stop the key signing.
        (await admin.PostAsync($"{Url}/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var current = (await admin.GetFromJsonAsync<ApiClientKeys>(Url))!.Keys.Single();
        current.State.ShouldBe("current");
        current.ExpiresAt.ShouldNotBeNull();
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

    [Fact]
    public async Task TheAccountsKeyIsAKeyOfItsOwnInAVaultOfItsOwn()
    {
        (await _factory.Visitor().GetAsync(AccountsUrl)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _factory.SignedIn("someone").PostAsync(AccountsUrl, null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        using var admin = Admin();

        var response = await admin.PostAsync(AccountsUrl, null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync();
        var key = JsonSerializer.Deserialize<ApiClientKey>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

        key.State.ShouldBe("new");
        key.Algorithm.ShouldBe("ES384");
        body.ShouldNotContain("PRIVATE");
        body.ShouldNotContain("memory/");

        // Its private half went to the accounts vault and nowhere else.
        _accountsVault.Stored.Count.ShouldBe(1);
        _vault.Stored.ShouldBeEmpty();

        using var jwk = JsonDocument.Parse(key.PublicJwk);
        jwk.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["kty", "crv", "x", "y", "kid", "alg", "use"], ignoreOrder: true);
        using var stored = ECDsa.Create();
        stored.ImportFromPem(_accountsVault.Stored.Values.Single());
        WebEncoders.Base64UrlEncode(stored.ExportParameters(false).Q.X!).ShouldBe(jwk.RootElement.GetProperty("x").GetString());

        // The two kinds do not see each other's keys, and each can have one waiting.
        (await admin.GetFromJsonAsync<ApiClientKeys>(AccountsUrl))!.Keys.Single().KeyId.ShouldBe(key.KeyId);
        (await admin.GetFromJsonAsync<ApiClientKeys>(Url))!.Keys.ShouldBeEmpty();
        (await admin.PostAsync($"{Url}/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.DeleteAsync($"{Url}/{key.KeyId}")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await admin.PostAsync(AccountsUrl, null)).StatusCode.ShouldBe(HttpStatusCode.Conflict);

        // There is no third kind.
        (await admin.GetAsync("api/admin/other-keys")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.PostAsync("api/admin/other-keys", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task SignInTriesAWaitingKeyFirstThenTheKeyInUseAndNeverARetiredOne()
    {
        using var admin = Admin();
        var service = _factory.Services.GetRequiredService<ApiClientKeyService>();

        // No key: nothing to sign with, so UdapEd signs in as a public client.
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).ShouldBeEmpty();

        // A key for the other service is not one to sign in with.
        (await admin.PostAsync(Url, null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).ShouldBeEmpty();

        // The first key waits: it is tried, because the accounts server may already have it.
        var first = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).Select(k => k.KeyId).ShouldBe([first.KeyId]);

        (await admin.PostAsync($"{AccountsUrl}/{first.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).Select(k => k.KeyId).ShouldBe([first.KeyId]);

        // A replacement waits beside the key in use: the new one first.
        var second = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        var both = await service.SigningKeysAsync(ApiClientKeyService.Accounts);
        both.Select(k => k.KeyId).ShouldBe([second.KeyId, first.KeyId]);
        both.ShouldAllBe(k => k.Pem.Contains("PRIVATE KEY"));

        // Confirmed: the first is retired, disabled in the vault, and no longer tried.
        (await admin.PostAsync($"{AccountsUrl}/{second.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).Select(k => k.KeyId).ShouldBe([second.KeyId]);
        _accountsVault.Disabled.Count.ShouldBe(1);
        _vault.Disabled.ShouldBeEmpty();

        // A discarded key is not tried either.
        var third = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await admin.DeleteAsync($"{AccountsUrl}/{third.KeyId}")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).Select(k => k.KeyId).ShouldBe([second.KeyId]);
    }

    [Fact]
    public async Task AKeyTheVaultWillNotGiveIsLeftOutSoSignInFallsBackToWhatStillWorks()
    {
        using var admin = Admin();
        var service = _factory.Services.GetRequiredService<ApiClientKeyService>();

        var first = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        await admin.PostAsync($"{AccountsUrl}/{first.KeyId}/confirm", null);
        var firstReference = _accountsVault.Stored.Keys.Single();
        var second = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;

        // The vault refuses the waiting key, as it would if the secret's permissions were wrong.
        _accountsVault.Disabled.Add(_accountsVault.Stored.Keys.Single(reference => reference != firstReference));

        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).Select(k => k.KeyId).ShouldBe([first.KeyId]);

        // It refuses every key: sign-in goes on without one.
        _accountsVault.Disabled.UnionWith(_accountsVault.Stored.Keys);

        (await service.SigningKeysAsync(ApiClientKeyService.Accounts)).ShouldBeEmpty();
        second.State.ShouldBe("new");
    }

    [Fact]
    public void WithADatabaseTheSignInHandlerSignsItsTokenRequests()
    {
        var options = _factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>>()
            .Get(UdapEd.Server.Accounts.AccountSetup.ProviderScheme);

        options.BackchannelHttpHandler.ShouldBeOfType<UdapEd.Server.Accounts.SignedTokenRequests>();
        options.ClientSecret.ShouldBeNull();
        options.UsePkce.ShouldBeTrue();
    }

    private const string PublishedUrl = UdapEd.Server.Accounts.AccountSetup.KeysPath;

    private static async Task<List<JsonElement>> PublishedAsync(HttpClient client)
    {
        var response = await client.GetAsync(PublishedUrl);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/jwk-set+json");
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldNotContain("\"d\"");

        using var set = JsonDocument.Parse(body);
        return [.. set.RootElement.GetProperty("keys").EnumerateArray().Select(key => key.Clone())];
    }

    [Fact]
    public async Task AnyoneReadsThePublicHalvesOfTheAccountsKeysAUdapEdMaySignWith()
    {
        using var visitor = _factory.Visitor();
        using var admin = Admin();
        (await PublishedAsync(visitor)).ShouldBeEmpty();

        // A waiting key is published too: the provider must know it before UdapEd can sign with it.
        var first = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        var published = (await PublishedAsync(visitor)).Single();
        published.GetProperty("kid").GetString().ShouldBe(first.KeyId);
        published.EnumerateObject().Select(p => p.Name).ShouldBe(["kty", "crv", "x", "y", "kid", "alg", "use"], ignoreOrder: true);

        (await admin.PostAsync($"{AccountsUrl}/{first.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var second = (await (await admin.PostAsync(AccountsUrl, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await PublishedAsync(visitor)).Select(k => k.GetProperty("kid").GetString()).ShouldBe([second.KeyId, first.KeyId]);

        // A retired key is no longer published, and the Sigyll key never is.
        (await admin.PostAsync($"{AccountsUrl}/{second.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        await admin.PostAsync(Url, null);
        (await PublishedAsync(visitor)).Single().GetProperty("kid").GetString().ShouldBe(second.KeyId);
    }

    [Fact]
    public async Task AskedToUdapEdMakesItsAccountsKeyAtFirstStartAndOnlyWhenItHasNone()
    {
        async Task<List<JsonElement>> StartAsync()
        {
            await using var factory = _factory.WithWebHostBuilder(builder => builder.UseSetting("Accounts:MakeFirstKey", "true"));
            using var visitor = factory.Visitor();
            var keys = await PublishedAsync(visitor);

            // The key is made beside start-up, not before it.
            for (var tries = 0; keys.Count == 0 && tries < 100; tries++)
            {
                await Task.Delay(100);
                keys = await PublishedAsync(visitor);
            }

            return keys;
        }

        var made = (await StartAsync()).Single();
        _accountsVault.Stored.Count.ShouldBe(1);
        _vault.Stored.ShouldBeEmpty();

        using var admin = Admin();
        var key = (await admin.GetFromJsonAsync<ApiClientKeys>(AccountsUrl))!.Keys.Single();
        key.KeyId.ShouldBe(made.GetProperty("kid").GetString());
        key.State.ShouldBe("current");
        key.CreatedBy.ShouldBe(UdapEd.Server.Accounts.FirstAccountsKey.MadeBy);

        // The next start finds the key and makes no other.
        (await StartAsync()).Single().GetProperty("kid").GetString().ShouldBe(key.KeyId);
        _accountsVault.Stored.Count.ShouldBe(1);
    }

    [Fact]
    public async Task WithoutADatabaseThereAreNoKeysToPublish()
    {
        await using var factory = ServerFactory.Create(accounts: true);

        (await factory.Visitor().GetAsync(PublishedUrl)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
