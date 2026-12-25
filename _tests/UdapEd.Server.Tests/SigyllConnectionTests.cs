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
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Shouldly;
using UdapEd.Server.Admin;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// The administrator's "Test the connection", end to end: the key an administrator makes on the key page is
/// the key that signs, and a stand-in for Sigyll checks the signature against the public half the page showed.
/// </summary>
[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class SigyllConnectionTests(DatabaseFixture fixture) : IAsyncLifetime
{
    private const string Keys = "api/admin/sigyll-keys";
    private const string Connection = "api/admin/sigyll-connection";
    private readonly MemoryVault _vault = new();
    private readonly FakeSigyll _sigyll = new();
    private readonly List<WebApplicationFactory<Program>> _factories = [];

    public async Task InitializeAsync()
    {
        await using var command = NpgsqlDataSource.Create(fixture.OwnerConnectionString).CreateCommand("DELETE FROM udaped.api_client_key; DELETE FROM udaped.sigyll_connection");
        await command.ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        foreach (var factory in _factories)
        {
            await factory.DisposeAsync();
        }
    }

    private WebApplicationFactory<Program> Server(bool settings = true)
    {
        var factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true).WithWebHostBuilder(builder =>
        {
            if (settings)
            {
                builder.UseSetting("SigyllApi:BaseAddress", FakeSigyll.Address);
                builder.UseSetting("SigyllApi:ClientId", _sigyll.ClientId);
            }

            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<IPrivateKeyVault>();
                services.AddSingleton<IPrivateKeyVault>(_vault);
                services.AddSingleton<TimeProvider>(_sigyll.Clock);
                services.AddHttpClient(SigyllClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _sigyll);
            });
        });
        _factories.Add(factory);

        return factory;
    }

    private static HttpClient Admin(WebApplicationFactory<Program> factory) => factory.SignedIn("admin-" + Guid.NewGuid().ToString("N"), "admin");

    [Fact]
    public async Task OnlyAnAdministratorReachesTheConnection()
    {
        var server = Server();

        (await server.Visitor().GetAsync(Connection)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await server.SignedIn("someone").GetAsync(Connection)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await server.Visitor().PostAsync($"{Connection}/test", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await server.SignedIn("someone", "reviewer").PostAsync($"{Connection}/test", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        _sigyll.TokenRequests.ShouldBe(0);

        var status = await Admin(server).GetFromJsonAsync<SigyllConnectionStatus>(Connection);
        status!.Configured.ShouldBeTrue();
        status.BaseAddress.ShouldBe("https://sigyll.example/");
        status.ClientId.ShouldBe(_sigyll.ClientId);
    }

    [Fact]
    public async Task TheKeyAnAdministratorMadeAndConfirmedGetsATokenAndCallsTheApi()
    {
        var server = Server();
        using var admin = Admin(server);
        _sigyll.Grants.Add(("udap://test-community", "UDAP client"));

        // No key yet: nothing is sent.
        var none = await Test(admin);
        none.FailedStep.ShouldBe("setup");
        none.Description.ShouldNotBeNull().ShouldContain("No client key is in use");
        _sigyll.TokenRequests.ShouldBe(0);

        var key = (await (await admin.PostAsync(Keys, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await admin.PostAsync($"{Keys}/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        // Confirmed here but not registered at Sigyll: the token request is refused, and the page can say so.
        var unregistered = await Test(admin);
        unregistered.Worked.ShouldBeFalse();
        unregistered.FailedStep.ShouldBe("token");
        unregistered.Status.ShouldBe(401);
        unregistered.Error.ShouldBe("invalid_client");
        unregistered.KeyId.ShouldBe(key.KeyId);

        // The public key exactly as the key page shows it is what the portal is given.
        _sigyll.RegisteredKeys.Add(key.PublicJwk);
        var response = await admin.PostAsync($"{Connection}/test", null);
        var body = await response.Content.ReadAsStringAsync();
        var worked = System.Text.Json.JsonSerializer.Deserialize<SigyllConnectionResult>(body, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;

        worked.Worked.ShouldBeTrue(body);
        worked.Profiles.ShouldBe(["UDAP client in udap://test-community"]);
        worked.KeyId.ShouldBe(key.KeyId);
        _sigyll.Assertions[^1].Alg.ShouldBe("ES384");
        _sigyll.Assertions[^1].Kid.ShouldBe(key.KeyId);

        // The answer to the page holds no token, signed request or key.
        body.ShouldNotContain(_sigyll.TokensGiven.Single());
        body.ShouldNotMatch(JwtShape.Pattern);
        body.ShouldNotContain("PRIVATE");
    }

    [Fact]
    public async Task WithoutItsSettingsTheConnectionIsOffAndNothingIsSent()
    {
        var server = Server(settings: false);
        using var admin = Admin(server);

        var status = await admin.GetFromJsonAsync<SigyllConnectionStatus>(Connection);
        status!.Configured.ShouldBeFalse();
        status.BaseAddress.ShouldBeNull();
        status.ClientId.ShouldBeNull();

        var result = await Test(admin);
        result.Worked.ShouldBeFalse();
        result.FailedStep.ShouldBe("setup");
        _sigyll.TokenRequests.ShouldBe(0);
        _vault.Stored.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnAdministratorSavesWhichSigyllToCallAndItIsUsedAtOnce()
    {
        var server = Server(settings: false);
        using var admin = Admin(server);
        _sigyll.Grants.Add(("udap://test-community", "UDAP client"));

        // Only an administrator saves.
        var settings = new SigyllConnectionSettings { BaseAddress = FakeSigyll.Address, ClientId = _sigyll.ClientId };
        (await server.Visitor().PutAsJsonAsync(Connection, settings)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await server.SignedIn("someone").PutAsJsonAsync(Connection, settings)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        // The address alone can be saved; UdapEd still calls nothing.
        var addressOnly = await (await admin.PutAsJsonAsync(Connection, new SigyllConnectionSettings { BaseAddress = FakeSigyll.Address + "/" }))
            .Content.ReadFromJsonAsync<SigyllConnectionStatus>();
        addressOnly!.Available.ShouldBeTrue();
        addressOnly.Configured.ShouldBeFalse();
        addressOnly.BaseAddress.ShouldBe("https://sigyll.example/");
        addressOnly.ClientId.ShouldBeNull();
        (await Test(admin)).FailedStep.ShouldBe("setup");
        _sigyll.TokenRequests.ShouldBe(0);

        var saved = await (await admin.PutAsJsonAsync(Connection, settings)).Content.ReadFromJsonAsync<SigyllConnectionStatus>();
        saved!.Configured.ShouldBeTrue();
        saved.ClientId.ShouldBe(_sigyll.ClientId);

        var key = (await (await admin.PostAsync(Keys, null)).Content.ReadFromJsonAsync<ApiClientKey>())!;
        (await admin.PostAsync($"{Keys}/{key.KeyId}/confirm", null)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        _sigyll.RegisteredKeys.Add(key.PublicJwk);

        (await Test(admin)).Worked.ShouldBeTrue();

        // Another server on the same database, as another instance would be, has it too.
        var other = Server(settings: false);
        (await Admin(other).GetFromJsonAsync<SigyllConnectionStatus>(Connection))!.BaseAddress.ShouldBe("https://sigyll.example/");
    }

    [Fact]
    public async Task WhatWasSavedReplacesTheServersOwnSettings()
    {
        var server = Server();
        using var admin = Admin(server);

        (await admin.PutAsJsonAsync(Connection, new SigyllConnectionSettings { BaseAddress = "https://other-sigyll.example", ClientId = "api-other" }))
            .StatusCode.ShouldBe(HttpStatusCode.OK);

        var status = await admin.GetFromJsonAsync<SigyllConnectionStatus>(Connection);
        status!.BaseAddress.ShouldBe("https://other-sigyll.example/");
        status.ClientId.ShouldBe("api-other");
    }

    [Theory]
    [InlineData("", "api-x")]
    [InlineData("sigyll.example", "api-x")]
    [InlineData("ftp://sigyll.example", "api-x")]
    [InlineData("https://sigyll.example/?a=b", "api-x")]
    [InlineData("https://user@sigyll.example", "api-x")]
    [InlineData("https://sigyll.example", "api x")]
    public async Task AnAddressOrClientIdThatCannotBeRightIsRefusedAndNothingIsSaved(string address, string clientId)
    {
        var server = Server(settings: false);
        using var admin = Admin(server);

        var refused = await admin.PutAsJsonAsync(Connection, new SigyllConnectionSettings { BaseAddress = address, ClientId = clientId });
        refused.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await refused.Content.ReadAsStringAsync()).ShouldNotBeNullOrWhiteSpace();

        (await admin.GetFromJsonAsync<SigyllConnectionStatus>(Connection))!.BaseAddress.ShouldBeNull();
    }

    private static async Task<SigyllConnectionResult> Test(HttpClient admin)
    {
        var response = await admin.PostAsync($"{Connection}/test", null);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        return (await response.Content.ReadFromJsonAsync<SigyllConnectionResult>())!;
    }
}

/// <summary>A UdapEd without a database has no Sigyll connection at all, whatever its settings say.</summary>
public class SigyllConnectionWithoutADatabaseTests
{
    [Fact]
    public async Task TheAddressesDoNotExist()
    {
        await using var server = ServerFactory.Create(accounts: true).WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SigyllApi:BaseAddress", FakeSigyll.Address);
            builder.UseSetting("SigyllApi:ClientId", "api-test");
        });
        using var admin = server.SignedIn("admin", "admin");

        (await admin.GetAsync("api/admin/sigyll-connection")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.PostAsync("api/admin/sigyll-connection/test", null)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        server.Services.GetService<SigyllClient>().ShouldBeNull();
    }
}
