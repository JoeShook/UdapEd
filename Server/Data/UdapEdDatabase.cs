#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.Options;
using Npgsql;
using UdapEd.Server.Accounts;
using UdapEd.Server.Admin;
using UdapEd.Server.Certificates;
using UdapEd.Server.Services.Outbound;

namespace UdapEd.Server.Data;

/// <summary>
/// UdapEd's PostgreSQL database. It is optional: without the connection string <c>ConnectionStrings:UdapEd</c>
/// nothing here is registered and UdapEd keeps everything in the browser, as it always has.
/// The tables come from the Flyway scripts in <c>db/migration</c>; the server never creates or changes them.
/// </summary>
public static class UdapEdDatabase
{
    public const string ConnectionName = "UdapEd";

    /// <summary>True when a database is configured.</summary>
    public static bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(configuration.GetConnectionString(ConnectionName));

    /// <summary>Registers the database services when a connection string is present. Returns whether it did.</summary>
    public static bool AddUdapEdDatabase(this WebApplicationBuilder builder)
    {
        var connectionString = builder.Configuration.GetConnectionString(ConnectionName);

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return false;
        }

        builder.Services.AddSingleton(_ => new UdapEdDataSource(NpgsqlDataSource.Create(connectionString)));
        builder.Services.AddSingleton<ProfileStore>();

        // Where private keys go: Secret Manager when a secret is named, files on a developer's machine, else nowhere.
        // Each kind of key has a secret of its own.
        var sigyllSecret = builder.Configuration.GetSection(SigyllApiOptions.Section).Get<SigyllApiOptions>()?.KeySecret;
        var accountsSecret = PrivateKeyVaults.AccountsSecret(
            builder.Configuration.GetSection(AccountOptions.Section).Get<AccountOptions>()?.KeySecret, sigyllSecret);
        var certificatesSecret = PrivateKeyVaults.SecretName(
            builder.Configuration.GetSection(AccountCertificateOptions.Section).Get<AccountCertificateOptions>()?.KeySecret, sigyllSecret,
            AccountCertificateOptions.DefaultKeySecret);
        var development = builder.Environment.IsDevelopment();

        // Its token comes from the metadata service, a link-local address the outbound address guard refuses.
        builder.Services.AddHttpClient(nameof(SecretManagerKeyVault)).CallsOperatorChosenAddress();
        builder.Services.AddSingleton(services =>
        {
            IPrivateKeyVault Vault(string? secret, string setting) => !string.IsNullOrWhiteSpace(secret)
                ? new SecretManagerKeyVault(services.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(SecretManagerKeyVault)), secret.Trim().TrimEnd('/'))
                : development ? new DevelopmentFileKeyVault() : new NoPrivateKeyVault(setting);

            return new PrivateKeyVaults(new Dictionary<string, IPrivateKeyVault>
            {
                [ApiClientKeyService.Sigyll] = Vault(sigyllSecret, "SigyllApi:KeySecret"),
                [ApiClientKeyService.Accounts] = Vault(accountsSecret, "Accounts:KeySecret"),
                [AccountCertificateService.VaultPurpose] = Vault(certificatesSecret, "AccountCertificates:KeySecret")
            });
        });
        builder.Services.AddSingleton<ApiClientKeyService>();
        builder.Services.AddSingleton<IConfigureOptions<KeyManagementOptions>>(services =>
            new ConfigureOptions<KeyManagementOptions>(options =>
                options.XmlRepository = new PostgresXmlRepository(services.GetRequiredService<UdapEdDataSource>())));

        return true;
    }
}

/// <summary>The connection pool for UdapEd's database. A type of its own, so nothing else's data source is taken by mistake.</summary>
public sealed class UdapEdDataSource(NpgsqlDataSource source) : IAsyncDisposable
{
    public NpgsqlDataSource Source { get; } = source;

    public ValueTask DisposeAsync() => Source.DisposeAsync();
}
