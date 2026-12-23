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
