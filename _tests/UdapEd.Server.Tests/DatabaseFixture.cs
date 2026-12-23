#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Networks;
using Npgsql;
using Testcontainers.PostgreSql;
using UdapEd.Server.Data;

namespace UdapEd.Server.Tests;

/// <summary>
/// A real PostgreSQL whose tables were made by the Flyway image from the scripts in db/migration, the way
/// they are made in production. The tests connect as the server's own login, which may only read and write rows.
/// Needs Docker.
/// </summary>
public sealed class DatabaseFixture : IAsyncLifetime
{
    public const string RuntimeLogin = "udaped-server@test.iam";

    private INetwork _network = null!;
    private PostgreSqlContainer _postgres = null!;

    /// <summary>Connection string of the owner, the login Flyway used.</summary>
    public string OwnerConnectionString => _postgres.GetConnectionString();

    /// <summary>Connection string of the server's own login.</summary>
    public string RuntimeConnectionString { get; private set; } = string.Empty;

    public string FlywayOutput { get; private set; } = string.Empty;

    public UdapEdDataSource Database { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        var password = Guid.NewGuid().ToString("N");
        _network = new NetworkBuilder().Build();
        _postgres = new PostgreSqlBuilder("postgres:18")
            .WithNetwork(_network)
            .WithNetworkAliases("db")
            .WithDatabase("udaped")
            .WithUsername("postgres")
            .WithPassword(password)
            .Build();

        await _postgres.StartAsync();

        // The server's login is made before Flyway runs, as it is in production, so the grants script finds it.
        var runtimePassword = Guid.NewGuid().ToString("N");
        await using (var connection = new NpgsqlConnection(OwnerConnectionString))
        {
            await connection.OpenAsync();
            await using var create = connection.CreateCommand();
            create.CommandText = $"CREATE ROLE \"{RuntimeLogin}\" LOGIN PASSWORD '{runtimePassword}'";
            await create.ExecuteNonQueryAsync();
        }

        RuntimeConnectionString = new NpgsqlConnectionStringBuilder(OwnerConnectionString)
        {
            Username = RuntimeLogin,
            Password = runtimePassword
        }.ConnectionString;

        await using var flyway = new ContainerBuilder("flyway/flyway:11")
            .WithNetwork(_network)
            .WithResourceMapping(DirectoryPath.Of(MigrationFolder()), DirectoryPath.Of("/flyway/sql"))
            .WithEnvironment("FLYWAY_URL", "jdbc:postgresql://db:5432/udaped")
            .WithEnvironment("FLYWAY_USER", "postgres")
            .WithEnvironment("FLYWAY_PASSWORD", password)
            .WithEnvironment("FLYWAY_LOCATIONS", "filesystem:/flyway/sql")
            .WithEnvironment("FLYWAY_DEFAULT_SCHEMA", "flyway")
            .WithEnvironment("FLYWAY_PLACEHOLDERS_RUNTIMELOGIN", RuntimeLogin)
            .WithEnvironment("FLYWAY_CONNECT_RETRIES", "10")
            .WithCommand("migrate")
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Successfully applied|is up to date|ERROR"))
            .Build();

        try
        {
            await flyway.StartAsync();
        }
        catch (ContainerNotRunningException)
        {
            // Flyway finished before the wait for its last line began. The exit code below says how it went.
        }

        var exitCode = await flyway.GetExitCodeAsync();
        var (stdout, stderr) = await flyway.GetLogsAsync();
        FlywayOutput = stdout + stderr;

        if (exitCode != 0)
        {
            throw new InvalidOperationException($"Flyway did not apply the scripts (exit code {exitCode}):\n{FlywayOutput}");
        }

        Database = new UdapEdDataSource(NpgsqlDataSource.Create(RuntimeConnectionString));
    }

    public async Task DisposeAsync()
    {
        await Database.DisposeAsync();
        await _postgres.DisposeAsync();
        await _network.DisposeAsync();
    }

    private static string MigrationFolder()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);

        while (folder != null && !Directory.Exists(Path.Combine(folder.FullName, "db", "migration")))
        {
            folder = folder.Parent;
        }

        // An --artifacts-path build puts the test assembly outside the repository; the variable names it then.
        var root = folder?.FullName ?? Environment.GetEnvironmentVariable("UDAPED_REPO")
            ?? throw new DirectoryNotFoundException("db/migration was not found above the test assembly; set UDAPED_REPO to the repository folder.");

        return Path.Combine(root, "db", "migration");
    }
}

[CollectionDefinition(Name)]
public sealed class DatabaseCollection : ICollectionFixture<DatabaseFixture>
{
    public const string Name = "database";
}
