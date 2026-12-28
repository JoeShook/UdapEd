#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;

namespace SigyllE2E.Setup;

/// <summary>Makes a database of Sigyll's from its own Flyway scripts, in version order, as Flyway would.</summary>
internal static class Schema
{
    public static async Task CreateAsync(string connectionString, string sigyllRepo)
    {
        var name = new NpgsqlConnectionStringBuilder(connectionString).Database!;
        await CreateDatabaseAsync(connectionString, name);

        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await ExecuteAsync(connection, $"CREATE SCHEMA IF NOT EXISTS {name}");

        var scripts = Directory.GetFiles(Path.Combine(sigyllRepo, "dist", "AlloyDB", name, name, "tables"), "V*__*.sql").OrderBy(Version);

        foreach (var script in scripts)
        {
            var sql = (await File.ReadAllTextAsync(script)).Replace("${flyway:defaultSchema}", name);
            await ExecuteAsync(connection, $"SET search_path TO {name};\n{sql}");
        }
    }

    private static async Task CreateDatabaseAsync(string connectionString, string name)
    {
        await using var connection = new NpgsqlConnection(
            new NpgsqlConnectionStringBuilder(connectionString) { Database = "postgres" }.ConnectionString);
        await connection.OpenAsync();
        await ExecuteAsync(connection, $"CREATE DATABASE {name}");
    }

    private static int Version(string path)
    {
        var file = Path.GetFileName(path);

        return int.Parse(file[1..file.IndexOf("__", StringComparison.Ordinal)]);
    }

    private static async Task ExecuteAsync(NpgsqlConnection connection, string sql)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }
}
