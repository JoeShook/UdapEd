#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Options;
using UdapEd.Server.Data;

namespace UdapEd.Server.Sigyll;

/// <summary>Which Sigyll this UdapEd calls and as which client, as it stands now.</summary>
public interface ISigyllSettings
{
    Task<SigyllConnectionOptions> CurrentAsync(CancellationToken token = default);
}

/// <summary>Settings that never change: the server's own configuration, or a test's.</summary>
public sealed class FixedSigyllSettings(SigyllConnectionOptions options) : ISigyllSettings
{
    public Task<SigyllConnectionOptions> CurrentAsync(CancellationToken token = default) => Task.FromResult(options);
}

/// <summary>
/// What an administrator saved on the page "Sigyll API client key", kept in UdapEd's database so every
/// instance uses the same. Until something is saved, the server's own settings (<c>SigyllApi</c>) stand.
/// </summary>
public sealed class StoredSigyllSettings(UdapEdDataSource database, IOptions<SigyllConnectionOptions> configured, IHostEnvironment environment)
    : ISigyllSettings
{
    public async Task<SigyllConnectionOptions> CurrentAsync(CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand("SELECT base_address, client_id FROM udaped.sigyll_connection");
        await using var reader = await command.ExecuteReaderAsync(token);

        if (!await reader.ReadAsync(token))
        {
            return configured.Value;
        }

        var address = reader.GetString(0);

        return new SigyllConnectionOptions
        {
            BaseAddress = address,
            ClientId = reader.GetString(1),
            // The configured audience belongs to the configured address only.
            Audience = SameAddress(address, configured.Value.BaseAddress) ? configured.Value.Audience : null
        };
    }

    /// <summary>
    /// Saves the address and client id. Returns what is wrong with them, or null when they were saved. The
    /// client id may be empty: the address is known before UdapEd's key is registered there.
    /// </summary>
    public async Task<string?> SaveAsync(string? baseAddress, string? clientId, string savedBy, CancellationToken token = default)
    {
        baseAddress = baseAddress?.Trim() ?? "";
        clientId = clientId?.Trim() ?? "";

        if (!Uri.TryCreate(baseAddress, UriKind.Absolute, out var address) || address.Scheme is not ("https" or "http")
            || !string.IsNullOrEmpty(address.Query) || !string.IsNullOrEmpty(address.Fragment) || !string.IsNullOrEmpty(address.UserInfo))
        {
            return "Sigyll's address must be a web address such as https://sigyll.securedcontrols.net, with nothing after a ? or #.";
        }

        // UdapEd sends requests signed with its key there. Outside a developer's machine that is https only.
        if (address.Scheme == "http" && !environment.IsDevelopment())
        {
            return "Sigyll's address must start with https.";
        }

        if (clientId.Length > 200 || clientId.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return "The client id is the one Sigyll's portal shows for this UdapEd, without spaces.";
        }

        await using var command = database.Source.CreateCommand(
            """
            INSERT INTO udaped.sigyll_connection (only_row, base_address, client_id, updated_by)
            VALUES (true, $1, $2, $3)
            ON CONFLICT (only_row) DO UPDATE
               SET base_address = EXCLUDED.base_address, client_id = EXCLUDED.client_id,
                   updated_by = EXCLUDED.updated_by, updated_at = now()
            """);
        command.Parameters.AddWithValue(address.GetLeftPart(UriPartial.Path).TrimEnd('/'));
        command.Parameters.AddWithValue(clientId);
        command.Parameters.AddWithValue(savedBy);
        await command.ExecuteNonQueryAsync(token);

        return null;
    }

    private static bool SameAddress(string? one, string? other) =>
        string.Equals(one?.Trim().TrimEnd('/'), other?.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
}
