#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using NpgsqlTypes;
using UdapEd.Server.Data;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Admin;

/// <summary>
/// The key pairs UdapEd signs with as a client of another service's API. A key is made here, on the server;
/// the private half goes straight to the vault and the public half to the database.
/// A new key waits until an administrator confirms it is registered at the other service. Then it becomes the
/// one in use, and the one before it is retired and disabled in the vault.
/// </summary>
public sealed class ApiClientKeyService(UdapEdDataSource database, IPrivateKeyVault vault)
{
    public const string Sigyll = "sigyll";
    public const string Algorithm = "ES384";

    private const string Columns = "key_id, algorithm, public_jwk::text, state, created_at, created_by, confirmed_at, retired_at";

    public string? Problem => vault.Problem;

    public async Task<List<ApiClientKey>> ListAsync(string purpose, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.api_client_key WHERE purpose = $1 ORDER BY created_at DESC");
        command.Parameters.AddWithValue(purpose);
        await using var reader = await command.ExecuteReaderAsync(token);
        var keys = new List<ApiClientKey>();

        while (await reader.ReadAsync(token))
        {
            keys.Add(new ApiClientKey
            {
                KeyId = reader.GetString(0),
                Algorithm = reader.GetString(1),
                PublicJwk = reader.GetString(2),
                State = reader.GetString(3),
                CreatedAt = reader.GetFieldValue<DateTimeOffset>(4),
                CreatedBy = reader.GetString(5),
                ConfirmedAt = reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6),
                RetiredAt = reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7)
            });
        }

        return keys;
    }

    /// <summary>Makes a key pair. Refused while another new key is still waiting to be confirmed or discarded.</summary>
    public async Task<ApiClientKey> CreateAsync(string purpose, string createdBy, CancellationToken token = default)
    {
        if ((await ListAsync(purpose, token)).Any(k => k.State == "new"))
        {
            throw new InvalidOperationException("A new key is already waiting. Confirm or discard it first.");
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var parameters = key.ExportParameters(false);
        var x = WebEncoders.Base64UrlEncode(parameters.Q.X!);
        var y = WebEncoders.Base64UrlEncode(parameters.Q.Y!);

        // RFC 7638: the key id is the hash of the key's required members, in this order.
        var keyId = WebEncoders.Base64UrlEncode(SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($$"""{"crv":"P-384","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
        var jwk = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["kty"] = "EC", ["crv"] = "P-384", ["x"] = x, ["y"] = y, ["kid"] = keyId, ["alg"] = Algorithm, ["use"] = "sig"
        });

        var reference = await vault.StoreAsync(key.ExportPkcs8PrivateKeyPem(), token);

        try
        {
            await using var command = database.Source.CreateCommand(
                "INSERT INTO udaped.api_client_key (key_id, purpose, algorithm, public_jwk, vault_reference, created_by) VALUES ($1, $2, $3, $4, $5, $6)");
            command.Parameters.AddWithValue(keyId);
            command.Parameters.AddWithValue(purpose);
            command.Parameters.AddWithValue(Algorithm);
            command.Parameters.Add(new NpgsqlParameter { Value = jwk, NpgsqlDbType = NpgsqlDbType.Jsonb });
            command.Parameters.AddWithValue(reference);
            command.Parameters.AddWithValue(createdBy);
            await command.ExecuteNonQueryAsync(token);
        }
        catch
        {
            // Nothing points at the stored key; do not leave it usable.
            await vault.DisableAsync(reference, CancellationToken.None);
            throw;
        }

        return (await ListAsync(purpose, token)).Single(k => k.KeyId == keyId);
    }

    /// <summary>The new key becomes the one in use; the one before it is retired. Returns false when there is no such new key.</summary>
    public async Task<bool> ConfirmAsync(string purpose, string keyId, CancellationToken token = default)
    {
        string? retiredReference = null;

        await using (var connection = await database.Source.OpenConnectionAsync(token))
        await using (var transaction = await connection.BeginTransactionAsync(token))
        {
            await using (var exists = new NpgsqlCommand(
                "SELECT 1 FROM udaped.api_client_key WHERE purpose = $1 AND key_id = $2 AND state = 'new' FOR UPDATE", connection, transaction))
            {
                exists.Parameters.AddWithValue(purpose);
                exists.Parameters.AddWithValue(keyId);

                if (await exists.ExecuteScalarAsync(token) == null)
                {
                    return false;
                }
            }

            await using (var retire = new NpgsqlCommand(
                "UPDATE udaped.api_client_key SET state = 'retired', retired_at = now() WHERE purpose = $1 AND state = 'current' RETURNING vault_reference", connection, transaction))
            {
                retire.Parameters.AddWithValue(purpose);
                retiredReference = await retire.ExecuteScalarAsync(token) as string;
            }

            await using (var confirm = new NpgsqlCommand(
                "UPDATE udaped.api_client_key SET state = 'current', confirmed_at = now() WHERE purpose = $1 AND key_id = $2", connection, transaction))
            {
                confirm.Parameters.AddWithValue(purpose);
                confirm.Parameters.AddWithValue(keyId);
                await confirm.ExecuteNonQueryAsync(token);
            }

            await transaction.CommitAsync(token);
        }

        if (retiredReference != null)
        {
            await vault.DisableAsync(retiredReference, token);
        }

        return true;
    }

    /// <summary>Throws away a key that was never confirmed. Returns false when there is no such new key.</summary>
    public async Task<bool> DiscardAsync(string purpose, string keyId, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "DELETE FROM udaped.api_client_key WHERE purpose = $1 AND key_id = $2 AND state = 'new' RETURNING vault_reference");
        command.Parameters.AddWithValue(purpose);
        command.Parameters.AddWithValue(keyId);

        if (await command.ExecuteScalarAsync(token) is not string reference)
        {
            return false;
        }

        await vault.DisableAsync(reference, token);

        return true;
    }

    /// <summary>The private key of the key in use, for the code that signs. Null when no key is in use.</summary>
    public async Task<(string KeyId, string Pem)?> CurrentPrivateKeyAsync(string purpose, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT key_id, vault_reference FROM udaped.api_client_key WHERE purpose = $1 AND state = 'current'");
        command.Parameters.AddWithValue(purpose);
        await using var reader = await command.ExecuteReaderAsync(token);

        if (!await reader.ReadAsync(token))
        {
            return null;
        }

        var keyId = reader.GetString(0);
        var reference = reader.GetString(1);

        return (keyId, await vault.ReadAsync(reference, token));
    }
}
