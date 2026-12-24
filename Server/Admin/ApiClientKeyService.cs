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
/// The key pairs UdapEd signs with as a client of another service: the Sigyll API, and the accounts server it
/// signs people in through. A key is made here, on the server; the private half goes straight to the vault
/// for its kind and the public half to the database.
/// A new key waits until an administrator confirms it is registered at the other service. Then it becomes the
/// one in use, and the one before it is retired and disabled in the vault.
/// </summary>
public sealed class ApiClientKeyService(UdapEdDataSource database, PrivateKeyVaults vaults, ILogger<ApiClientKeyService> logger)
{
    /// <summary>The key UdapEd calls the Sigyll certificate service with.</summary>
    public const string Sigyll = "sigyll";

    /// <summary>The key UdapEd proves itself with to the accounts server, when it signs a person in.</summary>
    public const string Accounts = "accounts";

    public const string Algorithm = "ES384";

    /// <summary>Every kind of key there is.</summary>
    public static readonly IReadOnlyList<string> Purposes = [Sigyll, Accounts];

    private const string Columns = "key_id, algorithm, public_jwk::text, state, created_at, created_by, confirmed_at, retired_at, expires_at";

    /// <summary>Null when a key of this kind can be kept; otherwise why not.</summary>
    public string? ProblemFor(string purpose) => vaults.For(purpose).Problem;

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
                PublicPem = PemOf(reader.GetString(2)),
                State = reader.GetString(3),
                CreatedAt = reader.GetFieldValue<DateTimeOffset>(4),
                CreatedBy = reader.GetString(5),
                ConfirmedAt = reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6),
                RetiredAt = reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7),
                ExpiresAt = reader.IsDBNull(8) ? null : reader.GetFieldValue<DateTimeOffset>(8)
            });
        }

        return keys;
    }

    /// <summary>
    /// The public halves of the keys UdapEd may sign with, a waiting key and the one in use, as a JWK Set
    /// (RFC 7517, 5). This is what UdapEd publishes, so the other service reads the keys itself and nobody
    /// carries one by hand. The database builds the set; the vault is not asked.
    /// </summary>
    public async Task<string> PublishedAsync(string purpose, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT coalesce(jsonb_agg(public_jwk ORDER BY created_at DESC), '[]'::jsonb)::text FROM udaped.api_client_key WHERE purpose = $1 AND state IN ('new', 'current')");
        command.Parameters.AddWithValue(purpose);

        return $$"""{"keys":{{(string)(await command.ExecuteScalarAsync(token))!}}}""";
    }

    /// <summary>Whether there is a key to sign with: one in use, or one waiting.</summary>
    public async Task<bool> AnyAsync(string purpose, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT EXISTS (SELECT 1 FROM udaped.api_client_key WHERE purpose = $1 AND state IN ('new', 'current'))");
        command.Parameters.AddWithValue(purpose);

        return (bool)(await command.ExecuteScalarAsync(token))!;
    }

    /// <summary>The public key of a P-384 JWK as a PEM block. Empty when the JWK is not one.</summary>
    private static string PemOf(string jwk)
    {
        try
        {
            using var document = JsonDocument.Parse(jwk);
            using var key = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP384,
                Q = new ECPoint
                {
                    X = WebEncoders.Base64UrlDecode(document.RootElement.GetProperty("x").GetString()!),
                    Y = WebEncoders.Base64UrlDecode(document.RootElement.GetProperty("y").GetString()!)
                }
            });

            return key.ExportSubjectPublicKeyInfoPem();
        }
        catch (Exception exception) when (exception is JsonException or KeyNotFoundException or CryptographicException or FormatException or ArgumentException)
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Makes a key pair. Refused while another new key is still waiting to be confirmed or discarded, and when
    /// the date it is to be replaced by is not in the future.
    /// </summary>
    public async Task<ApiClientKey> CreateAsync(string purpose, string createdBy, CancellationToken token = default, DateTimeOffset? expiresAt = null)
    {
        if (expiresAt <= DateTimeOffset.UtcNow)
        {
            throw new ArgumentException("The date the key expires must be in the future.", nameof(expiresAt));
        }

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

        var vault = vaults.For(purpose);
        var reference = await vault.StoreAsync(key.ExportPkcs8PrivateKeyPem(), token);

        try
        {
            await using var command = database.Source.CreateCommand(
                "INSERT INTO udaped.api_client_key (key_id, purpose, algorithm, public_jwk, vault_reference, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)");
            command.Parameters.AddWithValue(keyId);
            command.Parameters.AddWithValue(purpose);
            command.Parameters.AddWithValue(Algorithm);
            command.Parameters.Add(new NpgsqlParameter { Value = jwk, NpgsqlDbType = NpgsqlDbType.Jsonb });
            command.Parameters.AddWithValue(reference);
            command.Parameters.AddWithValue(createdBy);
            command.Parameters.Add(new NpgsqlParameter { Value = (object?)expiresAt?.ToUniversalTime() ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.TimestampTz });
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
            await vaults.For(purpose).DisableAsync(retiredReference, token);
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

        await vaults.For(purpose).DisableAsync(reference, token);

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

        return (keyId, await vaults.For(purpose).ReadAsync(reference, token));
    }

    /// <summary>
    /// The keys to try signing with, in order: a new key that is waiting to be confirmed, then the one in use.
    /// The other service may already know the new key, or not yet; whoever signs tries it first and goes on
    /// to the next when it is refused. A key the vault will not give is left out, so that a vault that is
    /// down, or a secret that is missing, leaves UdapEd where it was without that key.
    /// </summary>
    public async Task<IReadOnlyList<(string KeyId, string Pem)>> SigningKeysAsync(string purpose, CancellationToken token = default)
    {
        var references = new List<(string KeyId, string Reference)>();

        await using (var command = database.Source.CreateCommand(
            "SELECT key_id, vault_reference FROM udaped.api_client_key WHERE purpose = $1 AND state IN ('new', 'current') ORDER BY CASE state WHEN 'new' THEN 0 ELSE 1 END"))
        {
            command.Parameters.AddWithValue(purpose);
            await using var reader = await command.ExecuteReaderAsync(token);

            while (await reader.ReadAsync(token))
            {
                references.Add((reader.GetString(0), reader.GetString(1)));
            }
        }

        var keys = new List<(string KeyId, string Pem)>();

        foreach (var (keyId, reference) in references)
        {
            try
            {
                keys.Add((keyId, await vaults.For(purpose).ReadAsync(reference, token)));
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or HttpRequestException or IOException
                || (exception is OperationCanceledException && !token.IsCancellationRequested))
            {
                // The message names what the vault answered, never the key.
                logger.LogWarning("The {Purpose} key {KeyId} could not be read from the key vault and is not used: {Reason}", purpose, keyId, exception.Message);
            }
        }

        return keys;
    }
}
