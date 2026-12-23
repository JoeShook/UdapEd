#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Npgsql;
using NpgsqlTypes;

namespace UdapEd.Server.Data;

/// <summary>A person's saved profile and the revision it is at.</summary>
public sealed record StoredProfile(string Json, long Revision, DateTimeOffset UpdatedAt);

/// <summary>
/// One profile per signed-in person, keyed by who issued the sign-in and the subject it named.
/// The profile is a JSON object the client owns; the server stores it and does not read into it.
/// </summary>
public sealed class ProfileStore(UdapEdDataSource database)
{
    /// <summary>The largest profile accepted, in bytes of JSON. Browser local storage held about 5 MB.</summary>
    public const int MaxBytes = 2 * 1024 * 1024;

    public async Task<StoredProfile?> GetAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT profile::text, revision, updated_at FROM udaped.user_profile WHERE issuer = $1 AND subject = $2");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);

        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token)
            ? new StoredProfile(reader.GetString(0), reader.GetInt64(1), reader.GetFieldValue<DateTimeOffset>(2))
            : null;
    }

    /// <summary>
    /// Saves the profile. <paramref name="expectedRevision"/> is the revision the caller last read, or 0 for a
    /// first save. Returns the new revision, or null when someone else saved in between (the caller reads again).
    /// </summary>
    public async Task<long?> SaveAsync(string issuer, string subject, string json, long expectedRevision, CancellationToken token = default)
    {
        Validate(json);

        await using var command = database.Source.CreateCommand(expectedRevision == 0
            ? """
              INSERT INTO udaped.user_profile (issuer, subject, profile) VALUES ($1, $2, $3)
              ON CONFLICT (issuer, subject) DO NOTHING
              RETURNING revision
              """
            : """
              UPDATE udaped.user_profile SET profile = $3, revision = revision + 1, updated_at = now()
              WHERE issuer = $1 AND subject = $2 AND revision = $4
              RETURNING revision
              """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.Add(new NpgsqlParameter { Value = json, NpgsqlDbType = NpgsqlDbType.Jsonb });

        if (expectedRevision != 0)
        {
            command.Parameters.AddWithValue(expectedRevision);
        }

        return await command.ExecuteScalarAsync(token) as long?;
    }

    /// <summary>Removes the person's profile. Returns whether there was one.</summary>
    public async Task<bool> DeleteAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "DELETE FROM udaped.user_profile WHERE issuer = $1 AND subject = $2");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);

        return await command.ExecuteNonQueryAsync(token) > 0;
    }

    private static void Validate(string json)
    {
        if (System.Text.Encoding.UTF8.GetByteCount(json) > MaxBytes)
        {
            throw new ArgumentException($"The profile is larger than {MaxBytes} bytes.", nameof(json));
        }

        try
        {
            using var document = JsonDocument.Parse(json);

            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException("The profile must be a JSON object.", nameof(json));
            }
        }
        catch (JsonException ex)
        {
            throw new ArgumentException("The profile is not JSON.", nameof(json), ex);
        }
    }
}
