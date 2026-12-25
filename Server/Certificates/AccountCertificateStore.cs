#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;
using NpgsqlTypes;
using UdapEd.Server.Data;

namespace UdapEd.Server.Certificates;

/// <summary>A person's certificate as the database holds it. <see cref="State"/> is issued or revoked.</summary>
public sealed record StoredAccountCertificate(
    Guid Id, string Label, string TrustDomain, string Profile, string SubjectAltName, string SerialNumber, string Thumbprint,
    string KeyAlgorithm, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string CertificatePem, string ChainPem,
    string VaultReference, string State, DateTimeOffset CreatedAt, DateTimeOffset? RevokedAt);

/// <summary>
/// The certificates people asked for, keyed like a profile: by who issued the sign-in and the subject it
/// named. Every read and change names the person, so one person's certificate is never another's to find.
/// </summary>
public sealed class AccountCertificateStore(UdapEdDataSource database)
{
    private const string Columns =
        "id, label, trust_domain, profile, subject_alt_name, serial_number, thumbprint, key_algorithm, not_before, not_after, " +
        "certificate_pem, chain_pem, vault_reference, state, created_at, revoked_at";

    /// <summary>The person's certificates, newest first.</summary>
    public async Task<List<StoredAccountCertificate>> ListAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 ORDER BY created_at DESC, id");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        await using var reader = await command.ExecuteReaderAsync(token);
        var certificates = new List<StoredAccountCertificate>();

        while (await reader.ReadAsync(token))
        {
            certificates.Add(Read(reader));
        }

        return certificates;
    }

    /// <summary>One of the person's certificates; null when they have none with this id.</summary>
    public async Task<StoredAccountCertificate?> GetAsync(string issuer, string subject, Guid id, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 AND id = $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);
        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    /// <summary>How many of the person's certificates are issued and still good at <paramref name="now"/>.</summary>
    public async Task<int> CountLiveAsync(string issuer, string subject, DateTimeOffset now, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT count(*) FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 AND state = 'issued' AND not_after > $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.Add(Time(now));

        return (int)(long)(await command.ExecuteScalarAsync(token))!;
    }

    public async Task InsertAsync(string issuer, string subject, StoredAccountCertificate certificate, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            """
            INSERT INTO udaped.account_certificate
                (id, issuer, subject, label, trust_domain, profile, subject_alt_name, serial_number, thumbprint, key_algorithm,
                 not_before, not_after, certificate_pem, chain_pem, vault_reference, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            """);
        command.Parameters.AddWithValue(certificate.Id);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(certificate.Label);
        command.Parameters.AddWithValue(certificate.TrustDomain);
        command.Parameters.AddWithValue(certificate.Profile);
        command.Parameters.AddWithValue(certificate.SubjectAltName);
        command.Parameters.AddWithValue(certificate.SerialNumber);
        command.Parameters.AddWithValue(certificate.Thumbprint);
        command.Parameters.AddWithValue(certificate.KeyAlgorithm);
        command.Parameters.Add(Time(certificate.NotBefore));
        command.Parameters.Add(Time(certificate.NotAfter));
        command.Parameters.AddWithValue(certificate.CertificatePem);
        command.Parameters.AddWithValue(certificate.ChainPem);
        command.Parameters.AddWithValue(certificate.VaultReference);
        command.Parameters.Add(Time(certificate.CreatedAt));
        await command.ExecuteNonQueryAsync(token);
    }

    /// <summary>
    /// Marks the person's certificate revoked and returns it as it is afterwards; null when they have none
    /// with this id. Revoking it again changes nothing.
    /// </summary>
    public async Task<StoredAccountCertificate?> RevokeAsync(string issuer, string subject, Guid id, DateTimeOffset now, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"""
             UPDATE udaped.account_certificate SET state = 'revoked', revoked_at = COALESCE(revoked_at, $4)
             WHERE issuer = $1 AND subject = $2 AND id = $3
             RETURNING {Columns}
             """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);
        command.Parameters.Add(Time(now));
        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    /// <summary>Removes the person's certificate for good. False when they have none with this id.</summary>
    public async Task<bool> DeleteAsync(string issuer, string subject, Guid id, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "DELETE FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 AND id = $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);

        return await command.ExecuteNonQueryAsync(token) > 0;
    }

    private static NpgsqlParameter Time(DateTimeOffset value) =>
        new() { Value = value.ToUniversalTime(), NpgsqlDbType = NpgsqlDbType.TimestampTz };

    private static StoredAccountCertificate Read(NpgsqlDataReader reader) => new(
        reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5),
        reader.GetString(6), reader.GetString(7), reader.GetFieldValue<DateTimeOffset>(8), reader.GetFieldValue<DateTimeOffset>(9),
        reader.GetString(10), reader.GetString(11), reader.GetString(12), reader.GetString(13),
        reader.GetFieldValue<DateTimeOffset>(14), reader.IsDBNull(15) ? null : reader.GetFieldValue<DateTimeOffset>(15));
}
