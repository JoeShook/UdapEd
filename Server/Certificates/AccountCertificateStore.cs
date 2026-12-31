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
using UdapEd.Server.Data;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>A person's certificate as the database holds it. <see cref="State"/> is issued or revoked.</summary>
public sealed record StoredAccountCertificate(
    Guid Id, string Label, string TrustDomain, string Profile, string SubjectAltName, string SerialNumber, string Thumbprint,
    string KeyAlgorithm, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string CertificatePem, string ChainPem,
    string VaultReference, string State, DateTimeOffset CreatedAt, DateTimeOffset? RevokedAt)
{
    /// <summary>Every name the certificate carries; <see cref="SubjectAltName"/> is the first.</summary>
    public IReadOnlyList<CertificateName> SubjectAltNames { get; init; } = [];

    /// <summary>What places the certificate in a set; null for one asked for on its own.</summary>
    public SetMembership? Set { get; init; }

    /// <summary>
    /// True for a certificate the person uploaded and asked to have kept. The certificate service did not
    /// issue it for UdapEd, so it is neither renewed nor revoked here.
    /// </summary>
    public bool Uploaded { get; init; }

    /// <summary>
    /// True while someone could still trust it and UdapEd could take that back: in date, not revoked, and
    /// issued here by an authority that is trusted. Such a certificate is revoked before it is removed; any
    /// other has nothing to take back.
    /// </summary>
    public bool TrustedAt(DateTimeOffset now) =>
        !Uploaded && State != MyCertificate.Revoked && NotAfter > now && Set?.FaultCode != MyCertificate.UntrustedFault;
}

/// <summary>A certificate's place in a set: which set, which of the recipe's certificates it is, and what is wrong with it on purpose.</summary>
/// <param name="SetName">What the person called the set. Read with the certificate; not written with it.</param>
public sealed record SetMembership(
    Guid SetId, string EntryLabel, bool ExpectedToWork, string? FaultCode, string? FaultDescription, string? Warning, string? SetName = null)
{
    /// <summary>
    /// What the certificate service says the certificate was made from: it changes when the recipe's entry or
    /// its profile does. Null when the certificate service did not say.
    /// </summary>
    public string? Fingerprint { get; init; }

    /// <summary>What the set's recipe was called when the set was made. Read with the certificate; not written with it.</summary>
    public string? Recipe { get; init; }

    /// <summary>
    /// The certificate service's id for the recipe's entry (<c>rce_…</c>): it stays the same when the entry is
    /// edited or relabelled. Null when the certificate service did not say.
    /// </summary>
    public string? EntryId { get; init; }
}

/// <summary>
/// The certificates people asked for, keyed like a profile: by who issued the sign-in and the subject it
/// named. Every read and change names the person, so one person's certificate is never another's to find.
/// </summary>
public sealed class AccountCertificateStore(UdapEdDataSource database)
{
    private const string Columns =
        "c.id, c.label, c.trust_domain, c.profile, c.subject_alt_name, c.serial_number, c.thumbprint, c.key_algorithm, c.not_before, c.not_after, " +
        "c.certificate_pem, c.chain_pem, c.vault_reference, c.state, c.created_at, c.revoked_at, c.subject_alt_names, " +
        "c.set_id, c.entry_label, c.expected_to_work, c.fault_code, c.fault_description, c.warning, " +
        "(SELECT s.name FROM udaped.account_certificate_set s WHERE s.id = c.set_id), c.entry_fingerprint, " +
        "(SELECT s.recipe FROM udaped.account_certificate_set s WHERE s.id = c.set_id), c.entry_id, c.source";

    private const string IssuedSource = "issued";
    private const string UploadedSource = "uploaded";

    private static readonly JsonSerializerOptions Names = new(JsonSerializerDefaults.Web);

    /// <summary>The person's certificates, newest first.</summary>
    public async Task<List<StoredAccountCertificate>> ListAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate c WHERE c.issuer = $1 AND c.subject = $2 ORDER BY c.created_at DESC, c.id");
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
            $"SELECT {Columns} FROM udaped.account_certificate c WHERE c.issuer = $1 AND c.subject = $2 AND c.id = $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);
        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    /// <summary>
    /// How many certificates the person asked for one at a time are issued and still good at <paramref name="now"/>.
    /// The certificates of a set are not counted here; sets have a limit of their own. Neither are the ones the
    /// person uploaded, which have a limit of their own.
    /// </summary>
    public async Task<int> CountLiveAsync(string issuer, string subject, DateTimeOffset now, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "SELECT count(*) FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 AND set_id IS NULL AND source = 'issued' AND state = 'issued' AND not_after > $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.Add(Time(now));

        return (int)(long)(await command.ExecuteScalarAsync(token))!;
    }

    /// <summary>The certificate with this thumbprint that the person uploaded and kept; null when they kept none such.</summary>
    public async Task<StoredAccountCertificate?> FindUploadedAsync(string issuer, string subject, string thumbprint, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate c WHERE c.issuer = $1 AND c.subject = $2 AND c.thumbprint = $3 AND c.source = 'uploaded'");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(thumbprint);
        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    public async Task InsertAsync(string issuer, string subject, StoredAccountCertificate certificate, CancellationToken token = default)
    {
        await using var batch = database.Source.CreateBatch();
        batch.BatchCommands.Add(Insert(issuer, subject, certificate));
        await batch.ExecuteNonQueryAsync(token);
    }

    /// <summary>Records certificates that join a set that is already there: all of them, or none.</summary>
    public async Task InsertAsync(string issuer, string subject, IEnumerable<StoredAccountCertificate> certificates, CancellationToken token = default)
    {
        await using var batch = database.Source.CreateBatch();

        foreach (var certificate in certificates)
        {
            batch.BatchCommands.Add(Insert(issuer, subject, certificate));
        }

        await batch.ExecuteNonQueryAsync(token);
    }

    /// <summary>
    /// Gives certificates made before the certificate service gave entry ids the id of their entry. One that
    /// has an id keeps it.
    /// </summary>
    public async Task AdoptEntryIdsAsync(IReadOnlyCollection<(Guid Id, string EntryId)> adopted, CancellationToken token = default)
    {
        await using var batch = database.Source.CreateBatch();

        foreach (var (id, entryId) in adopted)
        {
            var command = new NpgsqlBatchCommand("UPDATE udaped.account_certificate SET entry_id = $2 WHERE id = $1 AND entry_id IS NULL");
            command.Parameters.AddWithValue(id);
            command.Parameters.AddWithValue(entryId);
            batch.BatchCommands.Add(command);
        }

        await batch.ExecuteNonQueryAsync(token);
    }

    /// <summary>
    /// The statement that records one certificate, for a batch: a certificate asked for on its own is a batch
    /// of one, and a set is recorded as one batch with all its certificates, so all of it is written or none.
    /// </summary>
    internal static NpgsqlBatchCommand Insert(string issuer, string subject, StoredAccountCertificate certificate)
    {
        var command = new NpgsqlBatchCommand(
            """
            INSERT INTO udaped.account_certificate
                (id, issuer, subject, label, trust_domain, profile, subject_alt_name, serial_number, thumbprint, key_algorithm,
                 not_before, not_after, certificate_pem, chain_pem, vault_reference, created_at, state, revoked_at, subject_alt_names,
                 set_id, entry_label, expected_to_work, fault_code, fault_description, warning, entry_fingerprint, entry_id, source)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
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
        command.Parameters.AddWithValue(certificate.State);
        command.Parameters.Add(Nullable(certificate.RevokedAt?.ToUniversalTime(), NpgsqlDbType.TimestampTz));
        // A certificate asked for on its own carries the one name it was given; an uploaded one may carry none.
        IReadOnlyList<CertificateName> names = certificate.SubjectAltNames.Count > 0 || certificate.SubjectAltName.Length == 0
            ? certificate.SubjectAltNames
            : [new CertificateName(CertificateSetNames.Uri, certificate.SubjectAltName)];
        command.Parameters.Add(new NpgsqlParameter { Value = JsonSerializer.Serialize(names, Names), NpgsqlDbType = NpgsqlDbType.Jsonb });
        command.Parameters.Add(Nullable(certificate.Set?.SetId, NpgsqlDbType.Uuid));
        command.Parameters.Add(Nullable(certificate.Set?.EntryLabel, NpgsqlDbType.Text));
        command.Parameters.AddWithValue(certificate.Set?.ExpectedToWork ?? true);
        command.Parameters.Add(Nullable(certificate.Set?.FaultCode, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(certificate.Set?.FaultDescription, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(certificate.Set?.Warning, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(certificate.Set?.Fingerprint, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(certificate.Set?.EntryId, NpgsqlDbType.Text));
        command.Parameters.AddWithValue(certificate.Uploaded ? UploadedSource : IssuedSource);

        return command;
    }

    /// <summary>
    /// Puts a renewed certificate in the place of the one it renews: the same row, so it keeps its id, its
    /// label and its place in a set. False when the person has no such certificate, or it is no longer the one
    /// <paramref name="replaced"/> names (someone renewed it meanwhile); nothing is changed then.
    /// </summary>
    /// <param name="replaced">The vault reference of the certificate being renewed, as it was read.</param>
    public async Task<bool> ReplaceAsync(
        string issuer, string subject, string replaced, StoredAccountCertificate renewed, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            """
            UPDATE udaped.account_certificate
            SET profile = $5, subject_alt_name = $6, serial_number = $7, thumbprint = $8, key_algorithm = $9, not_before = $10,
                not_after = $11, certificate_pem = $12, chain_pem = $13, vault_reference = $14, created_at = $15, state = $16,
                revoked_at = $17, subject_alt_names = $18, expected_to_work = $19, fault_code = $20, fault_description = $21,
                warning = $22, entry_fingerprint = $23, entry_id = COALESCE($24, entry_id)
            WHERE issuer = $1 AND subject = $2 AND id = $3 AND vault_reference = $4
            """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(renewed.Id);
        command.Parameters.AddWithValue(replaced);
        command.Parameters.AddWithValue(renewed.Profile);
        command.Parameters.AddWithValue(renewed.SubjectAltName);
        command.Parameters.AddWithValue(renewed.SerialNumber);
        command.Parameters.AddWithValue(renewed.Thumbprint);
        command.Parameters.AddWithValue(renewed.KeyAlgorithm);
        command.Parameters.Add(Time(renewed.NotBefore));
        command.Parameters.Add(Time(renewed.NotAfter));
        command.Parameters.AddWithValue(renewed.CertificatePem);
        command.Parameters.AddWithValue(renewed.ChainPem);
        command.Parameters.AddWithValue(renewed.VaultReference);
        command.Parameters.Add(Time(renewed.CreatedAt));
        command.Parameters.AddWithValue(renewed.State);
        command.Parameters.Add(Nullable(renewed.RevokedAt?.ToUniversalTime(), NpgsqlDbType.TimestampTz));
        command.Parameters.Add(new NpgsqlParameter { Value = JsonSerializer.Serialize(renewed.SubjectAltNames, Names), NpgsqlDbType = NpgsqlDbType.Jsonb });
        command.Parameters.AddWithValue(renewed.Set?.ExpectedToWork ?? true);
        command.Parameters.Add(Nullable(renewed.Set?.FaultCode, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(renewed.Set?.FaultDescription, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(renewed.Set?.Warning, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(renewed.Set?.Fingerprint, NpgsqlDbType.Text));
        command.Parameters.Add(Nullable(renewed.Set?.EntryId, NpgsqlDbType.Text));

        return await command.ExecuteNonQueryAsync(token) > 0;
    }

    internal static NpgsqlParameter Nullable(object? value, NpgsqlDbType type) => new() { Value = value ?? DBNull.Value, NpgsqlDbType = type };

    /// <summary>
    /// Marks the person's certificate revoked and returns it as it is afterwards; null when they have none
    /// with this id. Revoking it again changes nothing.
    /// </summary>
    public async Task<StoredAccountCertificate?> RevokeAsync(string issuer, string subject, Guid id, DateTimeOffset now, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"""
             UPDATE udaped.account_certificate c SET state = 'revoked', revoked_at = COALESCE(c.revoked_at, $4)
             WHERE c.issuer = $1 AND c.subject = $2 AND c.id = $3
             RETURNING {Columns}
             """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);
        command.Parameters.Add(Time(now));
        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    /// <summary>
    /// Removes the person's certificate for good. False when they have none with this id. A set whose last
    /// certificate this was goes with it: an empty set is nothing to keep.
    /// </summary>
    public async Task<bool> DeleteAsync(string issuer, string subject, Guid id, CancellationToken token = default)
    {
        await using var batch = database.Source.CreateBatch();
        var delete = new NpgsqlBatchCommand("DELETE FROM udaped.account_certificate WHERE issuer = $1 AND subject = $2 AND id = $3");
        delete.Parameters.AddWithValue(issuer);
        delete.Parameters.AddWithValue(subject);
        delete.Parameters.AddWithValue(id);
        batch.BatchCommands.Add(delete);

        var empty = new NpgsqlBatchCommand(
            """
            DELETE FROM udaped.account_certificate_set s
            WHERE s.issuer = $1 AND s.subject = $2 AND NOT EXISTS (SELECT 1 FROM udaped.account_certificate c WHERE c.set_id = s.id)
            """);
        empty.Parameters.AddWithValue(issuer);
        empty.Parameters.AddWithValue(subject);
        batch.BatchCommands.Add(empty);

        await batch.ExecuteNonQueryAsync(token);

        return delete.RecordsAffected > 0;
    }

    internal static NpgsqlParameter Time(DateTimeOffset value) =>
        new() { Value = value.ToUniversalTime(), NpgsqlDbType = NpgsqlDbType.TimestampTz };

    private static StoredAccountCertificate Read(NpgsqlDataReader reader) => new(
        reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5),
        reader.GetString(6), reader.GetString(7), reader.GetFieldValue<DateTimeOffset>(8), reader.GetFieldValue<DateTimeOffset>(9),
        reader.GetString(10), reader.GetString(11), reader.GetString(12), reader.GetString(13),
        reader.GetFieldValue<DateTimeOffset>(14), reader.IsDBNull(15) ? null : reader.GetFieldValue<DateTimeOffset>(15))
    {
        SubjectAltNames = JsonSerializer.Deserialize<List<CertificateName>>(reader.GetString(16), Names) ?? [],
        Set = reader.IsDBNull(17)
            ? null
            : new SetMembership(
                reader.GetGuid(17), Text(reader, 18) ?? string.Empty, reader.GetBoolean(19),
                Text(reader, 20), Text(reader, 21), Text(reader, 22), Text(reader, 23)) { Fingerprint = Text(reader, 24), Recipe = Text(reader, 25), EntryId = Text(reader, 26) },
        Uploaded = reader.GetString(27) == UploadedSource
    };

    internal static string? Text(NpgsqlDataReader reader, int column) => reader.IsDBNull(column) ? null : reader.GetString(column);
}
