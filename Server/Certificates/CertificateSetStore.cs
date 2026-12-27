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

/// <summary>A set of certificates as it is kept. Its certificates are rows of their own (<see cref="StoredAccountCertificate.Set"/>).</summary>
/// <param name="Failed">The certificates the recipe names that were not made.</param>
public sealed record StoredCertificateSet(
    Guid Id, string Name, string TrustDomain, string Recipe, string RunId, bool Complete,
    IReadOnlyList<CertificateSetFailure> Failed, DateTimeOffset CreatedAt);

/// <summary>
/// The sets of certificates people asked for, keyed like their certificates: by who issued the sign-in and the
/// subject it named. Every read and change names the person.
/// </summary>
public sealed class CertificateSetStore(UdapEdDataSource database)
{
    private const string Columns = "id, name, trust_domain, recipe, run_id, complete, failed, created_at";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The person's sets, newest first.</summary>
    public async Task<List<StoredCertificateSet>> ListAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate_set WHERE issuer = $1 AND subject = $2 ORDER BY created_at DESC, id");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);

        var sets = new List<StoredCertificateSet>();
        await using var reader = await command.ExecuteReaderAsync(token);

        while (await reader.ReadAsync(token))
        {
            sets.Add(Read(reader));
        }

        return sets;
    }

    /// <summary>One of the person's sets; null when they have none with this id.</summary>
    public async Task<StoredCertificateSet?> GetAsync(string issuer, string subject, Guid id, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"SELECT {Columns} FROM udaped.account_certificate_set WHERE issuer = $1 AND subject = $2 AND id = $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);

        await using var reader = await command.ExecuteReaderAsync(token);

        return await reader.ReadAsync(token) ? Read(reader) : null;
    }

    /// <summary>
    /// How many of the person's sets still hold a certificate that is issued and good at <paramref name="now"/>.
    /// Sets of the recipe <paramref name="except"/> are left out; an empty one leaves none out.
    /// </summary>
    public async Task<int> CountLiveAsync(
        string issuer, string subject, DateTimeOffset now, (string TrustDomain, string Recipe) except = default, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            """
            SELECT count(*) FROM udaped.account_certificate_set s
            WHERE s.issuer = $1 AND s.subject = $2 AND NOT (s.trust_domain = $4 AND s.recipe = $5) AND EXISTS (
                SELECT 1 FROM udaped.account_certificate c WHERE c.set_id = s.id AND c.state = 'issued' AND c.not_after > $3)
            """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.Add(AccountCertificateStore.Time(now));
        command.Parameters.AddWithValue(except.TrustDomain ?? string.Empty);
        command.Parameters.AddWithValue(except.Recipe ?? string.Empty);

        return Convert.ToInt32(await command.ExecuteScalarAsync(token));
    }

    /// <summary>Records a set and its certificates together: all of it is written, or none.</summary>
    public async Task InsertAsync(
        string issuer, string subject, StoredCertificateSet set, IEnumerable<StoredAccountCertificate> certificates,
        CancellationToken token = default)
    {
        await using var batch = database.Source.CreateBatch();

        var insert = new NpgsqlBatchCommand(
            """
            INSERT INTO udaped.account_certificate_set (id, issuer, subject, name, trust_domain, recipe, run_id, complete, failed, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """);
        insert.Parameters.AddWithValue(set.Id);
        insert.Parameters.AddWithValue(issuer);
        insert.Parameters.AddWithValue(subject);
        insert.Parameters.AddWithValue(set.Name);
        insert.Parameters.AddWithValue(set.TrustDomain);
        insert.Parameters.AddWithValue(set.Recipe);
        insert.Parameters.AddWithValue(set.RunId);
        insert.Parameters.AddWithValue(set.Complete);
        insert.Parameters.Add(new NpgsqlParameter { Value = JsonSerializer.Serialize(set.Failed, Json), NpgsqlDbType = NpgsqlDbType.Jsonb });
        insert.Parameters.Add(AccountCertificateStore.Time(set.CreatedAt));
        batch.BatchCommands.Add(insert);

        foreach (var certificate in certificates)
        {
            batch.BatchCommands.Add(AccountCertificateStore.Insert(issuer, subject, certificate));
        }

        await batch.ExecuteNonQueryAsync(token);
    }

    /// <summary>
    /// Removes a set that holds no certificate any more. One that still holds any stays (and the database
    /// refuses): its certificates are deleted one at a time, each after its key.
    /// </summary>
    public async Task DeleteAsync(string issuer, string subject, Guid id, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            "DELETE FROM udaped.account_certificate_set WHERE issuer = $1 AND subject = $2 AND id = $3");
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.AddWithValue(id);

        await command.ExecuteNonQueryAsync(token);
    }

    private static StoredCertificateSet Read(NpgsqlDataReader reader) => new(
        reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetBoolean(5),
        JsonSerializer.Deserialize<List<CertificateSetFailure>>(reader.GetString(6), Json) ?? [], reader.GetFieldValue<DateTimeOffset>(7));
}
