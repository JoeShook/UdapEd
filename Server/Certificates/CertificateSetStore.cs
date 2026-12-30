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
/// <param name="TrustDomain">What the trust domain was called when the set was made, for people to read.</param>
/// <param name="Recipe">What the recipe was called when the set was made, for people to read.</param>
/// <param name="Failed">The certificates the recipe names that were not made.</param>
public sealed record StoredCertificateSet(
    Guid Id, string Name, string TrustDomain, string Recipe, string RunId, bool Complete,
    IReadOnlyList<CertificateSetFailure> Failed, DateTimeOffset CreatedAt)
{
    /// <summary>
    /// The recipe the set was made from, by the certificate service's ids: what a set is matched to its recipe
    /// by. Null for a set from before the certificate service gave ids whose recipe is not granted any more.
    /// </summary>
    public RecipeKey? Made { get; init; }

    /// <summary>The names the set was asked for with. Null for a set made before they were kept.</summary>
    public IReadOnlyList<CertificateName>? Names { get; init; }
}

/// <summary>A recipe by the certificate service's ids, which stay the same when it or its trust domain is renamed.</summary>
public readonly record struct RecipeKey(string TrustDomainId, string RecipeId);

/// <summary>
/// The sets of certificates people asked for, keyed like their certificates: by who issued the sign-in and the
/// subject it named. Every read and change names the person.
/// </summary>
public sealed class CertificateSetStore(UdapEdDataSource database)
{
    private const string Columns = "id, name, trust_domain, recipe, run_id, complete, failed, created_at, trust_domain_id, recipe_id, subject_alt_names";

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
        string issuer, string subject, DateTimeOffset now, RecipeKey? except = null, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            """
            SELECT count(*) FROM udaped.account_certificate_set s
            WHERE s.issuer = $1 AND s.subject = $2
              AND (s.trust_domain_id IS DISTINCT FROM $4 OR s.recipe_id IS DISTINCT FROM $5) AND EXISTS (
                SELECT 1 FROM udaped.account_certificate c WHERE c.set_id = s.id AND c.state = 'issued' AND c.not_after > $3)
            """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);
        command.Parameters.Add(AccountCertificateStore.Time(now));
        command.Parameters.AddWithValue(except?.TrustDomainId ?? string.Empty);
        command.Parameters.AddWithValue(except?.RecipeId ?? string.Empty);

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
            INSERT INTO udaped.account_certificate_set
                (id, issuer, subject, name, trust_domain, recipe, run_id, complete, failed, created_at, trust_domain_id, recipe_id, subject_alt_names)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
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
        insert.Parameters.AddWithValue((object?)set.Made?.TrustDomainId ?? DBNull.Value);
        insert.Parameters.AddWithValue((object?)set.Made?.RecipeId ?? DBNull.Value);
        insert.Parameters.Add(new NpgsqlParameter
        {
            Value = set.Names == null ? DBNull.Value : JsonSerializer.Serialize(set.Names, Json), NpgsqlDbType = NpgsqlDbType.Jsonb
        });
        batch.BatchCommands.Add(insert);

        foreach (var certificate in certificates)
        {
            batch.BatchCommands.Add(AccountCertificateStore.Insert(issuer, subject, certificate));
        }

        await batch.ExecuteNonQueryAsync(token);
    }

    /// <summary>
    /// Gives the sets made before the certificate service had ids the ids of their recipes, found by the names
    /// the sets were kept under. Everyone's sets, as the recipes are the same for all. A set that has ids keeps them.
    /// </summary>
    public async Task AdoptIdsAsync(IReadOnlyCollection<(string TrustDomain, string Recipe, RecipeKey Key)> recipes, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            """
            UPDATE udaped.account_certificate_set s
            SET trust_domain_id = r.trust_domain_id, recipe_id = r.recipe_id
            FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS r(trust_domain, recipe, trust_domain_id, recipe_id)
            WHERE s.recipe_id IS NULL AND s.trust_domain = r.trust_domain AND s.recipe = r.recipe
            """);
        command.Parameters.AddWithValue(recipes.Select(recipe => recipe.TrustDomain).ToArray());
        command.Parameters.AddWithValue(recipes.Select(recipe => recipe.Recipe).ToArray());
        command.Parameters.AddWithValue(recipes.Select(recipe => recipe.Key.TrustDomainId).ToArray());
        command.Parameters.AddWithValue(recipes.Select(recipe => recipe.Key.RecipeId).ToArray());

        await command.ExecuteNonQueryAsync(token);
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
        JsonSerializer.Deserialize<List<CertificateSetFailure>>(reader.GetString(6), Json) ?? [], reader.GetFieldValue<DateTimeOffset>(7))
    {
        Made = AccountCertificateStore.Text(reader, 8) is { } trustDomainId && AccountCertificateStore.Text(reader, 9) is { } recipeId
            ? new RecipeKey(trustDomainId, recipeId)
            : null,
        Names = AccountCertificateStore.Text(reader, 10) is { } names ? JsonSerializer.Deserialize<List<CertificateName>>(names, Json) : null
    };
}
