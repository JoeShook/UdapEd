#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

// Adding to a set what its recipe makes and the set has no certificate of.
public sealed partial class CertificateSetService
{
    /// <summary>
    /// Has Sigyll make the entries of the recipe that the set has no certificate of, and keeps them in the set:
    /// the rest of the set is left as it is. Null when the person has no such set. Either every certificate
    /// Sigyll made is kept or none is: what was issued is revoked again and the keys destroyed.
    /// </summary>
    public async Task<MyCertificateSet?> AddNewAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        var turn = _addTurns[(uint)id.GetHashCode() % _addTurns.Length];
        await turn.WaitAsync(token);

        try
        {
            return await AddLackingAsync(owner, id, token);
        }
        finally
        {
            turn.Release();
        }
    }

    // Two requests for one set at once would both find the same entries lacking and both add them. A few locks
    // shared by every set are enough.
    private readonly SemaphoreSlim[] _addTurns = [.. Enumerable.Range(0, 16).Select(_ => new SemaphoreSlim(1, 1))];

    private async Task<MyCertificateSet?> AddLackingAsync(CertificateOwner owner, Guid id, CancellationToken token)
    {
        if (await sets.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } set)
        {
            return null;
        }

        var vault = vaults.For(AccountCertificateService.VaultPurpose);

        if (vault.Problem is { } problem)
        {
            throw new AccountCertificateException(problem);
        }

        var recipe = (set.Made is { } key ? await RecipeAsync(key, token) : null)
                     ?? throw new AccountCertificateException("The certificate service no longer offers this set's recipe to UdapEd, so nothing can be added to it.");
        var members = await MembersAsync(owner, id, token);
        var lacking = Lacking(
            recipe,
            members.Select(member => member.Set!.EntryId ?? EntryOf(recipe, null, member.Set.EntryLabel)?.Id),
            set.Failed.Select(failed => failed.Label)).ToList();

        if (lacking.Count == 0)
        {
            throw new AccountCertificateException("The recipe makes nothing that this set does not have.", invalid: true);
        }

        // A run takes the names the set was first made with.
        var names = set.Names is { Count: > 0 } asked
            ? asked
            : NamesCarried(members) ?? throw new AccountCertificateException(
                "The set has no certificate that is meant to work left, and those carry the names a new one is made from. Delete the set and make it again.");

        var runId = Guid.NewGuid();
        // For this one request: it opens the files Sigyll hands over, and is gone with them.
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        SigyllRecipeRun run;

        try
        {
            run = await sigyll.RunRecipeAsync(
                new SigyllRecipeRunRequest
                {
                    TrustDomainId = recipe.TrustDomainId,
                    RecipeId = recipe.RecipeId,
                    SubjectAltNames = [.. names.Select(name => new SigyllSubjectAltName(name.Type, name.Value))],
                    P12Password = password,
                    Requester = owner.Requester.Length > 256 ? owner.Requester[..256] : owner.Requester,
                    EntryIds = [.. lacking.Select(entry => entry.Id!)]
                },
                IdempotencyKey(runId), token);
        }
        catch (SigyllException ex)
        {
            throw new AccountCertificateException(await RefusedAsync(ex));
        }

        var now = _clock.GetUtcNow();
        var kept = new List<StoredAccountCertificate>();

        try
        {
            // Sigyll from before entry ids makes the whole recipe whatever is asked: only what was asked for is kept.
            if (run.Manifest.Certificates.Any(made => lacking.All(entry => entry.Id != made.Id)))
            {
                throw new AccountCertificateException("Sigyll made certificates that were not asked for.");
            }

            await StoreAsync(id, recipe, run, password, now, vault, kept);

            if (kept.Count == 0)
            {
                throw new AccountCertificateException("Sigyll answered without a single certificate.");
            }

            // The person waited for Sigyll; their giving up now must not leave keys and certificates behind.
            await certificates.InsertAsync(owner.Issuer, owner.Subject, kept, CancellationToken.None);
            current.Forget();
            logger.LogInformation(
                "Run {RunId} added {Kept} of {Asked} certificates to the set {SetRunId} ({Recipe} in {TrustDomain})",
                run.Manifest.RunId, kept.Count, lacking.Count, set.RunId, set.Recipe, set.TrustDomain);

            var shown = Shown(
                set, members.Concat(kept.Select(certificate => certificate with { Set = certificate.Set! with { SetName = set.Name, Recipe = set.Recipe } })), now);
            shown.NotAdded = [.. run.Manifest.Certificates.Where(made => !WasMade(made)).Select(NotMade)];

            foreach (var failed in shown.NotAdded)
            {
                logger.LogWarning("Run {RunId} did not make \"{Label}\": {Reason}", run.Manifest.RunId, failed.Label, failed.Error);
            }

            return shown;
        }
        catch (Exception ex)
        {
            throw await NotKeptAsync(ex, run.Manifest, vault, kept, "Sigyll made the certificates, and UdapEd could not keep them.");
        }
    }

    /// <summary>
    /// For a set made before its names were kept: the names of a certificate of it that is meant to work, which
    /// carries them as sent. One that was made to fail and mended since still has its changed names, which are
    /// the sent names with something added; so of several, the shortest are the ones that were sent.
    /// </summary>
    private static IReadOnlyList<CertificateName>? NamesCarried(IEnumerable<StoredAccountCertificate> members) => members
        .Where(member => member.Set!.ExpectedToWork)
        .Select(member => member.SubjectAltNames is { Count: > 0 } carried ? carried : [new CertificateName(CertificateSetNames.Uri, member.SubjectAltName)])
        .MinBy(names => names.Sum(name => name.Value.Length));

    /// <summary>
    /// The recipe's entry a certificate was made from: by the entry's id when the certificate has one, else by
    /// its label, which is how a certificate from before Sigyll gave ids is found. Null when the recipe no
    /// longer makes it.
    /// </summary>
    private static SigyllRecipeCertificate? EntryOf(SigyllRecipe recipe, string? entryId, string label) => entryId != null
        ? recipe.Certificates.FirstOrDefault(entry => entry.Id == entryId)
        : recipe.Certificates.FirstOrDefault(entry => entry.Label == label);

    /// <summary>
    /// The entries of a recipe that a set has no certificate of. Only entries with an id count: without one
    /// Sigyll cannot be asked for a single entry. One the set asked for and Sigyll did not make is not one of
    /// them: the set already says why.
    /// </summary>
    private static IEnumerable<SigyllRecipeCertificate> Lacking(SigyllRecipe recipe, IEnumerable<string?> held, IEnumerable<string> notMade)
    {
        var has = held.OfType<string>().ToHashSet(StringComparer.Ordinal);
        var failed = notMade.ToHashSet(StringComparer.Ordinal);

        return recipe.Certificates.Where(entry => entry.Id != null && !has.Contains(entry.Id) && !failed.Contains(entry.Label));
    }
}
