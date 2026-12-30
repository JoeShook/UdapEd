#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using UdapEd.Server.Admin;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>What deleting a set took away, so that a session signing with one of them can be told to stop.</summary>
public sealed record DeletedCertificateSet(IReadOnlyList<Guid> Certificates);

/// <summary>
/// A signed-in person's sets of certificates: several certificates made in one go from one of Sigyll's
/// recipes, some of them wrong on purpose, to use in place of the test certificates packaged with UdapEd.
/// Sigyll makes the keys here and hands each certificate over once, as a PKCS #12 under a password UdapEd
/// makes for that one request. Every file is opened at once and its key put in the key vault, exactly where
/// the key of a certificate asked for on its own is; from then on a certificate of a set is used, downloaded,
/// revoked and deleted through <see cref="AccountCertificateService"/> like any other. Neither the files nor
/// their password are kept.
/// </summary>
public sealed partial class CertificateSetService(
    CertificateSetStore sets, AccountCertificateStore certificates, AccountCertificateService single, ISigyllRecipes sigyll, CurrentRecipes current,
    PrivateKeyVaults vaults, CertificateExporter exporter, IOptions<AccountCertificateOptions> options,
    ILogger<CertificateSetService> logger, TimeProvider? clock = null)
{
    /// <summary>Sigyll's problem codes that get a sentence of their own here.</summary>
    public static class Problems
    {
        public const string RecipeFailed = "recipe-failed";
        public const string NotGranted = "not-granted";
        public const string RecipeNotOffered = "recipe-not-offered";
        public const string RecipeRefused = "recipe-refused";
        public const string ServerMadeKeyNotAllowed = "server-made-key-not-allowed";
        public const string NameNotAllowed = "name-not-allowed";
        public const string RequestInProgress = "request-in-progress";
        public const string P12NotRetained = "p12-not-retained";
        public const string CaUnavailable = "ca-unavailable";
        public const string NotRevocable = "not-revocable";
        public const string NotFound = "not-found";
        public const string EntryGone = "entry-gone";
        public const string KeyNotAllowed = "key-not-allowed";
    }

    private const string RevocationReason = "cessationOfOperation";
    private const string NotOffered = "That kind of set is not offered here. Choose one from the list.";

    private static readonly JsonSerializerOptions Readable = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>How long the recipes read for <see cref="MarkChangedAsync"/> are kept.</summary>
    public static readonly TimeSpan RecipesKeptFor = CurrentRecipes.KeptFor;

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    private AccountCertificateOptions Options => options.Value;

    /// <summary>
    /// The kinds of set the person can ask for: the recipes Sigyll granted this UdapEd. When Sigyll cannot be
    /// asked, the offer says why and holds none; it does not throw.
    /// </summary>
    public async Task<CertificateSetOffer> OfferAsync(CancellationToken token = default)
    {
        var offer = new CertificateSetOffer { Available = true, MaxSetsPerAccount = Options.MaxSetsPerAccount };

        if (vaults.For(AccountCertificateService.VaultPurpose).Problem is { } problem)
        {
            offer.Problem = problem;
            return offer;
        }

        try
        {
            // The ready-made recipe is not one to ask for: everyone has that set made for them.
            offer.Kinds = [.. (await sigyll.GetRecipesAsync(token)).Where(recipe => !IsReadyMade(KeyOf(recipe))).Select(Kind)];
            offer.Connected = true;
        }
        catch (SigyllException ex)
        {
            offer.Problem = AccountCertificateService.Explain(ex, "reading which sets UdapEd may ask for");
        }

        return offer;
    }

    /// <summary>The person's sets, newest first, each with its certificates: the ones meant to work first.</summary>
    public async Task<List<MyCertificateSet>> ListAsync(CertificateOwner owner, CancellationToken token = default)
    {
        var now = _clock.GetUtcNow();
        var members = (await certificates.ListAsync(owner.Issuer, owner.Subject, token))
            .Where(certificate => certificate.Set != null)
            .ToLookup(certificate => certificate.Set!.SetId);
        var mine = await sets.ListAsync(owner.Issuer, owner.Subject, token);

        // Only a set without ids is a reason to ask Sigyll here.
        if (mine.Any(set => set.Made == null) && await AdoptIdsAsync(token))
        {
            mine = await sets.ListAsync(owner.Issuer, owner.Subject, token);
        }

        return [.. mine.Select(set => Shown(set, members[set.Id], now))];
    }

    /// <summary>
    /// Marks the certificates whose recipe has changed since they were made as worth renewing
    /// (<see cref="MyCertificate.Renewals.Changed"/>): Sigyll gives every entry of a recipe a fingerprint, and a
    /// certificate remembers the one it was made from. A certificate that is worth renewing for another reason
    /// keeps that reason. When Sigyll cannot be asked, or does not say, nothing is marked.
    /// </summary>
    /// <remarks>
    /// The same reading says what the recipe makes that a set has no certificate of
    /// (<see cref="MyCertificateSet.NewEntries"/>). A certificate is matched to its entry by the entry's id; one
    /// made before Sigyll gave ids is matched by label, and keeps the id from then on.
    /// </remarks>
    public async Task MarkChangedAsync(IEnumerable<MyCertificateSet> mine, CancellationToken token = default)
    {
        var sets = mine.Where(set => set.Certificates.Count > 0).ToList();

        if (sets.Count == 0 || await current.GetAsync(token) is not { } recipes)
        {
            return;
        }

        var adopted = new List<(Guid Id, string EntryId)>();

        foreach (var set in sets)
        {
            if (recipes.FirstOrDefault(recipe => recipe.TrustDomainId == set.TrustDomainId && recipe.RecipeId == set.RecipeId) is not { } recipe)
            {
                continue;
            }

            foreach (var certificate in set.Certificates)
            {
                if (EntryOf(recipe, certificate.EntryId, certificate.Label) is not { } entry)
                {
                    continue;
                }

                if (certificate.EntryId == null && entry.Id != null)
                {
                    certificate.EntryId = entry.Id;
                    adopted.Add((certificate.Id, entry.Id));
                }

                if (certificate is { EntryFingerprint: not null, Renewal: null } && entry.Fingerprint is { } now && now != certificate.EntryFingerprint)
                {
                    certificate.Renewal = MyCertificate.Renewals.Changed;
                    certificate.RenewalChanges = Differences(certificate, entry);
                }
            }

            set.NewEntries = [.. Lacking(recipe, set.Certificates.Select(certificate => certificate.EntryId), set.Failed.Select(failed => failed.Label)).Select(Entry)];
        }

        if (adopted.Count > 0)
        {
            await certificates.AdoptEntryIdsAsync(adopted, token);
        }
    }

    /// <summary>
    /// What a certificate made from the recipe's entry now would have that the one held does not, in words for
    /// the person. Empty when the entry still names what the certificate was made from: the fingerprint then
    /// moved for something Sigyll does not spell out, such as an edit inside the profile.
    /// </summary>
    private static List<string> Differences(MyCertificate held, SigyllRecipeCertificate entry)
    {
        var differences = new List<string>();

        Compare("profile", held.Profile, entry.Profile);
        Compare("key", held.KeyAlgorithm, entry.KeyAlgorithm);

        // A certificate made to fail has the dates its fault gives it, not the entry's length.
        if (held.ExpectedToWork && entry is { ExpectedToWork: true, ValidityDays: > 0 }
            && (int)Math.Round((held.NotAfter - held.NotBefore).TotalDays) is var days && days != entry.ValidityDays)
        {
            differences.Add($"valid for {entry.ValidityDays} days (yours: {days})");
        }

        Compare("fault", held.FaultCode ?? "none", entry.Fault?.Code ?? "none");

        return differences;

        void Compare(string what, string yours, string? now)
        {
            if (!string.IsNullOrWhiteSpace(now) && !string.Equals(yours, now, StringComparison.OrdinalIgnoreCase))
            {
                differences.Add($"{what} {now} (yours: {yours})");
            }
        }
    }

    /// <summary>
    /// Asks Sigyll for a set and keeps what comes back. The names are checked against the recipe before
    /// anything is sent. Once Sigyll has answered, either everything it made is kept (keys in the vault first,
    /// then the records, all at once) or none of it is: what was issued is revoked again and the keys destroyed.
    /// </summary>
    /// <remarks>
    /// With <see cref="CertificateSetRequest.ShowMechanics"/> the answer, or the refusal, says what was sent to
    /// Sigyll and what came back. The password and the files are not part of that.
    /// </remarks>
    public async Task<MyCertificateSet> RunAsync(CertificateOwner owner, CertificateSetRequest request, CancellationToken token = default)
    {
        if (!request.ShowMechanics)
        {
            return await RunAsync(owner, request, null, token);
        }

        var mechanics = new CertificateMechanics();
        using var recording = sigyll.Record(mechanics.Exchanges);

        try
        {
            var made = await RunAsync(owner, request, mechanics, token);
            made.Mechanics = mechanics;

            return made;
        }
        catch (AccountCertificateException refused)
        {
            refused.Mechanics = mechanics.IsEmpty ? null : mechanics;
            throw;
        }
    }

    /// <param name="recipe">The recipe when the caller has read it already; otherwise it is read from Sigyll now.</param>
    /// <param name="counted">False for a set that does not count towards how many a person may have.</param>
    private async Task<MyCertificateSet> RunAsync(
        CertificateOwner owner, CertificateSetRequest request, CertificateMechanics? mechanics, CancellationToken token,
        SigyllRecipe? recipe = null, bool counted = true)
    {
        var name = (request.Name ?? string.Empty).Trim();

        if (name.Length is 0 or > CertificateSetRequest.MaxNameLength || name.Any(char.IsControl))
        {
            throw new AccountCertificateException(
                $"Give the set a name of at most {CertificateSetRequest.MaxNameLength} characters.", invalid: true);
        }

        if (vaults.For(AccountCertificateService.VaultPurpose).Problem is { } problem)
        {
            throw new AccountCertificateException(problem);
        }

        var now = _clock.GetUtcNow();

        if (counted && await sets.CountLiveAsync(owner.Issuer, owner.Subject, now, ReadyMadeRecipe, token) >= Options.MaxSetsPerAccount)
        {
            throw new AccountCertificateException(
                $"You already have {Options.MaxSetsPerAccount} sets with certificates that are issued and not expired, which is the most one account may have. Delete a set you no longer use, then ask again.");
        }

        if (recipe == null && IsReadyMade(KeyOf(request)))
        {
            throw new AccountCertificateException(NotOffered, invalid: true);
        }

        recipe ??= await RecipeAsync(request, token);
        var names = (request.SubjectAltNames ?? [])
            .Select(given => new CertificateName((given.Type ?? string.Empty).Trim().ToLowerInvariant(), (given.Value ?? string.Empty).Trim()))
            .ToList();

        // The page checks the same rules; this is the check that counts, and it comes before Sigyll is asked.
        if (CertificateSetNames.Problem(Kind(recipe), names) is { } wrong)
        {
            throw new AccountCertificateException(wrong, invalid: true);
        }

        var id = Guid.NewGuid();
        // For this one request: it opens the files Sigyll hands over, and is gone with them.
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));

        var run = new SigyllRecipeRunRequest
        {
            TrustDomainId = recipe.TrustDomainId,
            RecipeId = recipe.RecipeId,
            SubjectAltNames = [.. names.Select(given => new SigyllSubjectAltName(given.Type, given.Value))],
            P12Password = password,
            Requester = owner.Requester.Length > 256 ? owner.Requester[..256] : owner.Requester
        };

        if (mechanics != null)
        {
            mechanics.Key = KeysShown;
        }

        SigyllRecipeRun made;

        try
        {
            // The id is new for every request, so a repeat of this very call never makes a second set.
            made = await sigyll.RunRecipeAsync(run, IdempotencyKey(id), token);
        }
        catch (SigyllException ex)
        {
            throw new AccountCertificateException(await RefusedAsync(ex));
        }

        return await KeepAsync(owner, id, name, recipe, made, password, now, names);
    }

    /// <summary>
    /// The person's set as one zip: every certificate with its key as a PKCS #12 under the password they chose,
    /// and a note and a manifest that say what each file is, whether it should work and why not. Null when they
    /// have no such set. The keys are read from the vault for this one call.
    /// </summary>
    public async Task<ExportedFile?> DownloadAsync(CertificateOwner owner, Guid id, string? password, CancellationToken token = default)
    {
        if (await sets.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } set)
        {
            return null;
        }

        if (password is not { Length: >= MyCertificateDownload.MinPasswordLength and <= MyCertificateDownload.MaxPasswordLength })
        {
            throw new AccountCertificateException(
                $"Choose a password of {MyCertificateDownload.MinPasswordLength} to {MyCertificateDownload.MaxPasswordLength} characters for the files.", invalid: true);
        }

        var now = _clock.GetUtcNow();
        var members = await MembersAsync(owner, id, token);
        var shown = Shown(set, members, now);
        var stored = members.ToDictionary(member => member.Id);
        var files = new List<(string Name, byte[] Content)>();
        var listed = new List<object>();
        var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var certificate in shown.Certificates)
        {
            var member = stored[certificate.Id];
            var fileName = CertificateExporter.FileName(certificate.Label, CertificateExporter.Pkcs12Extension);

            for (var again = 2; !taken.Add(fileName); again++)
            {
                fileName = CertificateExporter.FileName($"{certificate.Label}-{again}", CertificateExporter.Pkcs12Extension);
            }

            files.Add((fileName, exporter.Pkcs12(member.CertificatePem, member.ChainPem, await single.KeyAsync(member, token), password)));
            listed.Add(new
            {
                file = fileName,
                label = certificate.Label,
                profile = certificate.Profile,
                keyAlgorithm = certificate.KeyAlgorithm,
                subjectAltNames = certificate.SubjectAltNames,
                expectedToWork = certificate.ExpectedToWork,
                fault = certificate.FaultCode == null ? null : new { code = certificate.FaultCode, description = certificate.FaultDescription },
                state = certificate.State,
                warning = certificate.Warning,
                serialNumber = certificate.SerialNumber,
                thumbprint = certificate.Thumbprint,
                notBefore = certificate.NotBefore,
                notAfter = certificate.NotAfter,
                revokedAt = certificate.RevokedAt
            });
        }

        var manifest = new
        {
            name = set.Name,
            trustDomain = set.TrustDomain,
            recipe = set.Recipe,
            runId = set.RunId,
            complete = set.Complete,
            createdAt = set.CreatedAt,
            downloadedAt = now,
            certificates = listed,
            notMade = set.Failed
        };

        files.Add(("README.txt", Encoding.UTF8.GetBytes(ReadMe(shown, files.Select(file => file.Name).ToList()))));
        files.Add(("manifest.json", JsonSerializer.SerializeToUtf8Bytes(manifest, Readable)));
        logger.LogInformation("Set {RunId} was downloaded with its keys by its owner", set.RunId);

        return CertificateExporter.Zip(set.Name, files);
    }

    /// <summary>
    /// Removes a set for good: every certificate of it that is still good is revoked at Sigyll, then each key is
    /// destroyed and its record deleted, and last the set. Null when the person has no such set. When Sigyll or
    /// the vault refuses part-way, what was done stays done and is recorded, and asking again carries on.
    /// </summary>
    public async Task<DeletedCertificateSet?> DeleteAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        if (await sets.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } set)
        {
            return null;
        }

        var members = await MembersAsync(owner, id, token);
        var now = _clock.GetUtcNow();

        foreach (var member in members.Where(member => member.TrustedAt(now)))
        {
            try
            {
                await sigyll.RevokeCertificateAsync(member.SerialNumber, null, token);
            }
            catch (SigyllException ex)
            {
                throw new AccountCertificateException(AccountCertificateService.Explain(ex, $"revoking the certificate \"{member.Label}\" of the set"));
            }

            await certificates.RevokeAsync(owner.Issuer, owner.Subject, member.Id, now, token);
        }

        var deleted = new List<Guid>(members.Count);

        foreach (var member in members)
        {
            await single.DestroyKeyAsync(member, token);
            await certificates.DeleteAsync(owner.Issuer, owner.Subject, member.Id, token);
            deleted.Add(member.Id);
        }

        // Deleting its last certificate already took the set along; this is for a set that never held one.
        await sets.DeleteAsync(owner.Issuer, owner.Subject, id, token);
        logger.LogInformation("Set {RunId} with {Count} certificates was deleted by its owner", set.RunId, deleted.Count);

        return new DeletedCertificateSet(deleted);
    }

    /// <summary>Printable, without spaces, and short enough for Sigyll's Idempotency-Key header.</summary>
    public static string IdempotencyKey(Guid setId) => "udaped-certificate-set-" + setId.ToString("N");

    private async Task<List<StoredAccountCertificate>> MembersAsync(CertificateOwner owner, Guid setId, CancellationToken token) =>
        [.. (await certificates.ListAsync(owner.Issuer, owner.Subject, token)).Where(certificate => certificate.Set?.SetId == setId)];

    /// <summary>The granted recipe the person chose, read from Sigyll now: what was granted may have changed since the page loaded.</summary>
    private async Task<SigyllRecipe> RecipeAsync(CertificateSetRequest request, CancellationToken token) =>
        await RecipeAsync(KeyOf(request), token) ?? throw new AccountCertificateException(NotOffered, invalid: true);

    /// <summary>The granted recipe with these ids as Sigyll has it now; null when UdapEd is not granted one.</summary>
    private async Task<SigyllRecipe?> RecipeAsync(RecipeKey key, CancellationToken token)
    {
        try
        {
            return (await sigyll.GetRecipesAsync(token)).FirstOrDefault(recipe => KeyOf(recipe) == key);
        }
        catch (SigyllException ex)
        {
            throw new AccountCertificateException(AccountCertificateService.Explain(ex, "reading which sets UdapEd may ask for"));
        }
    }

    /// <summary>
    /// Keeps what a run made. The manifest is what counts: a certificate it calls revoked is recorded as revoked
    /// and not revoked again, one it calls failed is listed with Sigyll's reason, and the rest are opened, their
    /// keys stored and their records written. Whatever goes wrong from here on, nothing is left half kept.
    /// </summary>
    private async Task<MyCertificateSet> KeepAsync(
        CertificateOwner owner, Guid id, string name, SigyllRecipe recipe, SigyllRecipeRun run, string password, DateTimeOffset now,
        IReadOnlyList<CertificateName> names)
    {
        var manifest = run.Manifest;
        var vault = vaults.For(AccountCertificateService.VaultPurpose);
        var kept = new List<StoredAccountCertificate>();

        try
        {
            await StoreAsync(id, recipe, run, password, now, vault, kept);

            if (kept.Count == 0)
            {
                throw new AccountCertificateException("Sigyll answered without a single certificate, so there is no set to keep.");
            }

            var set = new StoredCertificateSet(
                id, name, manifest.TrustDomain ?? recipe.TrustDomain, manifest.Recipe ?? recipe.Recipe, manifest.RunId, manifest.Complete,
                [.. manifest.Certificates.Where(made => !WasMade(made)).Select(NotMade)], now)
            {
                Made = KeyOf(recipe),
                Names = names
            };

            // The person waited for Sigyll; their giving up now must not leave keys and certificates behind.
            await sets.InsertAsync(owner.Issuer, owner.Subject, set, kept, CancellationToken.None);
            // Made from the recipe as it is now, which may be newer than the one last read.
            current.Forget();
            logger.LogInformation(
                "Set {RunId} ({Recipe} in {TrustDomain}) was made for an account: {Kept} certificates kept, {Failed} not made, complete {Complete}",
                set.RunId, set.Recipe, set.TrustDomain, kept.Count, set.Failed.Count, set.Complete);

            return Shown(set, kept.Select(certificate => certificate with { Set = certificate.Set! with { SetName = name, Recipe = set.Recipe } }), now);
        }
        catch (Exception ex)
        {
            throw await NotKeptAsync(ex, manifest, vault, kept, "Sigyll made the set, and UdapEd could not keep it.");
        }
    }

    /// <summary>
    /// Opens every certificate a run made and puts its key in the vault, adding each to <paramref name="kept"/>
    /// as it goes, so that what was stored is known when a later one fails.
    /// </summary>
    private async Task StoreAsync(
        Guid setId, SigyllRecipe recipe, SigyllRecipeRun run, string password, DateTimeOffset now, IPrivateKeyVault vault,
        List<StoredAccountCertificate> kept)
    {
        foreach (var made in run.Manifest.Certificates.Where(WasMade))
        {
            var opened = Open(made, run.Files, password);
            // The vault first: a record never points at a key that is not there.
            var reference = await vault.StoreAsync(opened.PrivateKeyPem, CancellationToken.None);
            kept.Add(Recorded(setId, made, recipe, opened, reference, now));
        }
    }

    /// <summary>
    /// What a run made cannot be kept: the keys already stored are destroyed and what Sigyll issued is revoked.
    /// Returns what the person is told, starting with <paramref name="what"/>.
    /// </summary>
    private async Task<AccountCertificateException> NotKeptAsync(
        Exception ex, SigyllRecipeManifest manifest, IPrivateKeyVault vault, List<StoredAccountCertificate> kept, string what)
    {
        // The reason names a step, a file or what the database said; never a key or the password.
        logger.LogError("Run {RunId} was made by Sigyll and could not be kept: {Kind}: {Reason}", manifest.RunId, ex.GetType().Name, ex.Message);

        var why = ex is AccountCertificateException told ? told.Message : "UdapEd could not store its keys or record it.";
        var undone = await UndoAsync(
            vault, kept.Select(certificate => certificate.VaultReference),
            manifest.Certificates.Where(made => made.Status == SigyllRecipeIssued.Issued).Select(made => made.SerialNumber).OfType<string>());

        return new AccountCertificateException($"{what} {why} {undone}");
    }

    /// <summary>
    /// Takes back a set that cannot be kept: destroys the keys already stored and revokes what Sigyll issued.
    /// Returns what the person is told about it. It never throws: it runs when something already went wrong.
    /// </summary>
    private async Task<string> UndoAsync(IPrivateKeyVault? vault, IEnumerable<string> references, IEnumerable<string> serialNumbers)
    {
        foreach (var reference in references)
        {
            try
            {
                try
                {
                    await vault!.DestroyAsync(reference, CancellationToken.None);
                }
                catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException)
                {
                    await vault!.DisableAsync(reference, CancellationToken.None);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException)
            {
                logger.LogError("A key of a set that was not kept could be neither destroyed nor disabled in the key vault: {Reason}", ex.Message);
            }
        }

        var left = new List<string>();

        foreach (var serialNumber in serialNumbers.Where(serialNumber => !string.IsNullOrWhiteSpace(serialNumber)))
        {
            try
            {
                await sigyll.RevokeCertificateAsync(serialNumber, RevocationReason, CancellationToken.None);
            }
            catch (SigyllException ex) when (ex.Error == Problems.NotRevocable)
            {
                // From an authority nobody trusts: there is nothing to take back.
            }
            catch (Exception ex) when (ex is SigyllException or HttpRequestException)
            {
                left.Add(serialNumber);
                logger.LogError("Certificate {Serial} of a set that was not kept could not be revoked at Sigyll: {Reason}", serialNumber, ex.Message);
            }
        }

        return left.Count == 0
            ? "Every certificate of it was revoked again and no key was kept, so nothing is left over. You can ask again."
            : $"Not every certificate of it could be revoked again: {string.Join(", ", left)} may still be trusted, and nobody holds a key for them. Tell whoever runs this UdapEd.";
    }

    /// <summary>
    /// What the person is told when Sigyll did not hand over a set. A refusal that leaves certificates behind
    /// says so: one whose files are gone has them revoked here, and one where Sigyll itself cannot say what was
    /// made is told as exactly that.
    /// </summary>
    private async Task<string> RefusedAsync(SigyllException refused)
    {
        var said = $"Sigyll said: {refused.Message}";

        switch (refused.Error)
        {
            case Problems.P12NotRetained:
                var undone = await UndoAsync(null, [], refused.SerialNumbers);
                return $"Sigyll had already made this set, and it hands the files with the keys over only once, so they are gone. {undone}";

            case Problems.CaUnavailable:
                return $"Sigyll lost its certificate authority part-way and could not say what was made: there may be certificates of this set that neither Sigyll nor UdapEd has a record of. Tell whoever runs this UdapEd before asking again. {said}";

            case SigyllClient.UnreadableAnswer:
                return $"Sigyll answered, but not with a set UdapEd could read, so UdapEd does not know what was made and kept none of it. Tell whoever runs this UdapEd before asking again. {refused.Message}";

            case Problems.RecipeFailed:
                return $"Sigyll could not make any certificate of the set, so there is nothing to keep. {said}";

            case Problems.NotGranted or Problems.RecipeNotOffered:
                return $"This kind of set is not offered to UdapEd any more. {said}";

            case Problems.RecipeRefused:
                return $"The certificate authority behind Sigyll refused the set. It said: {refused.Message}";

            case Problems.ServerMadeKeyNotAllowed:
                return $"Sigyll does not let UdapEd have keys made for it, and a set needs that. Whoever runs Sigyll can allow it. {said}";

            case Problems.NameNotAllowed:
                return $"Sigyll does not take one of the names. {said}";

            case Problems.RequestInProgress:
                return $"Sigyll is still working on this very request. Look at your sets again in a moment before asking once more. {said}";
        }

        var explained = AccountCertificateService.Explain(refused, "making the set");

        // No answer to the request itself: it may have arrived all the same.
        return refused is { Status: null, Step: SigyllSteps.Api }
            ? $"{explained} UdapEd does not know whether Sigyll made anything; tell whoever runs this UdapEd if the set does not appear."
            : explained;
    }

    private static bool WasMade(SigyllRecipeIssued made) => made.Status is SigyllRecipeIssued.Issued or SigyllRecipeIssued.Revoked;

    private static CertificateSetFailure NotMade(SigyllRecipeIssued made) => new()
    {
        Label = made.Label,
        Description = made.Description,
        Error = made.Error ?? (made.Status == SigyllRecipeIssued.Failed ? "Sigyll gave no reason." : $"Sigyll called it \"{made.Status}\", which UdapEd does not know.")
    };

    /// <summary>Opens a certificate's file with the password of the run. A certificate the manifest names without a file is refused.</summary>
    private static OpenedCertificate Open(SigyllRecipeIssued made, IReadOnlyDictionary<string, byte[]> files, string password) =>
        made.FileName is { } fileName && files.TryGetValue(fileName, out var pkcs12)
            ? OpenedCertificate.Open(made.Label, pkcs12, password, made.Certificate, made.Chain, made.SerialNumber)
            : throw new AccountCertificateException($"Its answer names the certificate \"{made.Label}\" and holds no file for it.");

    private static StoredAccountCertificate Recorded(
        Guid setId, SigyllRecipeIssued made, SigyllRecipe recipe, OpenedCertificate opened, string reference, DateTimeOffset now)
    {
        var names = made.SubjectAltNames.Select(name => new CertificateName(name.Type, name.Value)).ToList();
        var revoked = made.Status == SigyllRecipeIssued.Revoked;

        return new StoredAccountCertificate(
            Guid.NewGuid(), made.Label, recipe.TrustDomain, made.Profile ?? string.Empty, names.FirstOrDefault()?.Value ?? string.Empty,
            opened.SerialNumber, opened.Thumbprint, made.KeyAlgorithm ?? string.Empty, opened.NotBefore, opened.NotAfter,
            opened.CertificatePem, opened.ChainPem, reference, revoked ? MyCertificate.Revoked : MyCertificate.Issued, now,
            revoked ? made.RevokedAt ?? now : null)
        {
            SubjectAltNames = names,
            Set = new SetMembership(setId, made.Label, made.ExpectedToWork, made.Fault?.Code, made.Fault?.Description, made.Warning)
            {
                Fingerprint = made.Fingerprint,
                EntryId = made.Id
            }
        };
    }

    private MyCertificateSet Shown(StoredCertificateSet set, IEnumerable<StoredAccountCertificate> members, DateTimeOffset now) => new()
    {
        Id = set.Id,
        Name = set.Name,
        TrustDomain = set.TrustDomain,
        Recipe = set.Recipe,
        RunId = set.RunId,
        TrustDomainId = set.Made?.TrustDomainId,
        RecipeId = set.Made?.RecipeId,
        ReadyMade = IsReadyMade(set.Made),
        Complete = set.Complete,
        CreatedAt = set.CreatedAt,
        Failed = [.. set.Failed],
        Certificates =
        [
            .. members.Select(member => AccountCertificateService.Shown(member, now, single.RenewalNotice))
                .OrderBy(certificate => certificate.ExpectedToWork ? 0 : 1)
                .ThenBy(certificate => certificate.Label, StringComparer.OrdinalIgnoreCase)
        ]
    };

    /// <summary>
    /// Sets made before the certificate service gave ids are matched to their recipes by the names they were
    /// kept under, once: from then on a set is found by ids alone.
    /// </summary>
    /// <returns>True when it was done now.</returns>
    private async Task<bool> AdoptIdsAsync(CancellationToken token)
    {
        if (_idsAdopted || await current.GetAsync(token) is not { } granted)
        {
            return false;
        }

        // A Sigyll from before ids lists its recipes without them; the sets wait for one that has them.
        var recipes = granted.Where(recipe => recipe is { TrustDomainId.Length: > 0, RecipeId.Length: > 0 }).ToList();

        if (recipes.Count == 0)
        {
            return false;
        }

        await sets.AdoptIdsAsync([.. recipes.Select(recipe => (recipe.TrustDomain, recipe.Recipe, KeyOf(recipe)))], token);
        _idsAdopted = true;

        return true;
    }

    private volatile bool _idsAdopted;

    private static RecipeKey KeyOf(SigyllRecipe recipe) => new(recipe.TrustDomainId, recipe.RecipeId);

    private static RecipeKey KeyOf(CertificateSetRequest request) => new(request.TrustDomainId, request.RecipeId);

    private static CertificateSetKind Kind(SigyllRecipe recipe) => new()
    {
        TrustDomainId = recipe.TrustDomainId,
        TrustDomain = recipe.TrustDomain,
        RecipeId = recipe.RecipeId,
        Recipe = recipe.Recipe,
        Description = recipe.Description,
        UriPrefixes = [.. recipe.UriPrefixes],
        MinNames = recipe.Inputs.SubjectAltNames.Min,
        MaxNames = recipe.Inputs.SubjectAltNames.Max,
        NameTypes = [.. recipe.Inputs.SubjectAltNames.Types],
        RequiredNameTypes = [.. recipe.Inputs.SubjectAltNames.RequiredTypes],
        Entries = [.. recipe.Certificates.Select(Entry)]
    };

    private static CertificateSetEntry Entry(SigyllRecipeCertificate certificate) => new()
    {
        Label = certificate.Label,
        Description = certificate.Description,
        Profile = certificate.Profile ?? string.Empty,
        KeyAlgorithm = certificate.KeyAlgorithm ?? string.Empty,
        ValidityDays = certificate.ValidityDays,
        NameTypes = [.. certificate.SanTypes],
        ExpectedToWork = certificate.ExpectedToWork,
        FaultCode = certificate.Fault?.Code,
        FaultDescription = certificate.Fault?.Description,
        NamePatterns = certificate.NamePatterns is { } patterns
            ? new CertificateSetNamePatterns { Uri = patterns.Uri, Dns = patterns.Dns, Email = patterns.Email }
            : null
    };

    /// <summary>What a person is told about the keys of a set. No key is part of it.</summary>
    private static List<SigyllField> KeysShown =>
    [
        new() { Name = "Made by", Value = "Sigyll, one key pair for each certificate of the set" },
        new() { Name = "Handed over", Value = "Once, each certificate with its key as a PKCS #12 file in the zip Sigyll answers with, under a password UdapEd made for this one request. Sigyll keeps neither the keys nor the files." },
        new() { Name = "Password", Value = "Random, used to open the files as they arrive, then gone. It is not shown here and not stored." },
        new() { Name = "Private keys", Value = "Moved into UdapEd's key vault at once, where the key of a certificate you ask for on its own is too. You can download each with its certificate, under a password you choose." }
    ];

    private static string ReadMe(MyCertificateSet set, IReadOnlyList<string> fileNames)
    {
        var text = new StringBuilder();
        text.AppendLine($"Certificate set \"{set.Name}\"");
        text.AppendLine($"Made {set.CreatedAt:yyyy-MM-dd HH:mm} UTC by Sigyll from its recipe \"{set.Recipe}\" in {set.TrustDomain} (run {set.RunId}), and downloaded from UdapEd.");
        text.AppendLine();
        text.AppendLine("These are test certificates. Each .p12 file holds a certificate, its private key and its issuers,");
        text.AppendLine("under the password you chose when you downloaded this file. manifest.json says the same as this note, for a program.");

        if (!set.Complete)
        {
            text.AppendLine();
            text.AppendLine("Sigyll said this set is NOT complete: not everything in it is as the recipe describes. See the notes below.");
        }

        for (var index = 0; index < set.Certificates.Count; index++)
        {
            var certificate = set.Certificates[index];
            text.AppendLine();
            text.AppendLine(fileNames[index]);
            text.AppendLine(certificate.ExpectedToWork
                ? "  Should work: a server that trusts the issuer accepts it."
                : $"  Should NOT work ({certificate.FaultCode}): {certificate.FaultDescription}");

            if (certificate.ExpectedToWork && certificate.State != MyCertificate.Issued)
            {
                text.AppendLine($"  It is {certificate.State} now, so it no longer does.");
            }

            if (!string.IsNullOrWhiteSpace(certificate.Warning))
            {
                text.AppendLine($"  Sigyll's warning: {certificate.Warning}");
            }

            foreach (var name in certificate.SubjectAltNames)
            {
                text.AppendLine($"  Subject alternative name ({name.Type}): {name.Value}");
            }

            text.AppendLine($"  Key: {certificate.KeyAlgorithm}. Valid {certificate.NotBefore:yyyy-MM-dd} to {certificate.NotAfter:yyyy-MM-dd}. Serial number {certificate.SerialNumber}.");
        }

        foreach (var failed in set.Failed)
        {
            text.AppendLine();
            text.AppendLine($"{failed.Label} (no file)");
            text.AppendLine($"  Was not made. Sigyll said: {failed.Error}");
        }

        return text.ToString();
    }
}
