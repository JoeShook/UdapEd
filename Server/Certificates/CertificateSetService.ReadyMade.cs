#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>
/// A person's ready-made test certificates: one set of their own from the recipe this UdapEd is set up with
/// (<see cref="ReadyMadeOptions"/>), made the first time they are wanted and made again once none of them works
/// any more. The person chooses nothing: the one name the recipe needs is made from who they are, so no two
/// people share a name and none can replace another's registration at a server. The recipe is kept for this:
/// it is not among the kinds of set a person can ask for, so every set of it is a ready-made one, and such a
/// set takes none of the places a person has for sets of their own.
/// </summary>
public sealed partial class CertificateSetService
{
    // Two requests of one person at once must not make two sets. A few locks shared by everyone are enough.
    private readonly SemaphoreSlim[] _readyMadeTurns = [.. Enumerable.Range(0, 16).Select(_ => new SemaphoreSlim(1, 1))];

    private ReadyMadeOptions ReadyMade => Options.ReadyMade;

    /// <summary>What the person has now. Nothing is made and the certificate service is not asked.</summary>
    public async Task<ReadyMadeCertificates> ReadyMadeAsync(CertificateOwner owner, CancellationToken token = default)
    {
        if (!ReadyMade.Configured)
        {
            return new ReadyMadeCertificates();
        }

        var mine = (await ListAsync(owner, token)).Where(IsReadyMade).ToList();
        var set = mine.FirstOrDefault(IsFresh) ?? mine.FirstOrDefault();

        return new ReadyMadeCertificates { Available = true, Set = set, Fresh = set != null && IsFresh(set) };
    }

    /// <summary>
    /// The person's set, made now when they have none that is fresh. A set that has gone stale is removed once
    /// its replacement is kept; when that removal fails the old set stays in their list, to delete by hand.
    /// </summary>
    /// <param name="requestOrigin">Scheme and host the person's browser reached this UdapEd at.</param>
    /// <returns>The person's set, and the certificates of a stale set that were removed with their keys.</returns>
    public async Task<(ReadyMadeCertificates Mine, IReadOnlyList<Guid> Removed)> EnsureReadyMadeAsync(
        CertificateOwner owner, string requestOrigin, CancellationToken token = default)
    {
        if (!ReadyMade.Configured)
        {
            return (new ReadyMadeCertificates(), []);
        }

        var turn = _readyMadeTurns[(uint)HashCode.Combine(owner.Issuer, owner.Subject) % _readyMadeTurns.Length];
        await turn.WaitAsync(token);

        try
        {
            var now = await ReadyMadeAsync(owner, token);

            if (now.Fresh)
            {
                return (now, []);
            }

            var request = new CertificateSetRequest { TrustDomain = ReadyMade.TrustDomain!, Recipe = ReadyMade.Recipe!, Name = ReadyMade.Name };
            SigyllRecipe recipe;

            try
            {
                recipe = await RecipeAsync(request, token);
            }
            catch (AccountCertificateException notOffered) when (notOffered.Invalid)
            {
                throw new AccountCertificateException("The certificate service has not granted this UdapEd its ready-made set yet.");
            }

            var prefix = recipe.UriPrefixes.FirstOrDefault() ?? single.OwnPrefix(requestOrigin);
            request.SubjectAltNames = [new CertificateName(CertificateSetNames.Uri, ReadyMadeName(prefix, owner))];

            MyCertificateSet made;

            try
            {
                made = await RunAsync(owner, request, null, token, recipe, counted: false);
            }
            catch (AccountCertificateException wrong) when (wrong.Invalid)
            {
                // The recipe wants names this cannot choose for a person, such as a host name of their own.
                throw new AccountCertificateException($"The ready-made set cannot be made for you as the certificate service describes it. {wrong.Message}");
            }

            var removed = new List<Guid>();

            foreach (var stale in (await ListAsync(owner, token)).Where(set => set.Id != made.Id && IsReadyMade(set)))
            {
                try
                {
                    removed.AddRange((await DeleteAsync(owner, stale.Id, token))?.Certificates ?? []);
                }
                catch (AccountCertificateException ex)
                {
                    logger.LogWarning("The stale ready-made set {RunId} was not removed: {Reason}", stale.RunId, ex.Message);
                }
            }

            return (new ReadyMadeCertificates { Available = true, Set = made, Fresh = IsFresh(made) }, removed);
        }
        finally
        {
            turn.Release();
        }
    }

    /// <summary>
    /// The name of a person's certificates that work: readable, from the part of their address before the at
    /// sign, and theirs alone, from a few characters that follow from who they are and nothing else.
    /// </summary>
    internal static string ReadyMadeName(string prefix, CertificateOwner owner)
    {
        var known = owner.Requester == owner.Subject ? null : owner.Requester.Split('@')[0];
        var theirs = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{owner.Issuer}\n{owner.Subject}")))[..8].ToLowerInvariant();

        return $"{SubjectAltNameRules.Suggest(prefix, known) ?? prefix + "user"}-{theirs}";
    }

    /// <summary>The recipe kept for ready-made sets; empty where none is set up, which matches no set.</summary>
    private (string TrustDomain, string Recipe) ReadyMadeRecipe => ReadyMade.Configured ? (ReadyMade.TrustDomain!, ReadyMade.Recipe!) : default;

    private bool IsReadyMade(MyCertificateSet set) => IsReadyMade(set.TrustDomain, set.Recipe);

    private bool IsReadyMade(string trustDomain, string recipe) => ReadyMade.Configured && (trustDomain, recipe) == ReadyMadeRecipe;

    private static bool IsFresh(MyCertificateSet set) =>
        set.Certificates.Any(certificate => certificate is { ExpectedToWork: true, State: MyCertificate.Issued });
}
