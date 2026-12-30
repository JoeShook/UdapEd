#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Server.Sigyll;

/// <summary>
/// The part of Sigyll's API that makes a whole set of certificates in one go, from a recipe its staff defined
/// and granted. Sigyll makes the keys, hands every certificate over once as a PKCS #12, and keeps none of them.
/// </summary>
public interface ISigyllRecipes
{
    /// <summary>The recipes UdapEd may run now. Empty until Sigyll's staff grant one.</summary>
    Task<IReadOnlyList<SigyllRecipe>> GetRecipesAsync(CancellationToken token = default);

    /// <summary>
    /// Runs a recipe. The answer holds what was made and is given once: a repeat with the same
    /// <paramref name="idempotencyKey"/> is refused (<c>p12-not-retained</c>) and names the serial numbers of
    /// the first run (<see cref="SigyllException.SerialNumbers"/>).
    /// </summary>
    Task<SigyllRecipeRun> RunRecipeAsync(SigyllRecipeRunRequest request, string? idempotencyKey = null, CancellationToken token = default);

    /// <summary>Revokes one of UdapEd's own certificates, one of a run like any other.</summary>
    Task<SigyllCertificate> RevokeCertificateAsync(string serialNumber, string? reason = null, CancellationToken token = default);

    /// <summary>Writes down what is sent and what comes back until disposed (<see cref="SigyllClient.Record"/>).</summary>
    SigyllRecording Record(List<UdapEd.Shared.Model.SigyllExchange>? into = null);
}

/// <summary>A recipe UdapEd may run, as <c>GET /api/v1/recipes</c> describes it.</summary>
public class SigyllRecipe
{
    /// <summary>The trust domain's id at Sigyll (<c>td_…</c>). It never changes; with <see cref="RecipeId"/>, the pair a run sends.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    /// <summary>What the trust domain is called now, for people to read. It can be renamed at the CA.</summary>
    public string TrustDomain { get; set; } = string.Empty;

    /// <summary>The recipe's id at Sigyll (<c>rcp_…</c>). It never changes.</summary>
    public string RecipeId { get; set; } = string.Empty;

    /// <summary>What the recipe is called now, for people to read.</summary>
    public string Recipe { get; set; } = string.Empty;

    public string? Description { get; set; }

    public bool P12IncludesRoot { get; set; }

    /// <summary>What every URI name must start with; empty when any is taken.</summary>
    public List<string> UriPrefixes { get; set; } = [];

    public SigyllRecipeInputs Inputs { get; set; } = new();

    public List<SigyllRecipeCertificate> Certificates { get; set; } = [];

    /// <summary>Goes up by one each time the recipe is edited. Null from a Sigyll that does not say.</summary>
    public int? Version { get; set; }

    public DateTimeOffset? ChangedAt { get; set; }
}

public class SigyllRecipeInputs
{
    public SigyllRecipeNames SubjectAltNames { get; set; } = new();
}

public class SigyllRecipeNames
{
    public int Min { get; set; } = 1;

    public int Max { get; set; } = 50;

    /// <summary>The kinds of name a run may include.</summary>
    public List<string> Types { get; set; } = [];

    /// <summary>The kinds of name a run must include at least one of.</summary>
    public List<string> RequiredTypes { get; set; } = [];
}

/// <summary>One certificate of a recipe: what it will be. The manifest of a run repeats these and adds what was made.</summary>
public class SigyllRecipeCertificate
{
    /// <summary>
    /// The entry's id at Sigyll (<c>rce_…</c>). It stays the same through any edit of the entry, its label
    /// included. Null from a Sigyll that does not say.
    /// </summary>
    public string? Id { get; set; }

    public string Label { get; set; } = string.Empty;

    /// <summary>The P12's name in the zip. Null in a manifest for a certificate that was not made.</summary>
    public string? FileName { get; set; }

    public string? Description { get; set; }

    public string? Profile { get; set; }

    public string? CertificateType { get; set; }

    public string? KeyAlgorithm { get; set; }

    public int ValidityDays { get; set; }

    public List<string> SanTypes { get; set; } = [];

    /// <summary>False for a certificate with a fault.</summary>
    public bool ExpectedToWork { get; set; } = true;

    public SigyllRecipeFault? Fault { get; set; }

    /// <summary>How each name is made for a certificate with a fault; null when it carries the names as sent.</summary>
    public SigyllRecipeNamePatterns? NamePatterns { get; set; }

    /// <summary>
    /// Changes whenever a certificate made from this entry would come out different: the entry was edited, or
    /// its profile was. In a manifest it is what the certificate was made from. Null from a Sigyll that does not say.
    /// </summary>
    public string? Fingerprint { get; set; }
}

/// <param name="Code">Does not change: <c>expired</c>, <c>revoked</c>, <c>wrongName</c>.</param>
/// <param name="Description">A sentence for people.</param>
public record SigyllRecipeFault(string Code, string? Description);

public record SigyllRecipeNamePatterns(string? Uri, string? Dns, string? Email);

public class SigyllRecipeRunRequest
{
    /// <summary>With <see cref="RecipeId"/>, a pair from <c>GET /api/v1/recipes</c>.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string RecipeId { get; set; } = string.Empty;

    /// <summary>The names of the certificates that are expected to work.</summary>
    public List<SigyllSubjectAltName> SubjectAltNames { get; set; } = [];

    /// <summary>One password, the caller's own, for every P12 of the run. Sigyll does not keep it.</summary>
    public string P12Password { get; set; } = string.Empty;

    public string? Requester { get; set; }

    /// <summary>
    /// The entries to make (<see cref="SigyllRecipeCertificate.Id"/>), each once; null for the whole recipe.
    /// Only for a Sigyll whose recipes list ids: an older one makes the whole recipe whatever is sent.
    /// </summary>
    public List<string>? EntryIds { get; set; }
}

/// <summary>What a run made: its manifest, and the P12 of every certificate that was made, by file name.</summary>
public sealed record SigyllRecipeRun(SigyllRecipeManifest Manifest, IReadOnlyDictionary<string, byte[]> Files);

/// <summary><c>manifest.json</c> of a run: what there is to know about what was made, whatever was asked for.</summary>
public class SigyllRecipeManifest
{
    public string RunId { get; set; } = string.Empty;

    public string? TrustDomainId { get; set; }

    public string? TrustDomain { get; set; }

    public string? RecipeId { get; set; }

    public string? Recipe { get; set; }

    public string? Description { get; set; }

    public DateTimeOffset? CreatedAt { get; set; }

    /// <summary>False when a certificate failed, or one that should have come back revoked did not.</summary>
    public bool Complete { get; set; }

    public bool P12IncludesRoot { get; set; }

    public List<SigyllRecipeIssued> Certificates { get; set; } = [];
}

public class SigyllRecipeIssued : SigyllRecipeCertificate
{
    public const string Issued = "issued";
    public const string Revoked = "revoked";
    public const string Failed = "failed";

    /// <summary><see cref="Issued"/>, <see cref="Revoked"/> (Sigyll revoked it already) or <see cref="Failed"/> (not made).</summary>
    public string Status { get; set; } = string.Empty;

    /// <summary>Why it was not made.</summary>
    public string? Error { get; set; }

    /// <summary>What went wrong with one that was still made, such as one that should have been revoked and was not.</summary>
    public string? Warning { get; set; }

    /// <summary>The names the certificate has.</summary>
    public List<SigyllSubjectAltName> SubjectAltNames { get; set; } = [];

    public string? SerialNumber { get; set; }

    public string? Thumbprint { get; set; }

    public string? Subject { get; set; }

    public DateTimeOffset? NotBefore { get; set; }

    public DateTimeOffset? NotAfter { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public string? RevocationReason { get; set; }

    /// <summary>PEM.</summary>
    public string? Certificate { get; set; }

    /// <summary>PEM, the issuer first.</summary>
    public string? Chain { get; set; }
}
