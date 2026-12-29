#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Serialization;

namespace UdapEd.Server.Sigyll;

/// <summary>One trust domain and certificate profile UdapEd may ask for (<c>GET /api/v1/profiles</c>).</summary>
public class SigyllProfile
{
    /// <summary>The trust domain's id at Sigyll (<c>td_…</c>). It never changes; with <see cref="ProfileId"/>, the pair an order sends.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    /// <summary>What the trust domain is called now, for people to read. It can be renamed at the CA.</summary>
    public string TrustDomain { get; set; } = string.Empty;

    /// <summary>The profile's id at Sigyll (<c>prof_…</c>). It never changes.</summary>
    public string ProfileId { get; set; } = string.Empty;

    /// <summary>What the profile is called now, for people to read.</summary>
    public string Profile { get; set; } = string.Empty;

    public string? Description { get; set; }

    /// <summary>RootCa, IntermediateCa, EndEntityClient or EndEntityServer.</summary>
    public string? CertificateType { get; set; }

    /// <summary>The kinds of subject alternative name the profile is meant for, in lower case (uri, dns).</summary>
    public List<string> SanTypes { get; set; } = [];

    /// <summary>The longest a certificate from this profile is valid, and how long it is when none is asked for.</summary>
    public int MaxValidityDays { get; set; }

    /// <summary>Whether Sigyll will make the key and return a P12 here. When false, only a CSR is taken.</summary>
    public bool ServerMadeKey { get; set; }

    /// <summary>Whether such a P12 holds the root certificate as well as the issuing CAs.</summary>
    public bool P12IncludesRoot { get; set; }

    /// <summary>
    /// The keys Sigyll will make (RSA-2048, ECDSA-P384, ML-DSA-65 and so on), among those the profile allows;
    /// empty when it makes none.
    /// </summary>
    public List<string> KeyAlgorithms { get; set; } = [];

    /// <summary>
    /// Every key the profile allows, whoever makes it, the profile's own choice first. Null from a Sigyll that
    /// does not say.
    /// </summary>
    public List<string>? AllowedKeys { get; set; }

    /// <summary>
    /// What every URI name UdapEd asks for must start with, as Sigyll's staff set it for UdapEd: http or https
    /// addresses that end in a slash, the same list in every profile. Empty when names are not limited.
    /// </summary>
    public List<string> UriPrefixes { get; set; } = [];
}

/// <summary>
/// A request for one certificate (<c>POST /api/v1/certificates</c>). Send either <see cref="Csr"/>, when the
/// key was made here, or <see cref="KeyAlgorithm"/> with <see cref="P12Password"/>, when Sigyll is to make it.
/// </summary>
public class SigyllCertificateOrder
{
    /// <summary>With <see cref="ProfileId"/>, a pair from <c>GET /api/v1/profiles</c>.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string ProfileId { get; set; } = string.Empty;

    /// <summary>At least one, at most 50. They go on the certificate as given, in this order.</summary>
    public List<SigyllSubjectAltName> SubjectAltNames { get; set; } = [];

    /// <summary>Null for the profile's own. Never longer than the profile's.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>Who asked UdapEd for the certificate, for Sigyll's audit trail. At most 256 characters.</summary>
    public string? Requester { get; set; }

    /// <summary>Null: the CSR's subject, or CN = the first subject alternative name.</summary>
    public SigyllSubject? Subject { get; set; }

    /// <summary>A PKCS#10 request, PEM.</summary>
    public string? Csr { get; set; }

    /// <summary>One of the profile's <see cref="SigyllProfile.KeyAlgorithms"/>.</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>The password for the returned P12, at most 256 characters. Sigyll never makes one up or keeps it.</summary>
    public string? P12Password { get; set; }
}

/// <param name="Type">uri, dns, email, ip or npi.</param>
public record SigyllSubjectAltName(string Type, string Value);

public class SigyllSubject
{
    public string? CommonName { get; set; }

    public string? Organization { get; set; }

    public string? OrganizationalUnit { get; set; }

    public string? Locality { get; set; }

    public string? StateOrProvince { get; set; }

    /// <summary>Two letters (ISO 3166-1).</summary>
    public string? Country { get; set; }
}

/// <summary>A certificate Sigyll issued to UdapEd, as the API describes it.</summary>
public class SigyllCertificate
{
    public string? Id { get; set; }

    /// <summary>Hex, upper case. This is what the API finds and revokes a certificate by.</summary>
    public string? SerialNumber { get; set; }

    public string? Thumbprint { get; set; }

    public string? TrustDomain { get; set; }

    public string? Profile { get; set; }

    public string? Subject { get; set; }

    public List<SigyllSubjectAltName> SubjectAltNames { get; set; } = [];

    public string? KeyAlgorithm { get; set; }

    public bool ServerMadeKey { get; set; }

    public DateTimeOffset? NotBefore { get; set; }

    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>issued, revoked, failed or pending.</summary>
    public string? Status { get; set; }

    public string? Requester { get; set; }

    public DateTimeOffset? CreatedAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public string? RevocationReason { get; set; }

    /// <summary>The certificate, PEM. Not in a list; ask for the one certificate.</summary>
    public string? Certificate { get; set; }

    /// <summary>The issuing chain, issuer up to root, PEM.</summary>
    public string? Chain { get; set; }

    /// <summary>
    /// The certificate with its new private key as a P12 (base64), only in the answer to the request that had
    /// Sigyll make the key. Sigyll keeps neither, so this is the one time it is given.
    /// </summary>
    public string? Pkcs12 { get; set; }

    public bool? Pkcs12IncludesRoot { get; set; }

    /// <summary>The serial number of the certificate this one renews; null when it renews none.</summary>
    public string? Replaces { get; set; }

    /// <summary>Which certificate of which recipe run it is, and what it was made from; null for one ordered on its own.</summary>
    public SigyllCertificateRecipe? Recipe { get; set; }

    /// <summary>True when this answers a repeated request (same Idempotency-Key) with the first answer.</summary>
    [JsonIgnore]
    public bool Replayed { get; set; }
}

/// <summary>A certificate's place in a recipe run. Version and fingerprint are null from a Sigyll that does not say.</summary>
public record SigyllCertificateRecipe(string? RunId, string? Label, string? Fault, int? Version, string? Fingerprint);

/// <summary>
/// A request to renew one certificate (<c>POST /api/v1/certificates/{serial}/renew</c>). Sigyll reuses the names
/// it has on record, and remakes a certificate of a recipe from its entry as that is now. Send
/// <see cref="P12Password"/> when Sigyll made the old key, <see cref="Csr"/> when the old one came from a CSR.
/// </summary>
public class SigyllRenewal
{
    public string? P12Password { get; set; }

    /// <summary>A PKCS#10 request, PEM.</summary>
    public string? Csr { get; set; }

    public string? Requester { get; set; }
}

/// <summary>The certificate a renewal made, with what Sigyll says about it as a certificate of its recipe.</summary>
public class SigyllRenewed : SigyllCertificate
{
    /// <summary>For a certificate of a recipe: its entry as a run's manifest has it. Null otherwise.</summary>
    public SigyllRecipeIssued? RecipeEntry { get; set; }

    public string? Warning { get; set; }
}

public class SigyllCertificatePage
{
    public List<SigyllCertificate> Certificates { get; set; } = [];

    /// <summary>Pass as <c>before</c> to get the next page; null on the last one.</summary>
    public string? NextCursor { get; set; }
}
