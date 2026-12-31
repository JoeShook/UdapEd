#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>What a signed-in person can ask this UdapEd for: the kinds of client certificate, or why there are none.</summary>
public class MyCertificateOffer
{
    /// <summary>False where a person's own certificates are not kept at all: the desktop app, a server without a database.</summary>
    public bool Available { get; set; }

    /// <summary>True when the certificate service answered. False with <see cref="Problem"/> saying why not.</summary>
    public bool Connected { get; set; }

    /// <summary>One sentence for the page when <see cref="Connected"/> is false.</summary>
    public string? Problem { get; set; }

    public List<MyCertificateProfile> Profiles { get; set; } = [];

    /// <summary>
    /// What the page suggests a certificate's subject alternative name starts with: the first prefix the
    /// certificate service set for this UdapEd, or this UdapEd's own address. A suggestion only: the person
    /// types the name.
    /// </summary>
    public string? NamePrefix { get; set; }

    /// <summary>What the certificate service says a URI name from this UdapEd must start with; empty when it sets no limit.</summary>
    public List<string> RequiredPrefixes { get; set; } = [];

    /// <summary>How many certificates a person may have that are issued and not yet expired.</summary>
    public int MaxPerAccount { get; set; }
}

/// <summary>How the certificates page is laid out on this UdapEd. Nothing in it is about one person.</summary>
public class CertificateCards
{
    /// <summary>True where each person gets a ready-made set of their own, shown among their certificates.</summary>
    public bool ReadyMade { get; set; }

    /// <summary>
    /// Where people ask for access of their own to the certificate service, for their own tooling. Null where
    /// that is not offered, and the card is not shown.
    /// </summary>
    public string? PortalAddress { get; set; }

    /// <summary>Where the certificate service's API is described; null when there is nothing to link to.</summary>
    public string? PortalDocsAddress { get; set; }

    /// <summary>
    /// The certificate service's trust domains each card orders from, by the card's key (<c>ssraa</c>,
    /// <c>tefca</c>): their ids there, which stay the same when a trust domain is renamed. A card that is not
    /// named here orders nothing from the certificate service.
    /// </summary>
    public Dictionary<string, List<string>> TrustDomains { get; set; } = [];

    /// <summary>The ids of the trust domains the card with this key orders from; none where it orders nothing.</summary>
    public IReadOnlyCollection<string> TrustDomainsOf(string card) =>
        TrustDomains.FirstOrDefault(named => string.Equals(named.Key, card, StringComparison.OrdinalIgnoreCase)).Value ?? [];
}

/// <summary>One kind of certificate the certificate service lets this UdapEd ask for.</summary>
public class MyCertificateProfile
{
    /// <summary>The trust domain's id at the certificate service. It never changes; the name can.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string TrustDomain { get; set; } = string.Empty;

    /// <summary>The profile's id at the certificate service. With <see cref="TrustDomainId"/>, what a request sends.</summary>
    public string ProfileId { get; set; } = string.Empty;

    public string Profile { get; set; } = string.Empty;

    public string? Description { get; set; }

    /// <summary>The longest a certificate of this kind lasts here, in days, and how long it lasts when no length is asked for.</summary>
    public int ValidityDays { get; set; }

    /// <summary>The key UdapEd makes for a certificate of this kind when none is asked for, for example ECDSA-P384.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>Every key that can be asked for, <see cref="KeyAlgorithm"/> first.</summary>
    public List<string> KeyAlgorithms { get; set; } = [];
}

/// <summary>
/// A request for a certificate. The person chooses the kind, what to call it and the URIs it names; UdapEd
/// makes the key.
/// </summary>
public class MyCertificateRequest
{
    public const int MaxLabelLength = 64;

    /// <summary>With <see cref="ProfileId"/>, the ids of a <see cref="MyCertificateProfile"/> that is offered.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string ProfileId { get; set; } = string.Empty;

    /// <summary>What the person calls the certificate. It is also the common name in the certificate's subject.</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>
    /// The URIs the certificate names, written into it exactly as given and in this order: at least one, at
    /// most <see cref="SubjectAltNameRules.MaxNames"/>. See <see cref="SubjectAltNameRules"/>.
    /// </summary>
    public List<string> SubjectAltNames { get; set; } = [];

    /// <summary>
    /// How many days the certificate is to last: at least one, never more than the kind's
    /// <see cref="MyCertificateProfile.ValidityDays"/>. Null for that longest.
    /// </summary>
    public int? ValidityDays { get; set; }

    /// <summary>One of the kind's <see cref="MyCertificateProfile.KeyAlgorithms"/>. Null for its first.</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>
    /// True to get back, with the answer, how the certificate was issued: the key, the signing request, what
    /// was sent to the certificate service and what came back. Nothing is written down when this is false.
    /// </summary>
    public bool ShowMechanics { get; set; }
}

/// <summary>
/// A request to download one of the person's certificates with its private key. The answer is the file itself.
/// </summary>
public class MyCertificateDownload
{
    public const int MinPasswordLength = 8;
    public const int MaxPasswordLength = 128;

    /// <summary>The password the person chose for the file. The server uses it once and does not keep it.</summary>
    public string Password { get; set; } = string.Empty;
}

/// <summary>
/// A request to keep the certificate file the person last uploaded in this browser session among their own.
/// </summary>
public class MyCertificateKeep
{
    /// <summary>The password that opens the file. The server uses it once and does not keep it.</summary>
    public string Password { get; set; } = string.Empty;
}

/// <summary>A file the server made for the person, ready to be saved by the browser.</summary>
public sealed record DownloadedFile(string FileName, string ContentType, byte[] Content);

/// <summary>One of the signed-in person's own client certificates. The private key is never part of this.</summary>
public class MyCertificate
{
    public const string Issued = "issued";
    public const string Revoked = "revoked";
    public const string Expired = "expired";

    /// <summary>The fault code of a certificate signed on purpose by an authority nobody trusts.</summary>
    public const string UntrustedFault = "untrusted";

    /// <summary>Why a certificate is worth renewing (<see cref="Renewal"/>).</summary>
    public static class Renewals
    {
        /// <summary>Meant to work, and close to its end.</summary>
        public const string ExpiresSoon = "expires-soon";

        /// <summary>Meant to work, and past its end.</summary>
        public const string Expired = "expired";

        /// <summary>Meant to work, and revoked.</summary>
        public const string Revoked = "revoked";

        /// <summary>The recipe it was made from has changed since, so a new one would come out different.</summary>
        public const string Changed = "changed";
    }

    public Guid Id { get; set; }

    public string Label { get; set; } = string.Empty;

    public string SubjectAltName { get; set; } = string.Empty;

    public string TrustDomain { get; set; } = string.Empty;

    public string Profile { get; set; } = string.Empty;

    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>SHA-1, as the client certificate loader shows it.</summary>
    public string Thumbprint { get; set; } = string.Empty;

    public string KeyAlgorithm { get; set; } = string.Empty;

    public DateTimeOffset NotBefore { get; set; }

    public DateTimeOffset NotAfter { get; set; }

    /// <summary><see cref="Issued"/>, <see cref="Revoked"/> or <see cref="Expired"/>. Expired comes from the dates.</summary>
    public string State { get; set; } = Issued;

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public string CertificatePem { get; set; } = string.Empty;

    /// <summary>True when this is the client certificate this browser session signs with now.</summary>
    public bool Active { get; set; }

    /// <summary>Every name the certificate carries. <see cref="SubjectAltName"/> is the first of them.</summary>
    public List<CertificateName> SubjectAltNames { get; set; } = [];

    /// <summary>
    /// True for a certificate the person uploaded and had kept. Nothing here issued it: <see cref="Profile"/>
    /// is empty, <see cref="TrustDomain"/> is too unless its issuer is one of the person's other certificates',
    /// and it can be neither renewed nor revoked.
    /// </summary>
    public bool Uploaded { get; set; }

    /// <summary>The set the certificate is part of, and what the person called that set; null for one asked for on its own.</summary>
    public Guid? SetId { get; set; }

    public string? SetName { get; set; }

    /// <summary>What the recipe the set was made from was called then, for example "Fhirlabs SSRAA Test Suite".</summary>
    public string? SetRecipe { get; set; }

    /// <summary>False for a certificate of a set that was made wrong on purpose.</summary>
    // Always written: the server leaves out a value that is the type's default, and this one's is not false.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.Never)]
    public bool ExpectedToWork { get; set; } = true;

    /// <summary>How it is wrong (the certificate service's code) and its sentence about that; null when nothing is.</summary>
    public string? FaultCode { get; set; }

    public string? FaultDescription { get; set; }

    /// <summary>What the certificate service said went wrong with a certificate it still handed over.</summary>
    public string? Warning { get; set; }

    /// <summary>
    /// What the certificate service says a certificate of a set was made from. It is compared with the
    /// recipe as it is now; it says nothing by itself.
    /// </summary>
    public string? EntryFingerprint { get; set; }

    /// <summary>The certificate service's id for the entry of the recipe a certificate of a set was made from; null when it is not known.</summary>
    public string? EntryId { get; set; }

    /// <summary>One of <see cref="Renewals"/> when the certificate is worth renewing; null when it is not.</summary>
    public string? Renewal { get; set; }

    /// <summary>
    /// For <see cref="Renewals.Changed"/>: what a new certificate would have that this one does not, each as
    /// a phrase such as "profile UDAP Client B (yours: UDAP Client A)". Empty when the recipe still names the
    /// same profile, key, length and fault: the edit was to something the certificate service does not spell out.
    /// </summary>
    public List<string> RenewalChanges { get; set; } = [];

    /// <summary>What a renewal could not finish, such as revoking the certificate it replaced. Only in the answer to that renewal.</summary>
    public string? RenewalWarning { get; set; }

    /// <summary>
    /// True for a certificate a server should refuse: expired, revoked, or made wrong on purpose in some other
    /// way. It can be used and downloaded like any other, to show that refusal.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Failing => State != Issued || !ExpectedToWork;

    /// <summary>
    /// False for a certificate from an authority nobody trusts: there is no one to revoke it, and no need to.
    /// False too for one the person uploaded: it is not UdapEd's to revoke.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Revocable => !Uploaded && FaultCode != UntrustedFault;

    /// <summary>True for a certificate the certificate service issued for UdapEd, which it can issue again.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Renewable => !Uploaded;

    /// <summary>
    /// Only a certificate UdapEd has nothing to take back for can be deleted: expired, revoked, never trusted
    /// at all, or uploaded.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Deletable => State != Issued || !Revocable;

    /// <summary>How it was issued. Only in the answer to the order that asked for it; it is not kept.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public CertificateMechanics? Mechanics { get; set; }
}
