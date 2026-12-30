#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>One name a certificate carries: its kind (<c>uri</c>, <c>dns</c>, <c>email</c>) and the name itself.</summary>
public sealed record CertificateName(string Type, string Value);

/// <summary>What a signed-in person can ask for as a whole set, and whether the server can ask the certificate service at all.</summary>
public class CertificateSetOffer
{
    /// <summary>False where this server keeps no certificates for people. Then nothing is shown.</summary>
    public bool Available { get; set; }

    /// <summary>True when the certificate service answered.</summary>
    public bool Connected { get; set; }

    /// <summary>Why sets cannot be asked for right now, in a sentence.</summary>
    public string? Problem { get; set; }

    /// <summary>How many sets with a certificate that is still good one person may have at a time.</summary>
    public int MaxSetsPerAccount { get; set; }

    public List<CertificateSetKind> Kinds { get; set; } = [];
}

/// <summary>A kind of set: the certificate service's recipe, as it describes it.</summary>
public class CertificateSetKind
{
    /// <summary>The trust domain's id at the certificate service. It never changes; the name can.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string TrustDomain { get; set; } = string.Empty;

    /// <summary>The recipe's id at the certificate service. With <see cref="TrustDomainId"/>, what a request sends.</summary>
    public string RecipeId { get; set; } = string.Empty;

    /// <summary>The recipe's name at the certificate service, for people to read.</summary>
    public string Recipe { get; set; } = string.Empty;

    public string? Description { get; set; }

    /// <summary>What every URI name must start with; empty when any URI is taken.</summary>
    public List<string> UriPrefixes { get; set; } = [];

    public int MinNames { get; set; } = 1;

    public int MaxNames { get; set; } = 50;

    /// <summary>The kinds of name the set takes.</summary>
    public List<string> NameTypes { get; set; } = [];

    /// <summary>The kinds of name a request must hold at least one of.</summary>
    public List<string> RequiredNameTypes { get; set; } = [];

    public List<CertificateSetEntry> Entries { get; set; } = [];
}

/// <summary>One certificate a set will hold.</summary>
public class CertificateSetEntry
{
    public string Label { get; set; } = string.Empty;

    public string? Description { get; set; }

    public string Profile { get; set; } = string.Empty;

    public string KeyAlgorithm { get; set; } = string.Empty;

    public int ValidityDays { get; set; }

    /// <summary>The kinds of name this certificate carries.</summary>
    public List<string> NameTypes { get; set; } = [];

    /// <summary>False for a certificate made wrong on purpose.</summary>
    // Always written: the server leaves out a value that is the type's default, and this one's is not false.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.Never)]
    public bool ExpectedToWork { get; set; } = true;

    public string? FaultCode { get; set; }

    /// <summary>What is wrong with it, in the certificate service's sentence.</summary>
    public string? FaultDescription { get; set; }

    /// <summary>How its names are made from the ones asked for; null when it carries them as asked.</summary>
    public CertificateSetNamePatterns? NamePatterns { get; set; }
}

/// <summary>
/// How a name is changed for a certificate made wrong on purpose, one pattern for each kind of name:
/// <c>{name}</c> is the name asked for, <c>{local}</c> and <c>{domain}</c> the two sides of an email address.
/// </summary>
public class CertificateSetNamePatterns
{
    public string? Uri { get; set; }

    public string? Dns { get; set; }

    public string? Email { get; set; }
}

public class CertificateSetRequest
{
    public const int MaxNameLength = 64;

    /// <summary>With <see cref="RecipeId"/>, the ids of a <see cref="CertificateSetKind"/> that is offered.</summary>
    public string TrustDomainId { get; set; } = string.Empty;

    public string RecipeId { get; set; } = string.Empty;

    /// <summary>What the person calls the set.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The names of the certificates that are meant to work.</summary>
    public List<CertificateName> SubjectAltNames { get; set; } = [];

    /// <summary>Asks for what was sent to the certificate service and what came back, to be shown once.</summary>
    public bool ShowMechanics { get; set; }
}

/// <summary>One of the signed-in person's sets, with its certificates. No private key is part of this.</summary>
public class MyCertificateSet
{
    public Guid Id { get; set; }

    public string Name { get; set; } = string.Empty;

    /// <summary>The trust domain's id at the certificate service; null when it is not known for an older set.</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>What the trust domain was called when the set was made.</summary>
    public string TrustDomain { get; set; } = string.Empty;

    /// <summary>The recipe's id at the certificate service; null when it is not known for an older set.</summary>
    public string? RecipeId { get; set; }

    /// <summary>What the recipe was called when the set was made.</summary>
    public string Recipe { get; set; } = string.Empty;

    /// <summary>The certificate service's id for the run that made the set.</summary>
    public string RunId { get; set; } = string.Empty;

    /// <summary>True for the person's ready-made test certificates: the set UdapEd makes for everyone.</summary>
    public bool ReadyMade { get; set; }

    /// <summary>False when the certificate service said the set is not all it should be.</summary>
    // Always written: the server leaves out a value that is the type's default, and this one's is not false.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.Never)]
    public bool Complete { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>The certificates that were made: the ones meant to work first.</summary>
    public List<MyCertificate> Certificates { get; set; } = [];

    /// <summary>The certificates that were not made, with the certificate service's reason.</summary>
    public List<CertificateSetFailure> Failed { get; set; } = [];

    /// <summary>
    /// What the recipe makes now that the set has no certificate of: an entry added to the recipe since, or one
    /// whose certificate the person deleted. They can be added without making the rest again.
    /// </summary>
    public List<CertificateSetEntry> NewEntries { get; set; } = [];

    /// <summary>
    /// What the certificate service could not make of what was just asked to be added, with its reason. Only in
    /// the answer to that request; those entries are still in <see cref="NewEntries"/>.
    /// </summary>
    public List<CertificateSetFailure> NotAdded { get; set; } = [];

    /// <summary>How the request went; only in the answer to the request that asked for it.</summary>
    public CertificateMechanics? Mechanics { get; set; }
}

/// <summary>
/// The signed-in person's ready-made test certificates: a set of their own, made from one recipe this UdapEd
/// is set up with, with names no one else has. It stands in for the fixed files everyone used to share.
/// </summary>
public class ReadyMadeCertificates
{
    /// <summary>False where this UdapEd is not set up to make a person's own. Then the fixed files are offered.</summary>
    public bool Available { get; set; }

    /// <summary>The person's set, the newest when there are several; null until one is made.</summary>
    public MyCertificateSet? Set { get; set; }

    /// <summary>True while the set still holds a certificate that is meant to work and does. A set that is not fresh is due for another.</summary>
    public bool Fresh { get; set; }
}

public class CertificateSetFailure
{
    public string Label { get; set; } = string.Empty;

    public string? Description { get; set; }

    public string Error { get; set; } = string.Empty;
}

/// <summary>The rules for the names of a set, the same in the page (before asking) and on the server (before sending).</summary>
public static class CertificateSetNames
{
    public const string Uri = "uri";
    public const string Dns = "dns";
    public const string Email = "email";

    private const int MaxLength = 2048;

    /// <summary>What is wrong with the names for this kind of set, in a sentence; null when they will do.</summary>
    public static string? Problem(CertificateSetKind kind, IReadOnlyList<CertificateName> names)
    {
        if (names.Count < kind.MinNames || names.Count > kind.MaxNames)
        {
            return kind.MinNames == kind.MaxNames
                ? $"Give exactly {kind.MinNames} subject alternative names."
                : $"Give {kind.MinNames} to {kind.MaxNames} subject alternative names.";
        }

        foreach (var name in names)
        {
            if (Problem(kind, name) is { } problem)
            {
                return problem;
            }
        }

        if (names.GroupBy(name => (name.Type, name.Value)).FirstOrDefault(group => group.Count() > 1) is { } twice)
        {
            return $"\"{twice.Key.Value}\" is given twice.";
        }

        return kind.RequiredNameTypes.FirstOrDefault(type => names.All(name => name.Type != type)) is { } missing
            ? $"This set needs at least one name of the kind \"{missing}\"."
            : null;
    }

    /// <summary>What is wrong with one name; null when it will do.</summary>
    public static string? Problem(CertificateSetKind kind, CertificateName name)
    {
        var value = name.Value ?? string.Empty;

        if (!kind.NameTypes.Contains(name.Type))
        {
            return $"This set takes no names of the kind \"{name.Type}\".";
        }

        if (value.Length is 0 or > MaxLength || value.Any(letter => char.IsWhiteSpace(letter) || char.IsControl(letter)))
        {
            return "A subject alternative name is a single word without spaces.";
        }

        return name.Type switch
        {
            Uri when !System.Uri.TryCreate(value, UriKind.Absolute, out _) => $"\"{value}\" is not a URI.",
            Uri when kind.UriPrefixes.Count > 0 && !kind.UriPrefixes.Any(prefix => value.StartsWith(prefix, StringComparison.Ordinal)) =>
                $"\"{value}\" does not start with {string.Join(" or ", kind.UriPrefixes)}.",
            Email when value.IndexOf('@') is <= 0 || value.IndexOf('@') == value.Length - 1 => $"\"{value}\" is not an email address.",
            _ => null
        };
    }

    /// <summary>
    /// The name a certificate made wrong on purpose will carry, by the certificate service's pattern. The
    /// certificate service makes the real one; this is for showing a person what to expect.
    /// </summary>
    public static string Preview(CertificateSetNamePatterns? patterns, CertificateName name)
    {
        var pattern = name.Type switch
        {
            Uri => patterns?.Uri,
            Dns => patterns?.Dns,
            Email => patterns?.Email,
            _ => null
        };

        if (string.IsNullOrEmpty(pattern))
        {
            return name.Value;
        }

        var at = name.Value.IndexOf('@');

        return pattern
            .Replace("{name}", name.Value)
            .Replace("{local}", at > 0 ? name.Value[..at] : name.Value)
            .Replace("{domain}", at > 0 ? name.Value[(at + 1)..] : string.Empty);
    }
}
