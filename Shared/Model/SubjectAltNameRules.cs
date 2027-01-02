#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;

namespace UdapEd.Shared.Model;

/// <summary>
/// The subject alternative name of a person's own certificate: what the page suggests, and what UdapEd takes.
/// The page and the server both ask here, so they cannot disagree. Whether a name is allowed is for the
/// certificate service to say; this only says whether it is a URI at all.
/// </summary>
public static class SubjectAltNameRules
{
    public const int MaxLength = 256;

    /// <summary>The most names one certificate asked for here carries.</summary>
    public const int MaxNames = 10;

    /// <summary>
    /// The name the page suggests: the prefix followed by the certificate's name in lower case, with a hyphen
    /// for each run of anything else that is not a letter or a digit; an apostrophe is dropped. "My laptop" gives ".../my-laptop". Nothing is
    /// suggested until there is both a prefix and something of the name to use.
    /// </summary>
    public static string? Suggest(string? prefix, string? label)
    {
        if (string.IsNullOrWhiteSpace(prefix))
        {
            return null;
        }

        var slug = Slug(label);

        return slug.Length == 0 ? null : prefix + slug;
    }

    /// <summary>Why UdapEd does not take this name, in one sentence; null when it does.</summary>
    public static string? Problem(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return "Give the certificate a subject alternative name.";
        }

        if (name.Length > MaxLength)
        {
            return $"A subject alternative name here is at most {MaxLength} characters.";
        }

        if (name.Any(character => char.IsWhiteSpace(character) || char.IsControl(character)))
        {
            return "A subject alternative name has no spaces in it.";
        }

        return Uri.TryCreate(name, UriKind.Absolute, out _)
            ? null
            : "A subject alternative name is a URI, for example https://client.example/my-app or urn:oid:2.999.1.";
    }

    /// <summary>Why UdapEd does not take these names for one certificate, in one sentence; null when it does.</summary>
    public static string? Problem(IReadOnlyList<string>? names)
    {
        if (names == null || names.Count == 0)
        {
            return Problem((string?)null);
        }

        if (names.Count > MaxNames)
        {
            return $"A certificate here carries at most {MaxNames} subject alternative names.";
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var name in names)
        {
            if (Problem(name) is { } unusable)
            {
                return unusable;
            }

            if (!seen.Add(name))
            {
                return $"\"{name}\" is given twice.";
            }
        }

        return null;
    }

    /// <summary>
    /// The names a community's convention gives one holder: what they all start with, a separator, and one ending
    /// each, in the order of the endings. A TEFCA client is named once for each exchange purpose it acts under:
    /// "urn:oid:2.999" with "T-TREAT" gives "urn:oid:2.999#T-TREAT".
    /// </summary>
    public static IEnumerable<string> WithEndings(string? start, IEnumerable<string> endings, string separator = "#")
    {
        var trimmed = (start ?? string.Empty).Trim();

        return trimmed.Length == 0 ? [] : endings.Select(ending => $"{trimmed}{separator}{ending}");
    }

    private static string Slug(string? label)
    {
        var slug = new StringBuilder();

        foreach (var character in (label ?? string.Empty).Trim().ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(character))
            {
                slug.Append(character);
            }
            else if (character is '\'' or '\u2019')
            {
                // An apostrophe joins: "Joe's" gives "joes".
            }
            else if (slug.Length > 0 && slug[^1] != '-')
            {
                slug.Append('-');
            }
        }

        return slug.ToString().TrimEnd('-');
    }
}
