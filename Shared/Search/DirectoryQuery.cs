#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Search;

/// <summary>
/// Turns what a user types or pastes into the Directory page's GET box into a search URL. Accepts a bare query
/// (<c>name=mayo</c>), a resource-relative query (<c>Organization?name=mayo</c>) or a full URL copied from a
/// directory's documentation (<c>https://directory.cms.gov/fhir/Organization?name=mayo</c>).
/// </summary>
public static class DirectoryQuery
{
    public sealed record Parsed(string? BaseUrl, string? ResourceName, string Query);

    public static Parsed Parse(string? input)
    {
        var text = (input ?? string.Empty).Trim();

        if (text.StartsWith("GET ", StringComparison.OrdinalIgnoreCase))
        {
            text = text[4..].Trim();
        }

        var queryStart = text.IndexOf('?');
        var path = queryStart >= 0 ? text[..queryStart] : text;
        var query = queryStart >= 0 ? text[(queryStart + 1)..] : string.Empty;

        if (Uri.TryCreate(path, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
        {
            var trimmed = path.TrimEnd('/');
            var lastSlash = trimmed.LastIndexOf('/');
            var lastSegment = lastSlash >= 0 ? trimmed[(lastSlash + 1)..] : string.Empty;

            return IsResourceName(lastSegment) && lastSlash > uri.GetLeftPart(UriPartial.Authority).Length
                ? new Parsed(trimmed[..lastSlash], lastSegment, query)
                : new Parsed(trimmed, null, query);
        }

        var relative = path.Trim('/');

        if (queryStart >= 0)
        {
            return IsResourceName(relative)
                ? new Parsed(null, relative, query)
                : new Parsed(null, null, relative.Length == 0 ? query : text);
        }

        // No '?': a lone resource name, or a query without one ("name=mayo").
        return IsResourceName(relative) ? new Parsed(null, relative, string.Empty) : new Parsed(null, null, text);
    }

    /// <summary>
    /// Builds the query string for the parameters, includes and page size. Values are percent-encoded except
    /// for the characters FHIR search gives meaning to (<c>|</c> token separators, <c>,</c> OR lists, <c>:</c>).
    /// </summary>
    public static string Build(IEnumerable<(string Name, string? Modifier, string? Value)> parameters,
        IEnumerable<string> includes, IEnumerable<string> revIncludes, int? count)
    {
        var parts = new List<string>();

        foreach (var (name, modifier, value) in parameters)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            var key = string.IsNullOrEmpty(modifier) ? name.Trim() : $"{name.Trim()}:{modifier}";
            parts.Add($"{key}={EscapeValue(value)}");
        }

        parts.AddRange(includes.Select(i => $"_include={i}"));
        parts.AddRange(revIncludes.Select(i => $"_revinclude={i}"));

        if (count is > 0)
        {
            parts.Add($"_count={count}");
        }

        return string.Join('&', parts);
    }

    public static string EscapeValue(string? value) =>
        Uri.EscapeDataString(value ?? string.Empty)
            .Replace("%7C", "|", StringComparison.OrdinalIgnoreCase)
            .Replace("%2C", ",", StringComparison.OrdinalIgnoreCase)
            .Replace("%3A", ":", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Search URL for a base, resource and query. A query that already holds a full URL (a Bundle paging link)
    /// is returned as is.
    /// </summary>
    public static string Url(string baseUrl, string resourceName, string? query)
    {
        var url = $"{baseUrl.Trim().TrimEnd('/')}/{resourceName.Trim()}";
        return string.IsNullOrWhiteSpace(query) ? url : $"{url}?{query.Trim().TrimStart('?')}";
    }

    /// <summary>FHIR resource type names are PascalCase letters, e.g. Organization or PractitionerRole.</summary>
    public static bool IsResourceName(string? segment) =>
        !string.IsNullOrEmpty(segment) && char.IsUpper(segment[0]) && segment.All(char.IsAsciiLetter);
}
