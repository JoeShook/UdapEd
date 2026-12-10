#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Hl7.Fhir.Model;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Search;

public enum VersionCheckState
{
    /// <summary>ETag carries the resource's meta.versionId.</summary>
    Matches,
    /// <summary>The resource has a versionId but the response has no ETag.</summary>
    MissingETag,
    /// <summary>ETag and meta.versionId disagree.</summary>
    Mismatch,
    /// <summary>The resource carries no versionId, so there is nothing to compare.</summary>
    Unversioned
}

public sealed record VersionCheck(VersionCheckState State, string Text);

/// <summary>
/// A read by id on the Directory page: <c>GET [base]/[type]/[id]</c>, or a version read
/// <c>GET [base]/[type]/[id]/_history/[vid]</c>. Parses what is typed or pasted, and checks the answer's ETag.
/// </summary>
public static partial class DirectoryRead
{
    /// <summary>What a read names. Base and type are null when the input did not say; the page fills them in.</summary>
    public sealed record Target(string? BaseUrl, string? ResourceName, string Id, string? VersionId);

    /// <summary>FHIR ids: 1 to 64 of letters, digits, '-' and '.'.</summary>
    public static bool IsId(string? value) => value != null && IdPattern().IsMatch(value);

    /// <summary>
    /// Reads an id, <c>Endpoint/{id}</c>, <c>Endpoint/{id}/_history/{vid}</c> or a full resource URL. Null when it
    /// names no resource.
    /// </summary>
    public static Target? Parse(string? input)
    {
        var text = (input ?? string.Empty).Trim();

        if (text.StartsWith("GET ", StringComparison.OrdinalIgnoreCase))
        {
            text = text[4..].Trim();
        }

        var cut = text.IndexOfAny(['?', '#']);
        if (cut >= 0)
        {
            text = text[..cut];
        }

        string? origin = null;
        var path = text;

        if (Uri.TryCreate(text, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
        {
            origin = uri.GetLeftPart(UriPartial.Authority);
            path = text[origin.Length..];
        }

        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);

        // The last Type/id pair, so a base path that itself contains a capitalized segment still works.
        for (var i = segments.Length - 2; i >= 0; i--)
        {
            if (!DirectoryQuery.IsResourceName(segments[i]) || !IsId(segments[i + 1]))
            {
                continue;
            }

            var rest = segments.Length - (i + 2);
            string? versionId = null;

            if (rest == 2 && segments[i + 2] == "_history" && IsId(segments[i + 3]))
            {
                versionId = segments[i + 3];
            }
            else if (rest != 0)
            {
                continue;
            }

            var baseUrl = origin == null
                ? null
                : origin + (i == 0 ? string.Empty : "/" + string.Join('/', segments[..i]));

            return new Target(baseUrl, segments[i], segments[i + 1], versionId);
        }

        // A lone id. A lone type name ("Endpoint") names no resource; an id spelled like one can be typed as Type/id.
        return origin == null && segments.Length == 1 && IsId(segments[0]) && !DirectoryQuery.IsResourceName(segments[0])
            ? new Target(null, null, segments[0], null)
            : null;
    }

    public static string Url(string baseUrl, string resourceName, string id, string? versionId)
    {
        var url = $"{baseUrl.Trim().TrimEnd('/')}/{resourceName}/{id}";
        return string.IsNullOrWhiteSpace(versionId) ? url : $"{url}/_history/{versionId.Trim()}";
    }

    /// <summary>
    /// The request for one resource plus what it references or what references it. A read returns the resource alone,
    /// with nowhere to put more, so <c>_include</c> and <c>_revinclude</c> only work on a search; <c>_id</c> makes that
    /// search match exactly the resource the read would return. A version read has no such search (<c>_id</c> matches
    /// the current version), so a version, or no includes, gives the plain read.
    /// </summary>
    public static string Url(string baseUrl, string resourceName, string id, string? versionId,
        IEnumerable<string>? includes, IEnumerable<string>? revIncludes)
    {
        var parameters = (includes ?? []).Select(include => $"_include={include}")
            .Concat((revIncludes ?? []).Select(revInclude => $"_revinclude={revInclude}"))
            .ToList();

        return !string.IsNullOrWhiteSpace(versionId) || parameters.Count == 0
            ? Url(baseUrl, resourceName, id, versionId)
            : $"{baseUrl.Trim().TrimEnd('/')}/{resourceName}?_id={id}&{string.Join('&', parameters)}";
    }

    /// <summary>True when the URL is the search by <c>_id</c> that stands in for a read with includes.</summary>
    public static bool IsSearchById(string url) => url.Contains("?_id=", StringComparison.Ordinal);

    /// <summary>The version an ETag names: <c>W/"3"</c> and <c>"3"</c> both give <c>3</c>.</summary>
    public static string? ETagVersion(string? etag)
    {
        if (string.IsNullOrWhiteSpace(etag))
        {
            return null;
        }

        var value = etag.Trim();

        if (value.StartsWith("W/", StringComparison.OrdinalIgnoreCase))
        {
            value = value[2..];
        }

        return value.Trim('"');
    }

    /// <summary>
    /// FHIR asks a server that keeps versions to return <c>ETag: W/"[versionId]"</c> on a read, so clients can make
    /// conditional requests. Compares it with the resource's <c>meta.versionId</c>.
    /// </summary>
    public static VersionCheck CheckVersion(IncomingResponseInfo? response, Resource resource)
    {
        var etag = response?.Header("ETag");
        var versionId = resource.Meta?.VersionId;

        if (string.IsNullOrEmpty(versionId))
        {
            return etag == null
                ? new VersionCheck(VersionCheckState.Unversioned, "no versionId, no ETag")
                : new VersionCheck(VersionCheckState.Unversioned, $"ETag {etag}, no versionId");
        }

        if (etag == null)
        {
            return new VersionCheck(VersionCheckState.MissingETag, $"no ETag (versionId {versionId})");
        }

        return ETagVersion(etag) == versionId
            ? new VersionCheck(VersionCheckState.Matches, $"ETag {etag}")
            : new VersionCheck(VersionCheckState.Mismatch, $"ETag {etag} ≠ versionId {versionId}");
    }

    [GeneratedRegex("^[A-Za-z0-9\\-\\.]{1,64}$")]
    private static partial Regex IdPattern();
}
