#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using UdapEd.Shared.Services.Search;

namespace UdapEd.Shared.Search;

/// <summary>
/// The resources, search parameters, includes and reverse includes the Directory page offers. Read from the
/// directory's own CapabilityStatement, then topped up with the NDH IG's, because directories honor more than
/// they advertise (the CMS NPD answers <c>_include=Organization:endpoint</c> without listing it).
/// </summary>
public sealed class DirectoryCapabilities
{
    public static readonly IReadOnlyList<string> DefaultResources =
    [
        "Organization", "Practitioner", "PractitionerRole", "Endpoint", "Location", "HealthcareService",
        "OrganizationAffiliation", "InsurancePlan"
    ];

    public List<string> Resources { get; } = [];
    public Dictionary<string, List<string>> SearchParams { get; } = new();
    public Dictionary<string, List<string>> Includes { get; } = new();
    public Dictionary<string, List<string>> RevIncludes { get; } = new();

    /// <summary>Where the directory-specific part came from; null when only the NDH IG is known.</summary>
    public string? Source { get; private init; }

    /// <summary>Entries the directory's own CapabilityStatement lists, keyed "kind|resource|value".</summary>
    private readonly HashSet<string> _advertised = new(StringComparer.Ordinal);

    /// <summary>
    /// Whether the directory itself advertises a search parameter ("param"), include ("include") or reverse
    /// include ("revinclude"). True for everything when no directory CapabilityStatement was read.
    /// </summary>
    public bool IsAdvertised(string kind, string? resource, string value) =>
        Source == null || _advertised.Contains($"{kind}|{resource}|{value}");

    public IReadOnlyList<string> SearchParamsFor(string? resource) => Lookup(SearchParams, resource);
    public IReadOnlyList<string> IncludesFor(string? resource) => Lookup(Includes, resource);
    public IReadOnlyList<string> RevIncludesFor(string? resource) => Lookup(RevIncludes, resource);

    public static DirectoryCapabilities From(CapabilityStatement capabilityStatement, string source)
    {
        var capabilities = new DirectoryCapabilities { Source = source };

        foreach (var resource in capabilityStatement.Rest.SelectMany(r => r.Resource))
        {
            if (string.IsNullOrEmpty(resource.Type))
            {
                continue;
            }

            capabilities.Add(resource.Type,
                resource.SearchParam.Select(p => p.Name),
                resource.SearchInclude,
                resource.SearchRevInclude);
        }

        return capabilities;
    }

    public static DirectoryCapabilities From(ICapabilityLookup lookup)
    {
        var capabilities = new DirectoryCapabilities();

        foreach (var map in lookup.SearchParamMap)
        {
            capabilities.Add(map.Resource,
                map.ParamDefinitions?.Select(d => d.Code) ?? [],
                lookup.IncludeMap.GetValueOrDefault(map.Resource) ?? [],
                lookup.ReverseIncludeMap.GetValueOrDefault(map.Resource) ?? []);
        }

        return capabilities;
    }

    /// <summary>
    /// This directory's capabilities first, then anything the fallback adds for the same resources. The resource
    /// list stays the directory's own when it published one.
    /// </summary>
    public DirectoryCapabilities MergedWith(DirectoryCapabilities fallback)
    {
        var merged = new DirectoryCapabilities { Source = Source };

        foreach (var resource in Resources)
        {
            merged.Add(resource, SearchParamsFor(resource), IncludesFor(resource), RevIncludesFor(resource));
        }

        merged._advertised.UnionWith(Source == null ? [] : AllEntries());

        foreach (var resource in fallback.Resources)
        {
            if (Resources.Count > 0 && !Resources.Contains(resource))
            {
                continue;
            }

            merged.Add(resource, fallback.SearchParamsFor(resource), fallback.IncludesFor(resource),
                fallback.RevIncludesFor(resource));
        }

        return merged;
    }

    private IEnumerable<string> AllEntries() =>
        SearchParams.SelectMany(kv => kv.Value.Select(v => $"param|{kv.Key}|{v}"))
            .Concat(Includes.SelectMany(kv => kv.Value.Select(v => $"include|{kv.Key}|{v}")))
            .Concat(RevIncludes.SelectMany(kv => kv.Value.Select(v => $"revinclude|{kv.Key}|{v}")));

    private void Add(string resource, IEnumerable<string?> searchParams, IEnumerable<string?> includes,
        IEnumerable<string?> revIncludes)
    {
        if (!Resources.Contains(resource))
        {
            Resources.Add(resource);
        }

        Append(SearchParams, resource, searchParams);
        Append(Includes, resource, includes);
        Append(RevIncludes, resource, revIncludes);
    }

    private static void Append(Dictionary<string, List<string>> map, string resource, IEnumerable<string?> values)
    {
        if (!map.TryGetValue(resource, out var list))
        {
            list = [];
            map[resource] = list;
        }

        foreach (var value in values)
        {
            if (!string.IsNullOrWhiteSpace(value) && !list.Contains(value))
            {
                list.Add(value);
            }
        }
    }

    private static IReadOnlyList<string> Lookup(Dictionary<string, List<string>> map, string? resource) =>
        resource != null && map.TryGetValue(resource, out var list) ? list : [];
}
