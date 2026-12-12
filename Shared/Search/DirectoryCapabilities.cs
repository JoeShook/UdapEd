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
    /// Searches this directory refuses on their own ("requires a co-selective parameter"), keyed "resource.param".
    /// A CapabilityStatement can't say so; they're known for the CMS NPD and learned from a 400 for others.
    /// </summary>
    private readonly HashSet<string> _needsCoSelective = new(StringComparer.Ordinal);

    /// <summary>What the CMS NPD answers 400 to without a second parameter (measured 2026-12-10).</summary>
    private static readonly string[] CmsNeedsCoSelective = ["PractitionerRole.network", "HealthcareService.network"];

    /// <summary>True when the directory refuses this reference search unless another parameter narrows it.</summary>
    public bool NeedsCoSelective(string resource, string param) => _needsCoSelective.Contains($"{resource}.{param}");

    /// <summary>Records a search the directory refused on its own, so it isn't offered bare again.</summary>
    public void MarkNeedsCoSelective(string resource, string param) => _needsCoSelective.Add($"{resource}.{param}");

    /// <summary>The 400 a directory gives for a search that needs a second parameter: the CMS NPD's wording.</summary>
    public static bool IsCoSelectiveRefusal(string? error) =>
        error?.Contains("co-selective parameter", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>
    /// Reference parameters the NDH IG adds to the base FHIR spec, with the resource each one points to.
    /// </summary>
    private static readonly Dictionary<(string Resource, string Param), string> NdhReferenceTargets = new()
    {
        [("PractitionerRole", "network")] = "Organization",
        [("PractitionerRole", "new-patient-from-network")] = "Organization",
        [("HealthcareService", "network")] = "Organization",
        [("HealthcareService", "new-patient-from-network")] = "Organization",
        [("Location", "new-patient-from-network")] = "Organization",
        [("InsurancePlan", "network")] = "Organization",
    };

    /// <summary>
    /// Every search parameter, on any resource this directory serves, that can point at a resource of the given
    /// type: the searches that answer "what refers to this?" (InsurancePlan?network=Organization/x).
    /// </summary>
    public IReadOnlyList<(string Resource, string Param)> ReferencesTo(string type) =>
        Resources
            .SelectMany(resource => SearchParamsFor(resource)
                .Where(param => CanPointTo(resource, param, type))
                .Select(param => (resource, param)))
            .ToList();

    private static bool CanPointTo(string resource, string param, string type) =>
        NdhReferenceTargets.TryGetValue((resource, param), out var ndhTarget)
            ? ndhTarget == type
            : SpecReferenceTargets.Value[(resource, param)].Contains(type);

    /// <summary>
    /// Whether the directory itself advertises a search parameter ("param"), include ("include") or reverse
    /// include ("revinclude"). True for everything when no directory CapabilityStatement was read. A chained
    /// parameter such as <c>practitioner.family</c> counts when both of its halves are advertised.
    /// </summary>
    public bool IsAdvertised(string kind, string? resource, string value)
    {
        if (Source == null)
        {
            return true;
        }

        if (kind == "param" && value.IndexOf('.') is var dot and > 0
            && ChainTarget(resource, value[..dot]) is { } target)
        {
            return _advertised.Contains($"param|{resource}|{value[..dot]}")
                   && _advertised.Contains($"param|{target}|{value[(dot + 1)..]}");
        }

        return _advertised.Contains($"{kind}|{resource}|{value}");
    }

    /// <summary>
    /// The resource a reference search parameter points to, from the FHIR spec or the NDH IG. Null when the
    /// parameter isn't a reference, or when it can point to more than one resource this directory serves
    /// (chaining those needs a type, as in <c>subject:Patient.name</c>).
    /// </summary>
    public string? ChainTarget(string? resource, string param)
    {
        if (resource == null)
        {
            return null;
        }

        if (NdhReferenceTargets.TryGetValue((resource, param), out var ndhTarget))
        {
            return ndhTarget;
        }

        var targets = SpecReferenceTargets.Value[(resource, param)]
            .Where(t => Resources.Contains(t))
            .ToList();

        return targets.Count == 1 ? targets[0] : null;
    }

    /// <summary>The FHIR spec's reference search parameters and the resources each one can point to.</summary>
    private static readonly Lazy<ILookup<(string Resource, string Param), string>> SpecReferenceTargets = new(() =>
        ModelInfo.SearchParameters
            .Where(sp => sp.Type == SearchParamType.Reference && sp.Resource != null && sp.Code != null)
            .SelectMany(sp => (sp.Target ?? []).Select(t => (Key: (sp.Resource!, sp.Code!),
                Target: Hl7.Fhir.Utility.EnumUtility.GetLiteral(t))))
            .Where(x => x.Target != null)
            .Distinct()
            .ToLookup(x => x.Key, x => x.Target!));

    /// <summary>
    /// Chained parameters for a resource, such as <c>practitioner.family</c> on PractitionerRole: each reference
    /// parameter offered on it, joined to each parameter offered on the resource it points to.
    /// </summary>
    public IReadOnlyList<string> ChainedParamsFor(string? resource) =>
        SearchParamsFor(resource)
            .Select(param => (Param: param, Target: ChainTarget(resource, param)))
            .Where(p => p.Target != null)
            .SelectMany(p => SearchParamsFor(p.Target)
                .Where(targetParam => !targetParam.StartsWith('_'))
                .Select(targetParam => $"{p.Param}.{targetParam}"))
            .ToList();

    public IReadOnlyList<string> SearchParamsFor(string? resource) => Lookup(SearchParams, resource);
    public IReadOnlyList<string> IncludesFor(string? resource) => Lookup(Includes, resource);
    public IReadOnlyList<string> RevIncludesFor(string? resource) => Lookup(RevIncludes, resource);

    public static DirectoryCapabilities From(CapabilityStatement capabilityStatement, string source)
    {
        var capabilities = new DirectoryCapabilities { Source = source };

        if (source.Contains("directory.cms.gov", StringComparison.OrdinalIgnoreCase))
        {
            capabilities._needsCoSelective.UnionWith(CmsNeedsCoSelective);
        }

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
        merged._needsCoSelective.UnionWith(_needsCoSelective);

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
