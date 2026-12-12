#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;

namespace UdapEd.Shared.Search;

/// <summary>
/// One page of directory search results, indexed so that references resolve to the resources in the Bundle.
/// Endpoints are linked in both directions: forward (<c>Organization.endpoint</c>, <c>PractitionerRole.endpoint</c>,
/// ...) and backward (<c>Endpoint.managingOrganization</c>). Directories differ in which side they fill in: the
/// CMS NPD only fills the forward side.
/// </summary>
public sealed class DirectoryBundle
{
    public const string NpiSystem = "http://hl7.org/fhir/sid/us-npi";

    private readonly Dictionary<string, Resource> _byReference = new(StringComparer.Ordinal);
    private readonly List<Resource> _resources = [];

    public DirectoryBundle(Bundle bundle, string? searchedResource)
    {
        foreach (var entry in bundle.Entry.Where(e => e.Resource != null))
        {
            var resource = entry.Resource;
            _resources.Add(resource);
            _byReference.TryAdd(Reference(resource), resource);

            if (!string.IsNullOrEmpty(entry.FullUrl))
            {
                _byReference.TryAdd(entry.FullUrl, resource);
            }
        }

        var anyMode = bundle.Entry.Any(e => e.Search?.Mode != null);
        Matches = bundle.Entry
            .Where(e => e.Resource != null && e.Resource is not OperationOutcome)
            .Where(e => anyMode
                ? e.Search?.Mode == Bundle.SearchEntryMode.Match
                : e.Resource.TypeName == searchedResource)
            .Select(e => e.Resource)
            .ToList();

        Total = bundle.Total;
        EntryCount = bundle.Entry.Count;
        NextUrl = LinkUrl(bundle, "next");
        PreviousUrl = LinkUrl(bundle, "previous") ?? LinkUrl(bundle, "prev");
        FirstUrl = LinkUrl(bundle, "first");
    }

    public IReadOnlyList<Resource> Matches { get; }
    public int? Total { get; }
    /// <summary>All entries on the page: matches, includes and outcomes.</summary>
    public int EntryCount { get; }
    public string? NextUrl { get; }
    public string? PreviousUrl { get; }
    public string? FirstUrl { get; }

    public static string Reference(Resource resource) => $"{resource.TypeName}/{resource.Id}";

    /// <summary>
    /// Resolves a relative (<c>Endpoint/123</c>) or absolute reference against the Bundle. Absolute references
    /// fall back to their last two path segments, since servers mix the two forms.
    /// </summary>
    public Resource? Resolve(string? reference)
    {
        if (string.IsNullOrEmpty(reference))
        {
            return null;
        }

        if (_byReference.TryGetValue(reference, out var resource))
        {
            return resource;
        }

        var relative = RelativeReference(reference);
        return relative != null && _byReference.TryGetValue(relative, out resource) ? resource : null;
    }

    /// <summary>The endpoints a resource points at that are in the Bundle, plus the references that are not.</summary>
    public (List<Endpoint> Resolved, List<string> Unresolved) EndpointsOf(Resource resource)
    {
        var resolved = new List<Endpoint>();
        var unresolved = new List<string>();

        foreach (var reference in EndpointReferences(resource))
        {
            if (Resolve(reference) is Endpoint endpoint)
            {
                resolved.Add(endpoint);
            }
            else
            {
                unresolved.Add(reference);
            }
        }

        var self = Reference(resource);
        resolved.AddRange(_resources.OfType<Endpoint>()
            .Where(e => SameReference(e.ManagingOrganization?.Reference, self)));

        return (resolved.DistinctBy(e => e.Id).ToList(), unresolved.Distinct().ToList());
    }

    /// <summary>
    /// Non-Endpoint resources in the Bundle that are related to a match: the ones it references
    /// (PractitionerRole.practitioner, Organization.partOf) and the ones that reference it (a _revinclude).
    /// </summary>
    public IEnumerable<(string Relation, Resource Resource)> RelatedTo(Resource match)
    {
        var self = Reference(match);
        var seen = new HashSet<string> { self };

        foreach (var (path, reference) in References(match))
        {
            if (path == "endpoint" || Resolve(reference) is not { } target || target is Endpoint)
            {
                continue;
            }

            if (seen.Add(Reference(target)))
            {
                yield return (path, target);
            }
        }

        foreach (var other in _resources.Where(r => r is not Endpoint && !Matches.Contains(r)))
        {
            var back = References(other).FirstOrDefault(r => SameReference(r.Reference, self));

            if (back.Reference != null && seen.Add(Reference(other)))
            {
                yield return ($"{other.TypeName}.{back.Path}", other);
            }
        }
    }

    /// <summary>
    /// Networks a match points to that aren't in the Bundle. NDH carries them in extensions
    /// (<c>base-ext-network-reference</c>, and <c>fromNetwork</c> inside <c>base-ext-newpatients</c>), and the
    /// CMS NPD ignores <c>_include=PractitionerRole:network</c>, so they're read one by one to be named.
    /// </summary>
    public IEnumerable<(string Relation, string Reference)> NetworksNotIncluded(Resource match) =>
        References(match)
            .Where(r => r.Path is NetworkLabel or NewPatientsLabel && Resolve(r.Reference) == null)
            .DistinctBy(r => (r.Path, r.Reference));

    /// <summary>How the network extensions are labelled on result rows.</summary>
    public const string NetworkLabel = "network";
    public const string NewPatientsLabel = "new patients from network";

    public string DisplayName(Resource resource)
    {
        var name = resource switch
        {
            Organization o => o.Name,
            Practitioner p => HumanName(p.Name.FirstOrDefault()),
            PractitionerRole role => Join(
                role.Practitioner?.Display ?? (Resolve(role.Practitioner?.Reference) is Practitioner p
                    ? HumanName(p.Name.FirstOrDefault()) : null),
                role.Organization?.Display ?? (Resolve(role.Organization?.Reference) as Organization)?.Name,
                CodeText(role.Code.FirstOrDefault())),
            OrganizationAffiliation affiliation => Join(
                affiliation.ParticipatingOrganization?.Display
                ?? (Resolve(affiliation.ParticipatingOrganization?.Reference) as Organization)?.Name,
                CodeText(affiliation.Code.FirstOrDefault())),
            Location l => l.Name,
            HealthcareService h => h.Name,
            InsurancePlan i => i.Name,
            Endpoint e => e.Name ?? e.Address,
            _ => null
        };

        return string.IsNullOrWhiteSpace(name) ? Reference(resource) : name;
    }

    /// <summary>NPIs carried by a resource, for display next to its name.</summary>
    public static IEnumerable<string> Npis(Resource resource)
    {
        var identifiers = resource switch
        {
            Organization o => o.Identifier,
            Practitioner p => p.Identifier,
            PractitionerRole r => r.Identifier,
            Location l => l.Identifier,
            _ => []
        };

        return identifiers.Where(i => i.System == NpiSystem && !string.IsNullOrEmpty(i.Value)).Select(i => i.Value);
    }

    private static IEnumerable<string> EndpointReferences(Resource resource) =>
        References(resource).Where(r => r.Path == "endpoint").Select(r => r.Reference);

    /// <summary>
    /// The references in a resource, labelled by the top-level element they sit in. References inside an
    /// extension are labelled by the extension's name (NDH carries PractitionerRole's network that way, in
    /// <c>base-ext-network-reference</c>). Contained resources are skipped.
    /// </summary>
    private static IEnumerable<(string Path, string Reference)> References(Base node, string? path = null)
    {
        foreach (var child in node.NamedChildren())
        {
            var label = child.Value is Extension extension
                ? ExtensionLabel(extension.Url) ?? child.ElementName
                : path ?? child.ElementName;

            switch (child.Value)
            {
                case ResourceReference { Reference: { Length: > 0 } reference }:
                    yield return (label, reference);
                    break;
                case Resource:
                case PrimitiveType:
                    break;
                case Base nested:
                    foreach (var found in References(nested, label))
                    {
                        yield return found;
                    }
                    break;
            }
        }
    }

    /// <summary>
    /// A row label for a reference inside an extension: its name without NDH's prefix, and the two network
    /// extensions in plain words.
    /// </summary>
    private static string? ExtensionLabel(string? url) =>
        url?.Split('/').LastOrDefault()?.Replace("base-ext-", string.Empty) switch
        {
            null => null,
            "network-reference" => NetworkLabel,
            "fromNetwork" => NewPatientsLabel,
            var name => name
        };

    private static bool SameReference(string? reference, string relative) =>
        reference != null && (reference == relative || RelativeReference(reference) == relative);

    private static string? RelativeReference(string reference)
    {
        var parts = reference.Split('?')[0].TrimEnd('/').Split('/');

        if (parts.Length >= 4 && parts[^2] == "_history")
        {
            parts = parts[..^2];
        }

        return parts.Length >= 2 ? $"{parts[^2]}/{parts[^1]}" : null;
    }

    private static string? LinkUrl(Bundle bundle, string relation) =>
        bundle.Link.FirstOrDefault(l => l.Relation == relation)?.Url;

    private static string? HumanName(HumanName? name)
    {
        if (name == null)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(name.Text))
        {
            return name.Text;
        }

        return JoinWith(" ", name.Prefix.Concat(name.Given).Append(name.Family).Concat(name.Suffix).ToArray());
    }

    private static string? CodeText(CodeableConcept? concept) =>
        concept?.Text ?? concept?.Coding.Select(c => c.Display ?? c.Code).FirstOrDefault(c => c != null);

    private static string? Join(params string?[] parts) => JoinWith(" · ", parts);

    private static string? JoinWith(string separator, string?[] parts)
    {
        var present = parts.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        return present.Count == 0 ? null : string.Join(separator, present);
    }
}
