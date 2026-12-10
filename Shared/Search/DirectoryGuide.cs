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

/// <summary>A search that finds what refers to a resource, ready to run against the directory.</summary>
/// <param name="Resource">The resource type searched, e.g. InsurancePlan.</param>
/// <param name="Param">The reference parameter that points back, e.g. network.</param>
/// <param name="Label">What the search finds, in plain words.</param>
/// <param name="Query">The relative query, e.g. InsurancePlan?network=Organization/123&amp;_count=50.</param>
/// <param name="Advertised">Whether the directory's CapabilityStatement lists the parameter.</param>
/// <param name="Note">Why the query isn't the plain reverse search, when the directory made it necessary.</param>
public sealed record Discovery(string Resource, string Param, string Label, string Query, bool Advertised, string? Note = null);

/// <summary>An explanation of a directory resource: the key fact to remember (if any) and the rest of the text.</summary>
public sealed record Explanation(string? KeyFact, string Text);

/// <summary>What a discovery search returned: the Bundle, or why there is none.</summary>
public sealed record DiscoveryResult(Bundle? Bundle, string? Error);

/// <summary>
/// Reads a directory resource the way someone who knows the NDH model would: what kind of thing it is, and which
/// searches lead from it to the rest of the directory. A network Organization barely describes itself; the plans,
/// roles and affiliations that point at it are what give it meaning.
/// </summary>
public static class DirectoryGuide
{
    private const string NetworkReferenceExtension = "base-ext-network-reference";

    /// <summary>
    /// What kind of Organization this is, from NDH's OrgTypeCS (or HL7's organization-type), read from a code or,
    /// as the CMS NPD sends it, from the type's text: ntwk, payer, provider, bus or null when unknown.
    /// </summary>
    public static string? OrganizationKind(Organization organization)
    {
        var values = organization.Type
            .SelectMany(t => t.Coding.Select(c => c.Code).Append(t.Text))
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v!.Trim().ToLowerInvariant())
            .ToList();

        if (values.Any(v => v is "ntwk" or "network"))
        {
            return "ntwk";
        }

        if (values.Any(v => v is "payer" or "pay" or "ins"))
        {
            return "payer";
        }

        if (values.Any(v => v is "prvgrp" or "fac" or "prov" or "atyprv"))
        {
            return "provider";
        }

        return values.Any(v => v is "bus") ? "bus" : null;
    }

    /// <summary>A role that only records network membership: no organization, no location, a network reference.</summary>
    public static bool IsNetworkOnlyRole(PractitionerRole role) =>
        role.Organization == null
        && role.Location.Count == 0
        && role.Extension.Any(e => e.Url?.EndsWith(NetworkReferenceExtension, StringComparison.Ordinal) == true);

    /// <summary>
    /// What this resource is and where its meaning lives, in plain words; null when there's nothing to add. The
    /// key fact, when there is one, is the line to remember about the NDH model (shown on its own, in bold).
    /// </summary>
    public static Explanation? Explain(Resource resource) => resource switch
    {
        Organization organization => OrganizationKind(organization) switch
        {
            "ntwk" => new Explanation("In NDH a network is an Organization of type ntwk.",
                "An insurance network: the practitioners and organizations a health plan covers. It says little " +
                "about itself; what it means comes from what points at it: the InsurancePlans that use it, and the " +
                "PractitionerRoles and OrganizationAffiliations of its members." +
                (organization.PartOf == null
                    ? " This directory doesn't say who runs it (NDH expects partOf), so look at the plans that use " +
                      "it: each plan's ownedBy is the insurer."
                    : string.Empty)),
            "payer" => new Explanation("In NDH a payer is an Organization of type payer.",
                "An insurer. Its health plans are the InsurancePlans it owns or administers, and each plan names the " +
                "networks of providers it covers."),
            "provider" => new Explanation("In NDH a provider group or facility is an Organization of type prvgrp or fac.",
                "A practice, group or facility. Its practitioners are the PractitionerRoles that point to it, its " +
                "sites are Locations, and how to exchange data with it is in its Endpoints. " +
                "OrganizationAffiliations link it to the networks and parent organizations it belongs to."),
            "bus" => new Explanation("In NDH a non-healthcare business is an Organization of type bus.",
                "A business that isn't a care provider, such as a health data network, an EHR vendor or a " +
                "clearinghouse."),
            _ => null
        },
        PractitionerRole role when IsNetworkOnlyRole(role) => new Explanation(
            "Network membership can sit on a role of its own: no organization, no location, just the network.",
            "This role records that the practitioner is in an insurance network, not where they work. Open the " +
            "network, then the plans that use it, to see which health plans list this practitioner."),
        PractitionerRole => new Explanation(null,
            "A role: one practitioner's work for one organization, at its locations, with specialties, phone " +
            "numbers and endpoints. A practitioner usually has several."),
        Practitioner => new Explanation(null,
            "A person who provides care. Where they work, for whom and in which networks isn't recorded here: " +
            "it's in the PractitionerRoles that point to them."),
        InsurancePlan => new Explanation(null,
            "A health plan product. ownedBy is the insurer, and network lists the provider networks it covers: " +
            "a practitioner is in-network when one of their roles points to one of those networks."),
        OrganizationAffiliation => new Explanation(null,
            "A link between two organizations: the primary one (often a network or a parent) and a participating " +
            "one (a member). code says what kind of link it is."),
        Location => new Explanation(null,
            "A place where care is given. Who works here and what's offered are in the PractitionerRoles and " +
            "HealthcareServices that point to it."),
        HealthcareService => new Explanation(null,
            "A service an organization offers at its locations, such as a clinic or a lab."),
        Endpoint => new Explanation(null,
            "A technical address for exchanging data, such as a FHIR server or a Direct address. The " +
            "organizations, roles and locations that use it point to it."),
        _ => null
    };

    /// <summary>
    /// The searches that find what refers to this resource, from the directory's own parameters: the ones it
    /// lists come first, then the most useful for this kind of resource.
    /// </summary>
    public static IReadOnlyList<Discovery> Discoveries(Resource resource, DirectoryCapabilities capabilities)
    {
        if (string.IsNullOrEmpty(resource.Id))
        {
            return [];
        }

        var self = $"{resource.TypeName}/{resource.Id}";
        var priority = Priority(resource);

        // An Organization of a known kind gets only the searches that can apply to that kind: a network never
        // has locations or practitioners of its own, a practice never has plans that use it as their network.
        var onlyRelevant = resource is Organization organization && OrganizationKind(organization) != null;

        return capabilities.ReferencesTo(resource.TypeName)
            .Where(r => !onlyRelevant || priority.Contains($"{r.Resource}.{r.Param}"))
            // A search the directory refuses on its own is offered only when a second parameter keeps its meaning.
            .Where(r => !capabilities.NeedsCoSelective(r.Resource, r.Param) || Narrowings.ContainsKey((r.Resource, r.Param)))
            .Select(r => capabilities.NeedsCoSelective(r.Resource, r.Param)
                ? new Discovery(r.Resource, r.Param, Narrowings[(r.Resource, r.Param)].Label,
                    Query(r.Resource, r.Param, self, capabilities, Narrowings[(r.Resource, r.Param)].Parameter),
                    capabilities.IsAdvertised("param", r.Resource, r.Param), Narrowings[(r.Resource, r.Param)].Note)
                : new Discovery(r.Resource, r.Param, Label(r.Resource, r.Param),
                    Query(r.Resource, r.Param, self, capabilities),
                    capabilities.IsAdvertised("param", r.Resource, r.Param)))
            .OrderByDescending(d => d.Advertised)
            .ThenBy(d => priority.IndexOf($"{d.Resource}.{d.Param}") is var i and >= 0 ? i : int.MaxValue)
            .ThenBy(d => d.Label, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// The second parameter that keeps a refused search meaningful. Roles that record only network membership have
    /// no organization, so <c>organization:missing=true</c> asks for exactly the practitioners a network lists. The
    /// CMS NPD accepts it as the co-selective parameter (about 10 s; location.address-state and
    /// practitioner.family are refused as too broad). Other refused searches have no such narrowing and aren't offered.
    /// </summary>
    private static readonly Dictionary<(string Resource, string Param), (string Parameter, string Label, string Note)> Narrowings = new()
    {
        [("PractitionerRole", "network")] = ("organization:missing=true", "Practitioners in this network",
            "This directory won't search by network on its own. organization:missing=true asks for the roles that " +
            "record only network membership, which is how a network lists its practitioners.")
    };

    private static readonly Dictionary<(string Resource, string Param), string> Labels = new()
    {
        [("InsurancePlan", "network")] = "Plans that use this network",
        [("InsurancePlan", "owned-by")] = "Plans this organization owns",
        [("InsurancePlan", "administered-by")] = "Plans this organization administers",
        [("PractitionerRole", "network")] = "Practitioner roles in this network",
        [("PractitionerRole", "new-patient-from-network")] = "Practitioner roles taking new patients from this network",
        [("PractitionerRole", "organization")] = "Practitioners who work here",
        [("PractitionerRole", "practitioner")] = "This practitioner's roles: where, for whom and in which networks",
        [("PractitionerRole", "location")] = "Practitioners at this location",
        [("PractitionerRole", "service")] = "Practitioners who provide this service",
        [("PractitionerRole", "endpoint")] = "Practitioner roles that use this endpoint",
        [("OrganizationAffiliation", "network")] = "Affiliations made through this network",
        [("OrganizationAffiliation", "primary-organization")] = "Organizations affiliated under this one",
        [("OrganizationAffiliation", "participating-organization")] = "Networks and organizations this one belongs to",
        [("HealthcareService", "organization")] = "Services this organization provides",
        [("HealthcareService", "network")] = "Services offered through this network",
        [("HealthcareService", "new-patient-from-network")] = "Services taking new patients from this network",
        [("HealthcareService", "location")] = "Services at this location",
        [("HealthcareService", "endpoint")] = "Services that use this endpoint",
        [("Location", "organization")] = "Locations this organization manages",
        [("Location", "partof")] = "Locations within this one",
        [("Location", "endpoint")] = "Locations that use this endpoint",
        [("Location", "new-patient-from-network")] = "Locations taking new patients from this network",
        [("Organization", "partof")] = "Organizations that are part of this one",
        [("Organization", "endpoint")] = "Organizations that use this endpoint",
        [("Endpoint", "organization")] = "Endpoints this organization manages",
    };

    private static string Label(string resource, string param) =>
        Labels.TryGetValue((resource, param), out var label) ? label : $"{resource} whose {param} points here";

    /// <summary>Includes that make the results readable: the plan's insurer, the role's practitioner.</summary>
    private static readonly Dictionary<string, string[]> ResultIncludes = new()
    {
        ["InsurancePlan"] = ["InsurancePlan:owned-by"],
        ["PractitionerRole"] = ["PractitionerRole:practitioner", "PractitionerRole:organization"],
        ["OrganizationAffiliation"] =
            ["OrganizationAffiliation:primary-organization", "OrganizationAffiliation:participating-organization"],
    };

    /// <summary>
    /// Searches the CMS NPD answers by scanning rather than from an index: new-patient-from-network takes about 8 s
    /// bare and 47 s with two includes, to return nothing. They go without includes; the dialog reads the few names
    /// it needs one by one.
    /// </summary>
    private static readonly HashSet<string> SlowParams = ["new-patient-from-network"];

    private static string Query(string resource, string param, string self, DirectoryCapabilities capabilities,
        string? narrowing = null)
    {
        // A narrowed search goes bare: the CMS NPD ignores _include=PractitionerRole:practitioner on it, yet takes
        // 24 s with it against 9 s without. The viewer reads the few practitioner names itself.
        var includes = (SlowParams.Contains(param) || narrowing != null ? [] : ResultIncludes.GetValueOrDefault(resource) ?? [])
            .Where(include => capabilities.IncludesFor(resource).Contains(include)
                              && capabilities.IsAdvertised("include", resource, include))
            .Select(include => $"&_include={include}");

        var narrowed = narrowing == null ? string.Empty : $"&{narrowing}";

        return $"{resource}?{param}={self}{narrowed}{string.Concat(includes)}&_count=50";
    }

    /// <summary>
    /// The searches worth offering, most useful first. For an Organization of a known kind this is also the whole
    /// list: the others can't match that kind.
    /// </summary>
    private static List<string> Priority(Resource resource) => resource switch
    {
        Organization organization => OrganizationKind(organization) switch
        {
            "ntwk" =>
            [
                "InsurancePlan.network", "OrganizationAffiliation.primary-organization",
                "OrganizationAffiliation.network", "PractitionerRole.network", "HealthcareService.network",
                "PractitionerRole.new-patient-from-network", "HealthcareService.new-patient-from-network",
                "Location.new-patient-from-network"
            ],
            "payer" =>
            [
                "InsurancePlan.owned-by", "InsurancePlan.administered-by",
                "OrganizationAffiliation.primary-organization", "OrganizationAffiliation.participating-organization",
                "Endpoint.organization", "Location.organization", "Organization.partof"
            ],
            "bus" =>
            [
                "Endpoint.organization", "OrganizationAffiliation.participating-organization",
                "OrganizationAffiliation.primary-organization", "Location.organization", "Organization.partof"
            ],
            _ =>
            [
                "PractitionerRole.organization", "Location.organization", "Endpoint.organization",
                "OrganizationAffiliation.participating-organization", "OrganizationAffiliation.primary-organization",
                "HealthcareService.organization", "Organization.partof"
            ]
        },
        Practitioner => ["PractitionerRole.practitioner"],
        Location => ["PractitionerRole.location", "HealthcareService.location", "Location.partof"],
        _ => []
    };
}
