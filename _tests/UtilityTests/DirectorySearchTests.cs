#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using Shouldly;
using UdapEd.Shared;
using UdapEd.Shared.Search;

namespace UtilityTests;

public class DirectorySearchTests
{
    /// <summary>
    /// The NDH IG CapabilityStatement the Directory page ships; the test project copies Shared/wwwroot/ndh into its
    /// output, so this also proves UdapEdConstants.NationalDirectory names a file that exists.
    /// </summary>
    internal static string NdhCapabilityStatementPath() =>
        Path.Combine(AppContext.BaseDirectory, UdapEdConstants.NationalDirectory.CapabilityStatementFile);

    [Fact]
    public async System.Threading.Tasks.Task ShipsTheNdhStu2CapabilityStatement()
    {
        var json = await File.ReadAllTextAsync(NdhCapabilityStatementPath());
        var statement = await new Hl7.Fhir.Serialization.FhirJsonParser().ParseAsync<CapabilityStatement>(json);

        statement.Url.ShouldBe("http://hl7.org/fhir/us/ndh/CapabilityStatement/ndh-server");
        statement.Version.ShouldStartWith("2.0.0");

        var endpoint = statement.Rest.SelectMany(r => r.Resource).Single(r => r.Type == "Endpoint");
        var parameters = endpoint.SearchParam.Select(p => p.Name).ToList();
        parameters.ShouldContain("connection-type");
        // STU2 dropped these (FHIR-58999); the page should not offer them as IG options.
        parameters.ShouldNotContain("access-control-mechanism");
        parameters.ShouldNotContain("dynamic-registration-trust-profile");
    }

    [Fact]
    public async System.Threading.Tasks.Task ReadsTheIgCapabilityStatementWithoutTheFhirParser()
    {
        var json = await File.ReadAllTextAsync(NdhCapabilityStatementPath());
        List<ResourceToSearchParamMap> searchParams = [];
        Dictionary<string, List<string>> includes = new();
        Dictionary<string, List<string>> revIncludes = new();

        UdapEd.Client.Services.Search.CapabilityLookup.Read(json, searchParams, includes, revIncludes);

        includes["Organization"].ShouldContain("Organization:endpoint");
        revIncludes["Organization"].ShouldNotBeEmpty();
        var endpoint = searchParams.Single(m => m.Resource == "Endpoint").ParamDefinitions!;
        endpoint.Select(d => d.Code).ShouldContain("connection-type");
        endpoint.Single(d => d.Code == "connection-type").Type.ShouldBe(SearchParamType.Token);
    }

    [Theory]
    [InlineData("name=mayo", null, null, "name=mayo")]
    [InlineData("?name=mayo", null, null, "name=mayo")]
    [InlineData("Organization?name=mayo", null, "Organization", "name=mayo")]
    [InlineData("/Practitioner?family=smith&_count=5", null, "Practitioner", "family=smith&_count=5")]
    [InlineData("PractitionerRole", null, "PractitionerRole", "")]
    [InlineData("https://directory.cms.gov/fhir/Organization?identifier=1023405065",
        "https://directory.cms.gov/fhir", "Organization", "identifier=1023405065")]
    [InlineData("GET https://directory.cms.gov/fhir/Endpoint?connection-type=hl7-fhir-rest",
        "https://directory.cms.gov/fhir", "Endpoint", "connection-type=hl7-fhir-rest")]
    [InlineData("https://directory.cms.gov/fhir?name=x", "https://directory.cms.gov/fhir", null, "name=x")]
    public void ParsesWhatIsPastedIntoTheGetBox(string input, string? baseUrl, string? resource, string query)
    {
        var parsed = DirectoryQuery.Parse(input);

        parsed.BaseUrl.ShouldBe(baseUrl);
        parsed.ResourceName.ShouldBe(resource);
        parsed.Query.ShouldBe(query);
    }

    [Fact]
    public void BuildsAnEncodedQueryWithIncludesAndCount()
    {
        var query = DirectoryQuery.Build(
            [("name", null, "plymouth bay"), ("identifier", null, "http://hl7.org/fhir/sid/us-npi|1023405065"),
                ("name", "contains", "o'neil & sons"), ("", null, "ignored")],
            ["Organization:endpoint"], ["PractitionerRole:organization"], 20);

        query.ShouldBe("name=plymouth%20bay&identifier=http:%2F%2Fhl7.org%2Ffhir%2Fsid%2Fus-npi|1023405065"
                       + "&name:contains=o%27neil%20%26%20sons&_include=Organization:endpoint"
                       + "&_revinclude=PractitionerRole:organization&_count=20");
    }

    [Fact]
    public void LinksEndpointsReferencedForwardAndBackward()
    {
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset };
        // CMS NPD shape: the Organization points at the Endpoint, the Endpoint has no managingOrganization,
        // and two organizations share one endpoint.
        bundle.Entry.Add(Match(new Organization
        {
            Id = "org1", Name = "PLYMOUTH BAY ORTHOPEDIC",
            Endpoint = [new ResourceReference("Endpoint/ep1")],
            Identifier = [new Identifier(DirectoryBundle.NpiSystem, "1053582031")]
        }));
        bundle.Entry.Add(Match(new Organization
        {
            Id = "org2", Name = "PLYMOUTH BAY ORTHOPEDIC ASSOCIATES",
            Endpoint = [new ResourceReference("https://directory.cms.gov/fhir/Endpoint/ep1"), new ResourceReference("Endpoint/missing")]
        }));
        // NDH RI shape: only the Endpoint points back at its Organization.
        bundle.Entry.Add(Match(new Organization { Id = "org3", Name = "Back Reference Clinic" }));
        bundle.Entry.Add(Include(new Endpoint { Id = "ep1", Address = "https://fhir4.healow.com/fhir/r4/CEIGAA" }));
        bundle.Entry.Add(Include(new Endpoint
        {
            Id = "ep2", Address = "https://example.org/fhir", ManagingOrganization = new ResourceReference("Organization/org3")
        }));

        var directory = new DirectoryBundle(bundle, "Organization");

        directory.Matches.Select(m => m.Id).ShouldBe(["org1", "org2", "org3"]);

        var org1 = directory.EndpointsOf(directory.Matches[0]);
        org1.Resolved.Select(e => e.Id).ShouldBe(["ep1"]);
        org1.Unresolved.ShouldBeEmpty();

        var org2 = directory.EndpointsOf(directory.Matches[1]);
        org2.Resolved.Select(e => e.Id).ShouldBe(["ep1"]);
        org2.Unresolved.ShouldBe(["Endpoint/missing"]);

        directory.EndpointsOf(directory.Matches[2]).Resolved.Select(e => e.Id).ShouldBe(["ep2"]);
        DirectoryBundle.Npis(directory.Matches[0]).ShouldBe(["1053582031"]);
    }

    [Fact]
    public void ShowsPractitionerRoleByItsIncludedPractitionerAndOrganization()
    {
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset };
        bundle.Entry.Add(Match(new PractitionerRole
        {
            Id = "role1",
            Practitioner = new ResourceReference("Practitioner/p1"),
            Organization = new ResourceReference("Organization/o1")
        }));
        bundle.Entry.Add(Include(new Practitioner
        {
            Id = "p1", Name = [new HumanName { Family = "Smith", Given = ["Jane"] }]
        }));
        bundle.Entry.Add(Include(new Organization { Id = "o1", Name = "Acme Clinic" }));

        var directory = new DirectoryBundle(bundle, "PractitionerRole");
        var role = directory.Matches.Single();

        directory.DisplayName(role).ShouldBe("Jane Smith · Acme Clinic");
        directory.RelatedTo(role).Select(r => (r.Relation, r.Resource.Id)).ShouldBe([("practitioner", "p1"), ("organization", "o1")]);
    }

    [Fact]
    public void FollowsReferencesInsideExtensions()
    {
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset };
        var role = new PractitionerRole { Id = "role1", Practitioner = new ResourceReference("Practitioner/p1") };
        role.Extension.Add(new Extension("http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-network-reference",
            new ResourceReference("Organization/Network1")));
        bundle.Entry.Add(Match(role));
        bundle.Entry.Add(Include(new Organization { Id = "Network1", Name = "Network1" }));

        var directory = new DirectoryBundle(bundle, "PractitionerRole");

        directory.RelatedTo(directory.Matches.Single()).Select(r => (r.Relation, r.Resource.Id))
            .ShouldBe([("network", "Network1")]);
        directory.NetworksNotIncluded(directory.Matches.Single()).ShouldBeEmpty();
    }

    [Fact]
    public void ListsTheNetworksTheDirectoryDidNotInclude()
    {
        // The CMS NPD ignores _include=PractitionerRole:network: the role names OR PPO, the Bundle doesn't carry it.
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset };
        var role = new PractitionerRole { Id = "role1", Practitioner = new ResourceReference("Practitioner/p1") };
        role.Extension.Add(new Extension("http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-network-reference",
            new ResourceReference("Organization/orppo")));
        var newPatients = new Extension { Url = "http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-newpatients" };
        newPatients.Extension.Add(new Extension("acceptingPatients", new CodeableConcept { Text = "yes" }));
        newPatients.Extension.Add(new Extension("fromNetwork", new ResourceReference("Organization/orppo")));
        role.Extension.Add(newPatients);
        bundle.Entry.Add(Match(role));

        var directory = new DirectoryBundle(bundle, "PractitionerRole");

        directory.NetworksNotIncluded(directory.Matches.Single()).ShouldBe(
        [
            (DirectoryBundle.NetworkLabel, "Organization/orppo"),
            (DirectoryBundle.NewPatientsLabel, "Organization/orppo")
        ]);
    }

    [Fact]
    public void ReadsPagingLinks()
    {
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset, Total = 42 };
        bundle.Link.Add(new Bundle.LinkComponent { Relation = "next", Url = "https://directory.cms.gov/fhir/Organization?name=x&page=2" });

        var directory = new DirectoryBundle(bundle, "Organization");

        directory.NextUrl.ShouldBe("https://directory.cms.gov/fhir/Organization?name=x&page=2");
        directory.PreviousUrl.ShouldBeNull();
        directory.Total.ShouldBe(42);
    }

    [Fact]
    public void KeepsTheMatchesWhenTheDirectoryWarnsAboutAnIgnoredInclude()
    {
        // The CMS NPD's answer to Practitioner?family=Barlow&given=Robert&_include=Practitioner:*
        // &_revinclude=PractitionerRole:practitioner: the match, its roles, and a warning entry.
        var bundle = new Bundle { Type = Bundle.BundleType.Searchset };
        bundle.Entry.Add(Match(new Practitioner
        {
            Id = "p1", Name = [new HumanName { Family = "BARLOW", Given = ["ROBERT"] }],
            Identifier = [new Identifier(DirectoryBundle.NpiSystem, "1902842081")]
        }));
        bundle.Entry.Add(Include(new PractitionerRole { Id = "r1", Practitioner = new ResourceReference("Practitioner/p1") }));
        bundle.Entry.Add(Include(new PractitionerRole { Id = "r2", Practitioner = new ResourceReference("Practitioner/p1") }));
        bundle.Entry.Add(new Bundle.EntryComponent
        {
            Resource = new OperationOutcome
            {
                Issue =
                [
                    new OperationOutcome.IssueComponent
                    {
                        Severity = OperationOutcome.IssueSeverity.Warning,
                        Code = OperationOutcome.IssueType.Processing,
                        Diagnostics = "SearchParameter * is not supported by the resource type Practitioner."
                    }
                ]
            },
            Search = new Bundle.SearchComponent { Mode = Bundle.SearchEntryMode.Outcome }
        });

        var directory = new DirectoryBundle(bundle, "Practitioner");

        directory.Matches.Select(m => m.Id).ShouldBe(["p1"]);
        directory.EntryCount.ShouldBe(4);
        DirectoryBundle.Npis(directory.Matches[0]).ShouldBe(["1902842081"]);
    }

    [Fact]
    public void PrefersTheDirectoryCapabilitiesAndKeepsTheIgExtras()
    {
        var directory = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Resource =
                    [
                        new CapabilityStatement.ResourceComponent
                        {
                            Type = "Organization",
                            SearchParam = [new CapabilityStatement.SearchParamComponent { Name = "name" }],
                            SearchInclude = ["Organization:partof"]
                        }
                    ]
                }
            ]
        };
        var ig = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Resource =
                    [
                        new CapabilityStatement.ResourceComponent
                        {
                            Type = "Organization",
                            SearchParam = [new CapabilityStatement.SearchParamComponent { Name = "endpoint" }],
                            SearchInclude = ["Organization:endpoint", "Organization:partof"]
                        },
                        new CapabilityStatement.ResourceComponent { Type = "CareTeam" }
                    ]
                }
            ]
        };

        var merged = DirectoryCapabilities.From(directory, "cms").MergedWith(DirectoryCapabilities.From(ig, "ig"));

        merged.Resources.ShouldBe(["Organization"]);
        merged.SearchParamsFor("Organization").ShouldBe(["name", "endpoint"]);
        merged.IncludesFor("Organization").ShouldBe(["Organization:partof", "Organization:endpoint"]);
        merged.Source.ShouldBe("cms");
        merged.IsAdvertised("include", "Organization", "Organization:partof").ShouldBeTrue();
        merged.IsAdvertised("include", "Organization", "Organization:endpoint").ShouldBeFalse();
        merged.IsAdvertised("param", "Organization", "name").ShouldBeTrue();
        merged.IsAdvertised("param", "Organization", "endpoint").ShouldBeFalse();
        DirectoryCapabilities.From(ig, "ig").MergedWith(new DirectoryCapabilities())
            .IsAdvertised("param", "Organization", "endpoint").ShouldBeTrue();

        // "Show NDH STU2 options" off: only what the directory lists, all of it advertised.
        var directoryOnly = DirectoryCapabilities.From(directory, "cms").MergedWith(new DirectoryCapabilities());
        directoryOnly.SearchParamsFor("Organization").ShouldBe(["name"]);
        directoryOnly.IncludesFor("Organization").ShouldBe(["Organization:partof"]);
        directoryOnly.IsAdvertised("param", "Organization", "name").ShouldBeTrue();
        directoryOnly.IsAdvertised("include", "Organization", "Organization:partof").ShouldBeTrue();
    }

    [Fact]
    public void OffersChainedParametersThroughEachReference()
    {
        // The CMS NPD answers PractitionerRole?practitioner.family=chowdhury&practitioner.given=mustaquim.
        var directory = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Resource =
                    [
                        Resource("PractitionerRole", "practitioner", "organization", "network", "specialty"),
                        Resource("Practitioner", "_id", "family", "given"),
                        Resource("Organization", "name")
                    ]
                }
            ]
        };

        var capabilities = DirectoryCapabilities.From(directory, "cms").MergedWith(new DirectoryCapabilities());

        capabilities.ChainedParamsFor("PractitionerRole").ShouldBe(
        [
            "practitioner.family", "practitioner.given", "organization.name", "network.name"
        ]);
        capabilities.ChainTarget("PractitionerRole", "practitioner").ShouldBe("Practitioner");
        capabilities.ChainTarget("PractitionerRole", "network").ShouldBe("Organization");
        capabilities.ChainTarget("PractitionerRole", "specialty").ShouldBeNull();
        capabilities.IsAdvertised("param", "PractitionerRole", "practitioner.family").ShouldBeTrue();
        capabilities.IsAdvertised("param", "PractitionerRole", "practitioner.birthdate").ShouldBeFalse();

        // A resource the directory doesn't serve is no chain target: Location isn't listed here.
        capabilities.ChainTarget("PractitionerRole", "location").ShouldBeNull();
    }

    [Fact]
    public void FindsTheReferenceOnEachLineOfTheJson()
    {
        // A CMS NPD network-only PractitionerRole, pretty-printed the way the FHIR tab shows it.
        var role = new PractitionerRole
        {
            Id = "3bec6313",
            Extension =
            [
                new Extension("http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-network-reference",
                    new ResourceReference("Organization/6ca310ba-aff2-4584-91d4-5f0bdd9367fa"))
            ],
            Practitioner = new ResourceReference("Practitioner/1033223656"),
            Location = [new ResourceReference("#loc1")]
        };
        var json = new Hl7.Fhir.Serialization.FhirJsonSerializer(
            new Hl7.Fhir.Serialization.SerializerSettings { Pretty = true }).SerializeToString(role);

        var references = FhirJsonReferences.ByLine(json);

        references.Values.ShouldBe(
            ["Organization/6ca310ba-aff2-4584-91d4-5f0bdd9367fa", "Practitioner/1033223656"], ignoreOrder: true);
        var lines = json.Split('\n');
        references.ShouldAllBe(r => lines[r.Key - 1].Contains(r.Value));
        FhirJsonReferences.ByLine(null).ShouldBeEmpty();
    }

    [Fact]
    public void ExplainsANetworkAndOffersThePlansThatUseIt()
    {
        // The CMS NPD's "OR PPO": type as text only, no partOf. Its meaning is in what points at it.
        var network = new Organization
        {
            Id = "6ca310ba",
            Name = "OR PPO",
            Type = [new CodeableConcept { Text = "ntwk" }]
        };
        var insurancePlan = Resource("InsurancePlan", "name", "owned-by", "network");
        insurancePlan.SearchInclude = ["InsurancePlan:owned-by"];
        var practitionerRole = Resource("PractitionerRole", "practitioner", "organization", "network", "new-patient-from-network");
        practitionerRole.SearchInclude = ["PractitionerRole:practitioner", "PractitionerRole:organization"];
        var directory = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Resource =
                    [
                        Resource("Organization", "name", "partof"),
                        insurancePlan,
                        Resource("OrganizationAffiliation", "primary-organization", "participating-organization"),
                        practitionerRole,
                        Resource("Endpoint", "organization")
                    ]
                }
            ]
        };
        var capabilities = DirectoryCapabilities.From(directory, "cms").MergedWith(new DirectoryCapabilities());

        DirectoryGuide.OrganizationKind(network).ShouldBe("ntwk");
        var explanation = DirectoryGuide.Explain(network)!;
        explanation.KeyFact.ShouldBe("In NDH a network is an Organization of type ntwk.");
        explanation.Text.ShouldContain("insurance network");
        explanation.Text.ShouldContain("partOf");

        var discoveries = DirectoryGuide.Discoveries(network, capabilities);

        discoveries[0].Label.ShouldBe("Plans that use this network");
        discoveries[0].Query.ShouldBe(
            "InsurancePlan?network=Organization/6ca310ba&_include=InsurancePlan:owned-by&_count=50");
        discoveries[1].Query.ShouldStartWith("OrganizationAffiliation?primary-organization=Organization/6ca310ba");
        // A network has no endpoints, practitioners or sub-organizations of its own: those searches can't match.
        discoveries.ShouldNotContain(d => d.Resource == "Endpoint");
        discoveries.ShouldNotContain(d => d.Resource == "PractitionerRole" && d.Param == "organization");
        discoveries.ShouldNotContain(d => d.Resource == "Organization" && d.Param == "partof");
        discoveries.Select(d => $"{d.Resource}.{d.Param}").ShouldBe(
        [
            "InsurancePlan.network", "OrganizationAffiliation.primary-organization", "PractitionerRole.network",
            "PractitionerRole.new-patient-from-network"
        ]);
        discoveries.ShouldAllBe(d => d.Advertised);
        discoveries.Single(d => d.Param == "network" && d.Resource == "PractitionerRole").Query
            .ShouldContain("_include=PractitionerRole:practitioner");
        // CMS scans for this one: 8 s bare, 47 s with includes, for nothing. It goes bare.
        discoveries.Single(d => d.Param == "new-patient-from-network").Query.ShouldBe(
            "PractitionerRole?new-patient-from-network=Organization/6ca310ba&_count=50");
    }

    [Fact]
    public void NarrowsOrDropsTheNetworkSearchesTheCmsDirectoryRefusesOnTheirOwn()
    {
        // The CMS NPD answers 400 "requires a co-selective parameter" to PractitionerRole?network and
        // HealthcareService?network. organization:missing=true is accepted, and means the network-only roles.
        var network = new Organization { Id = "6ca310ba", Name = "OR PPO", Type = [new CodeableConcept { Text = "ntwk" }] };
        var practitionerRole = Resource("PractitionerRole", "practitioner", "organization", "network");
        practitionerRole.SearchInclude = ["PractitionerRole:practitioner", "PractitionerRole:organization"];
        var directory = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Resource =
                    [
                        Resource("Organization", "name"),
                        Resource("InsurancePlan", "network"),
                        practitionerRole,
                        Resource("HealthcareService", "network")
                    ]
                }
            ]
        };

        var cms = DirectoryCapabilities.From(directory, "https://directory.cms.gov/fhir/metadata")
            .MergedWith(new DirectoryCapabilities());
        var discoveries = DirectoryGuide.Discoveries(network, cms);

        var practitioners = discoveries.Single(d => d.Resource == "PractitionerRole");
        practitioners.Label.ShouldBe("Practitioners in this network");
        practitioners.Query.ShouldBe(
            "PractitionerRole?network=Organization/6ca310ba&organization:missing=true&_count=50");
        practitioners.Note.ShouldNotBeNull();
        discoveries.ShouldNotContain(d => d.Resource == "HealthcareService");

        // Another directory gets the plain searches, until it refuses one.
        var other = DirectoryCapabilities.From(directory, "https://ndh.example/fhir/metadata").MergedWith(new DirectoryCapabilities());
        DirectoryGuide.Discoveries(network, other).Single(d => d.Resource == "PractitionerRole").Query
            .ShouldStartWith("PractitionerRole?network=Organization/6ca310ba&_include=");
        DirectoryGuide.Discoveries(network, other).ShouldContain(d => d.Resource == "HealthcareService");

        DirectoryCapabilities.IsCoSelectiveRefusal(
            "The 'network' search parameter for HealthcareService requires a co-selective parameter (location, organization)")
            .ShouldBeTrue();
        other.MarkNeedsCoSelective("HealthcareService", "network");
        DirectoryGuide.Discoveries(network, other).ShouldNotContain(d => d.Resource == "HealthcareService");
    }

    [Fact]
    public void RecognisesANetworkOnlyRole()
    {
        var networkOnly = new PractitionerRole
        {
            Practitioner = new ResourceReference("Practitioner/1033223656"),
            Extension =
            [
                new Extension("http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-network-reference",
                    new ResourceReference("Organization/6ca310ba"))
            ]
        };
        var practice = new PractitionerRole
        {
            Practitioner = new ResourceReference("Practitioner/1033223656"),
            Organization = new ResourceReference("Organization/1073929782")
        };

        DirectoryGuide.IsNetworkOnlyRole(networkOnly).ShouldBeTrue();
        DirectoryGuide.Explain(networkOnly)!.KeyFact!.ShouldStartWith("Network membership can sit on a role of its own");
        DirectoryGuide.IsNetworkOnlyRole(practice).ShouldBeFalse();
    }

    [Fact]
    public void TakesAPastedQueryApartForTheControls()
    {
        const string query = "practitioner.family=Chowdhury&practitioner.address-state=OR&practitioner.given=mustaquim" +
                             "&_include=PractitionerRole:network&_include=PractitionerRole:practitioner" +
                             "&_include=PractitionerRole:organization&_include=PractitionerRole:location&_count=20" +
                             "&name:exact=Mayo%20Clinic&subject:Patient.name=x";

        var parts = DirectoryQuery.Decompose(query, suffix => suffix is "exact" or "contains" or "missing");

        parts.Parameters.ShouldBe(
        [
            ("practitioner.family", null, "Chowdhury"),
            ("practitioner.address-state", null, "OR"),
            ("practitioner.given", null, "mustaquim"),
            ("name", "exact", "Mayo Clinic"),
            ("subject:Patient.name", null, "x")
        ]);
        parts.Includes.ShouldBe(
        [
            "PractitionerRole:network", "PractitionerRole:practitioner", "PractitionerRole:organization",
            "PractitionerRole:location"
        ]);
        parts.RevIncludes.ShouldBeEmpty();
        parts.Count.ShouldBe(20);

        // What Build makes, Decompose reads back.
        var rebuilt = DirectoryQuery.Build(parts.Parameters.Select(p => (p.Name, p.Modifier, (string?)p.Value)),
            parts.Includes, parts.RevIncludes, parts.Count);
        DirectoryQuery.Decompose(rebuilt, suffix => suffix is "exact").ShouldBeEquivalentTo(
            DirectoryQuery.Decompose(query, suffix => suffix is "exact"));
    }

    private static CapabilityStatement.ResourceComponent Resource(string type, params string[] searchParams) => new()
    {
        Type = type,
        SearchParam = searchParams.Select(p => new CapabilityStatement.SearchParamComponent { Name = p }).ToList()
    };

    [Fact]
    public void SummarizesASmartConfiguration()
    {
        SmartProbe.Publishes(null).ShouldBeFalse();
        SmartProbe.Publishes(new Udap.Smart.Model.SmartMetadata()).ShouldBeFalse();

        var smart = new Udap.Smart.Model.SmartMetadata
        {
            token_endpoint = "https://ehr.example.org/token",
            token_endpoint_auth_methods_supported = ["private_key_jwt", "client_secret_basic"],
            code_challenge_methods_supported = ["S256"],
            capabilities = ["launch-standalone", "client-public", "permission-v2"]
        };

        SmartProbe.Publishes(smart).ShouldBeTrue();
        SmartProbe.Summary(smart).ShouldBe("auth: private_key_jwt, client_secret_basic · PKCE S256 · 3 capabilities");
    }

    private static Bundle.EntryComponent Match(Resource resource) => Entry(resource, Bundle.SearchEntryMode.Match);
    private static Bundle.EntryComponent Include(Resource resource) => Entry(resource, Bundle.SearchEntryMode.Include);

    private static Bundle.EntryComponent Entry(Resource resource, Bundle.SearchEntryMode mode) => new()
    {
        FullUrl = $"https://directory.cms.gov/fhir/{resource.TypeName}/{resource.Id}",
        Resource = resource,
        Search = new Bundle.SearchComponent { Mode = mode }
    };
}
