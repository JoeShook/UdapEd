#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Hl7.Fhir.Model;
using Shouldly;
using UdapEd.Shared.Model;
using UdapEd.Shared.Search;

namespace UtilityTests;

public class DirectoryMetadataCheckTests
{
    private const string Url = "https://directory.example.org/fhir/metadata";

    private static DirectoryMetadataCheck Started() => DirectoryMetadataCheck.Started(Url, DateTimeOffset.Now);

    [Fact]
    public void Started_Shows_Reading()
    {
        var check = Started();

        check.State.ShouldBe(DirectoryMetadataState.Loading);
        check.Summary.ShouldBe("metadata: reading…");
    }

    [Fact]
    public void CapabilityStatement_Is_Loaded_With_Status_And_Time()
    {
        var statement = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Security = new CapabilityStatement.SecurityComponent
                    {
                        Description = "Public, read-only API. No authentication is required.",
                        Cors = true
                    }
                }
            ]
        };
        var result = new FhirResultModel<Resource>(statement, HttpStatusCode.OK, new Version(1, 1)) { FhirElapsedMs = 476 };

        var check = Started().Completed(result);

        check.State.ShouldBe(DirectoryMetadataState.Loaded);
        check.CapabilityStatement.ShouldBeSameAs(statement);
        check.Summary.ShouldBe("metadata: 200 OK · 476 ms");
        check.Security.ShouldBe("Public, read-only API. No authentication is required. · CORS enabled");
    }

    [Fact]
    public void Cors_Is_Not_Repeated_When_The_Description_Says_So()
    {
        var statement = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Security = new CapabilityStatement.SecurityComponent
                    {
                        Description = "No authentication is required. CORS is enabled.",
                        Cors = true
                    }
                }
            ]
        };

        var check = Started().Completed(new FhirResultModel<Resource>(statement));

        check.Security.ShouldBe("No authentication is required. CORS is enabled.");
    }

    [Fact]
    public void Security_Lists_Declared_Services()
    {
        var statement = new CapabilityStatement
        {
            Rest =
            [
                new CapabilityStatement.RestComponent
                {
                    Security = new CapabilityStatement.SecurityComponent
                    {
                        Service =
                        [
                            new CodeableConcept("http://terminology.hl7.org/CodeSystem/restful-security-service", "SMART-on-FHIR"),
                            new CodeableConcept { Text = "UDAP" }
                        ]
                    }
                }
            ]
        };

        var check = Started().Completed(new FhirResultModel<Resource>(statement));

        check.Security.ShouldBe("services: SMART-on-FHIR, UDAP");
    }

    [Fact]
    public void No_Security_Section_Is_Null()
    {
        var check = Started().Completed(new FhirResultModel<Resource>(new CapabilityStatement()));

        check.Security.ShouldBeNull();
    }

    [Fact]
    public void Not_Found_Fails_With_The_Body_That_Came_Back()
    {
        // What UdapEd's server relays when the address answers with a plain 404 page.
        var outcome = new OperationOutcome
        {
            Issue = [new OperationOutcome.IssueComponent { Diagnostics = "Resource Server Error: ... <h1>404 Page Not Found</h1>" }]
        };
        var request = new OutgoingRequestInfo { Method = "GET", Url = Url };
        var result = new FhirResultModel<Resource>(outcome, HttpStatusCode.NotFound, new Version(1, 1))
        {
            FhirElapsedMs = 335,
            OutgoingRequestInfo = request
        };

        var check = Started().Completed(result);

        check.State.ShouldBe(DirectoryMetadataState.Failed);
        check.Summary.ShouldBe("metadata: 404 NotFound · 335 ms");
        check.Problem!.ShouldContain("404 Page Not Found");
        check.OtherResource.ShouldBeSameAs(outcome);
        check.OutgoingRequest.ShouldBeSameAs(request);
    }

    [Fact]
    public void Unauthorized_Fails_With_Its_Message()
    {
        var check = Started().Completed(new FhirResultModel<Resource>(true, "Bearer token required"));

        check.State.ShouldBe(DirectoryMetadataState.Failed);
        check.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        check.Problem.ShouldBe("Bearer token required");
    }

    [Fact]
    public void Another_Resource_Is_A_Failure()
    {
        var check = Started().Completed(new FhirResultModel<Resource>(new Patient()));

        check.State.ShouldBe(DirectoryMetadataState.Failed);
        check.Problem.ShouldBe("Expected a CapabilityStatement but the directory returned a Patient.");
        check.Summary.ShouldBe("metadata: failed");
    }

    [Fact]
    public void Exception_Fails_Without_A_Status()
    {
        var check = Started().Failed(new HttpRequestException("No such host is known."));

        check.State.ShouldBe(DirectoryMetadataState.Failed);
        check.Summary.ShouldBe("metadata: failed");
        check.Problem.ShouldBe("No such host is known.");
    }
}
