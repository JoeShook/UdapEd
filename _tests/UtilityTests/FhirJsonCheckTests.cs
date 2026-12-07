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

public class FhirJsonCheckTests
{
    /// <summary>The shape the CMS National Provider Directory served on 2026-12-07: "operation" as an empty object.</summary>
    private const string OperationAsObject = """
        {
          "resourceType": "CapabilityStatement",
          "status": "active",
          "date": "2026-12-01",
          "kind": "instance",
          "fhirVersion": "4.0.1",
          "format": ["json"],
          "rest": [{
            "mode": "server",
            "resource": [{
              "type": "Endpoint",
              "operation": {},
              "interaction": [{ "code": "search-type" }]
            }]
          }]
        }
        """;

    [Fact]
    public void Operation_As_An_Object_Is_Reported_With_Its_Path()
    {
        var issues = FhirJsonCheck.Issues(OperationAsObject);

        issues.ShouldNotBeEmpty();
        issues.ShouldContain(i => i.Contains("Expected start of array") && i.Contains("rest[0].resource[0].operation"));
    }

    [Fact]
    public void Operation_As_An_Object_Still_Parses_Leniently_For_The_Pickers()
    {
        // The page's pickers come from the forgiving parse; the strict check must not be what decides them.
        var statement = new Hl7.Fhir.Serialization.FhirJsonParser(
                new Hl7.Fhir.Serialization.ParserSettings { PermissiveParsing = true })
            .Parse<CapabilityStatement>(OperationAsObject);

        statement.Rest[0].Resource.Single().Type.ShouldBe("Endpoint");
    }

    [Fact]
    public void Valid_CapabilityStatement_Has_No_Issues()
    {
        var json = OperationAsObject.Replace("\"operation\": {},", string.Empty);

        FhirJsonCheck.Issues(json).ShouldBeEmpty();
    }

    [Fact]
    public void Html_Is_Reported()
    {
        FhirJsonCheck.Issues("<html><body><h1>404 Page Not Found</h1></body></html>").ShouldNotBeEmpty();
    }

    [Fact]
    public void Response_Info_Has_A_Status_Line_And_Finds_Headers_In_Any_Case()
    {
        var response = new IncomingResponseInfo
        {
            StatusCode = 200,
            ReasonPhrase = "OK",
            Headers = [new OutgoingRequestInfo.HeaderItem { Name = "etag", Value = "W/\"1\"" }]
        };

        response.StatusLine.ShouldBe("HTTP/1.1 200 OK");
        response.Header("ETag").ShouldBe("W/\"1\"");
        response.Header("Last-Modified").ShouldBeNull();
    }

    [Fact]
    public void Html_With_A_200_Shows_The_Directory_Status_Not_UdapEds()
    {
        var outcome = new OperationOutcome
        {
            Issue = [new OperationOutcome.IssueComponent { Diagnostics = "Resource Server Error: body is not recognized as either xml or json." }]
        };
        var result = new FhirResultModel<Resource>(outcome, HttpStatusCode.BadGateway, new Version(1, 1))
        {
            FhirElapsedMs = 245,
            ResponseInfo = new IncomingResponseInfo { StatusCode = 200, ReasonPhrase = "OK" },
            FhirJsonIssues = ["Not JSON"]
        };

        var check = DirectoryMetadataCheck.Started("https://x/nothing-here/metadata", DateTimeOffset.Now).Completed(result);

        check.State.ShouldBe(DirectoryMetadataState.Failed);
        check.Summary.ShouldBe("metadata: 200 OK · not FHIR · 245 ms · 1 JSON issue");
    }

    [Fact]
    public void Metadata_Check_Counts_Json_Issues_And_Keeps_The_Response()
    {
        var response = new IncomingResponseInfo { StatusCode = 200, ReasonPhrase = "OK" };
        var result = new FhirResultModel<Resource>(new CapabilityStatement(), HttpStatusCode.OK, new Version(1, 1))
        {
            FhirElapsedMs = 400,
            ResponseInfo = response,
            FhirJsonIssues = ["a", "b"]
        };

        var check = DirectoryMetadataCheck.Started("https://x/fhir/metadata", DateTimeOffset.Now).Completed(result);

        check.State.ShouldBe(DirectoryMetadataState.Loaded);
        check.HasJsonIssues.ShouldBeTrue();
        check.Summary.ShouldBe("metadata: 200 OK · 400 ms · 2 JSON issues");
        check.Response.ShouldBeSameAs(response);
    }
}
