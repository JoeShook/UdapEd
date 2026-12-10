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
using UdapEd.Shared.Model;
using UdapEd.Shared.Search;

namespace UtilityTests;

public class DirectoryReadTests
{
    private const string Id = "00000522-1315-4f68-8177-066c589aaab5";

    [Fact]
    public void Bare_Id()
    {
        DirectoryRead.Parse(Id).ShouldBe(new DirectoryRead.Target(null, null, Id, null));
    }

    [Fact]
    public void Type_And_Id()
    {
        DirectoryRead.Parse($"Endpoint/{Id}").ShouldBe(new DirectoryRead.Target(null, "Endpoint", Id, null));
    }

    [Fact]
    public void Type_Id_And_History()
    {
        DirectoryRead.Parse($"/Endpoint/{Id}/_history/2").ShouldBe(new DirectoryRead.Target(null, "Endpoint", Id, "2"));
    }

    [Fact]
    public void Full_Url_Gives_The_Base()
    {
        DirectoryRead.Parse($"https://proxy.example.net:61404/fhir/Endpoint/{Id}")
            .ShouldBe(new DirectoryRead.Target("https://proxy.example.net:61404/fhir", "Endpoint", Id, null));
    }

    [Fact]
    public void Full_Url_At_The_Root_And_A_Get_Prefix()
    {
        DirectoryRead.Parse($"GET https://directory.example.org/Organization/{Id}?_format=json")
            .ShouldBe(new DirectoryRead.Target("https://directory.example.org", "Organization", Id, null));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Endpoint?name=x")]
    [InlineData("https://directory.example.org/fhir")]
    [InlineData("not an id")]
    [InlineData("Endpoint/abc/extra")]
    public void Nothing_To_Read(string input)
    {
        DirectoryRead.Parse(input).ShouldBeNull();
    }

    [Fact]
    public void Url_With_And_Without_Version()
    {
        DirectoryRead.Url("https://d.example/fhir/", "Endpoint", "e1", null).ShouldBe("https://d.example/fhir/Endpoint/e1");
        DirectoryRead.Url("https://d.example/fhir", "Endpoint", "e1", "3").ShouldBe("https://d.example/fhir/Endpoint/e1/_history/3");
    }

    [Fact]
    public void Read_With_Includes_Becomes_A_Search_By_Id()
    {
        // A read returns the resource alone; includes need a Bundle, so the same resource is asked for by _id.
        var url = DirectoryRead.Url("https://d.example/fhir/", "Practitioner", "p1", null,
            ["Practitioner:location"], ["PractitionerRole:practitioner"]);

        url.ShouldBe("https://d.example/fhir/Practitioner?_id=p1&_include=Practitioner:location&_revinclude=PractitionerRole:practitioner");
        DirectoryRead.IsSearchById(url).ShouldBeTrue();
    }

    [Fact]
    public void Read_Without_Includes_Or_With_A_Version_Stays_A_Read()
    {
        var plain = DirectoryRead.Url("https://d.example/fhir", "Practitioner", "p1", null, [], []);
        plain.ShouldBe("https://d.example/fhir/Practitioner/p1");
        DirectoryRead.IsSearchById(plain).ShouldBeFalse();

        // _id finds only the current version, so a version read can't carry includes.
        DirectoryRead.Url("https://d.example/fhir", "Practitioner", "p1", "2", [], ["PractitionerRole:practitioner"])
            .ShouldBe("https://d.example/fhir/Practitioner/p1/_history/2");
    }

    [Theory]
    [InlineData("W/\"3\"", "3")]
    [InlineData("\"3\"", "3")]
    [InlineData("w/\"abc\"", "abc")]
    public void ETag_Version(string etag, string version)
    {
        DirectoryRead.ETagVersion(etag).ShouldBe(version);
    }

    private static Endpoint Versioned(string? versionId) =>
        new() { Id = "e1", Meta = versionId == null ? null : new Meta { VersionId = versionId } };

    private static IncomingResponseInfo Response(string? etag) => new()
    {
        StatusCode = 200,
        Headers = etag == null ? [] : [new OutgoingRequestInfo.HeaderItem { Name = "ETag", Value = etag }]
    };

    [Fact]
    public void Missing_ETag_On_A_Versioned_Resource()
    {
        var check = DirectoryRead.CheckVersion(Response(null), Versioned("1"));

        check.State.ShouldBe(VersionCheckState.MissingETag);
        check.Text.ShouldBe("no ETag (versionId 1)");
    }

    [Fact]
    public void Matching_ETag()
    {
        DirectoryRead.CheckVersion(Response("W/\"1\""), Versioned("1")).State.ShouldBe(VersionCheckState.Matches);
    }

    [Fact]
    public void Mismatched_ETag()
    {
        var check = DirectoryRead.CheckVersion(Response("W/\"2\""), Versioned("1"));

        check.State.ShouldBe(VersionCheckState.Mismatch);
        check.Text.ShouldBe("ETag W/\"2\" ≠ versionId 1");
    }

    [Fact]
    public void Unversioned_Resource()
    {
        DirectoryRead.CheckVersion(Response(null), Versioned(null)).State.ShouldBe(VersionCheckState.Unversioned);
    }
}
