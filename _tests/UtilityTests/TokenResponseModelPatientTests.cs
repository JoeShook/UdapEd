#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Shouldly;
using UdapEd.Shared.Model;

namespace UtilityTests;

/// <summary>The SMART launch context patient, which the page reads from the raw token response.</summary>
public class TokenResponseModelPatientTests
{
    private static string? PatientOf(string? raw) => new TokenResponseModel { Raw = raw }.Patient;

    [Fact]
    public void WithoutARawResponseThereIsNoPatient() =>
        PatientOf(null).ShouldBeNull();

    [Fact]
    public void AResponseWithoutThePatientParameterNamesNoPatient() =>
        PatientOf("""{"access_token":"t","token_type":"Bearer"}""").ShouldBeNull();

    [Fact]
    public void ThePatientParameterIsThePatient() =>
        PatientOf("""{"access_token":"t","patient":"abc-123"}""").ShouldBe("abc-123");

    [Theory]
    [InlineData("""{"patient":123}""")]
    [InlineData("""{"patient":{"id":"abc-123"}}""")]
    [InlineData("""{"patient":null}""")]
    public void APatientThatIsNotAStringIsNoPatient(string raw) =>
        PatientOf(raw).ShouldBeNull();

    [Theory]
    [InlineData("""{"access_token":"t","scope":"launch/patient patient/*.read"}""")]
    [InlineData("""{"access_token":"t","scope":"patient"}""")]
    [InlineData("""{"access_token":"t","context":{"patient":"abc-123"}}""")]
    public void TheWordPatientInsideAnotherValueIsNoPatient(string raw) =>
        PatientOf(raw).ShouldBeNull();

    // Each names "patient" in quotes, so the answer comes from the JSON reading and not from the text search before it.
    [Theory]
    [InlineData("""<html>"patient":"abc-123"</html>""")]
    [InlineData("""{"patient":"abc-123" """)]
    [InlineData("""{"patient":"\ud800"}""")]
    public void AResponseThatIsNotJsonNamesNoPatient(string raw) =>
        PatientOf(raw).ShouldBeNull();

    [Fact]
    public void AResponseThatIsAJsonArrayNamesNoPatient() =>
        PatientOf("""[{"patient":"abc-123"}]""").ShouldBeNull();

    [Fact]
    public void ANewRawResponseChangesThePatient()
    {
        var model = new TokenResponseModel { Raw = """{"patient":"abc-123"}""" };
        model.Patient.ShouldBe("abc-123");
        model.Patient.ShouldBe("abc-123");

        model.Raw = """{"patient":"def-456"}""";
        model.Patient.ShouldBe("def-456");

        model.Raw = """{"access_token":"t"}""";
        model.Patient.ShouldBeNull();

        model.Raw = """{"patient":"abc-123"}""";
        model.Patient.ShouldBe("abc-123");

        model.Raw = null;
        model.Patient.ShouldBeNull();
    }

    [Fact]
    public void ThePatientIsNotWrittenWhenTheModelIsSerialized()
    {
        var model = new TokenResponseModel { Raw = """{"patient":"abc-123"}""" };
        model.Patient.ShouldBe("abc-123");

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(model));

        json.RootElement.EnumerateObject().Select(p => p.Name)
            .ShouldNotContain(name => name.Equals("patient", StringComparison.OrdinalIgnoreCase));
    }
}
