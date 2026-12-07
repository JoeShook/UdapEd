#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Hl7.Fhir.Serialization;

namespace UdapEd.Shared.Search;

/// <summary>
/// Parses a FHIR JSON body strictly, the way validators and conformance test tools read it, and lists what is wrong.
/// The Directory page still works from the forgiving parse; this only reports what the forgiving parse let through,
/// e.g. <c>"operation": {}</c> where FHIR requires an array.
/// </summary>
public static class FhirJsonCheck
{
    public const int MaxIssues = 50;

    /// <summary>The problems found, each with its path and position; empty when the body is valid FHIR JSON.</summary>
    public static List<string> Issues(string json)
    {
        try
        {
            new FhirJsonPocoDeserializer().DeserializeResource(json);
            return [];
        }
        catch (DeserializationFailedException ex)
        {
            var issues = ex.Exceptions.Select(e => e.Message).Distinct().ToList();

            return issues.Count > MaxIssues
                ? [.. issues.Take(MaxIssues), $"… and {issues.Count - MaxIssues} more"]
                : issues;
        }
        catch (JsonException ex)
        {
            return [$"Not JSON: {ex.Message}"];
        }
    }
}
