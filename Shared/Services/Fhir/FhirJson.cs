#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;

namespace UdapEd.Shared.Services.Fhir;

/// <summary>
/// Reads FHIR JSON the way UdapEd always has: tolerant of what real servers send.
/// <para>
/// Hl7.Fhir 6 parses strictly by default. Recoverable mode matches the Hl7.Fhir 5 <c>FhirJsonParser</c>: it
/// still returns the resource when the JSON has problems a reader can step over (an unknown element, a
/// badly formatted date), and only throws when nothing usable can be built.
/// </para>
/// </summary>
public static class FhirJson
{
    public static readonly FhirJsonDeserializer Deserializer =
        new(new DeserializerSettings().UsingMode(DeserializationMode.Recoverable));

    public static T Parse<T>(string json) where T : Base => Deserializer.Deserialize<T>(json);
}
