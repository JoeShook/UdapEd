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

/// <summary>One child element of a FHIR node: its element name and its value.</summary>
public readonly record struct ElementValue(string ElementName, Base Value);

public static class FhirElementExtensions
{
    /// <summary>
    /// The child elements of a node, one entry per value: a repeating element gives one entry for each repeat.
    /// Hl7.Fhir 6 replaced <c>Base.NamedChildren</c> with <see cref="Base.EnumerateElements"/>, which returns a
    /// repeating element as one list; this keeps the flat shape the callers walk.
    /// </summary>
    public static IEnumerable<ElementValue> NamedChildren(this Base node)
    {
        foreach (var element in node.EnumerateElements())
        {
            switch (element.Value)
            {
                case Base single:
                    yield return new ElementValue(element.Key, single);
                    break;
                case IEnumerable<Base> repeats:
                    foreach (var repeat in repeats)
                    {
                        yield return new ElementValue(element.Key, repeat);
                    }
                    break;
            }
        }
    }
}
