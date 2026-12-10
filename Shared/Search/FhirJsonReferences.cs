#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;

namespace UdapEd.Shared.Search;

/// <summary>
/// Finds the FHIR references in pretty-printed JSON, line by line, so the JSON view can offer to open each one.
/// </summary>
public static partial class FhirJsonReferences
{
    [GeneratedRegex("\"reference\"\\s*:\\s*\"([^\"]+)\"")]
    private static partial Regex ReferenceProperty();

    /// <summary>
    /// The reference on each line that has one, keyed by 1-based line number. Contained references (#id) are
    /// left out: they point inside the same resource, not to something the directory can read.
    /// </summary>
    public static IReadOnlyDictionary<int, string> ByLine(string? json)
    {
        var lines = new Dictionary<int, string>();

        if (string.IsNullOrEmpty(json))
        {
            return lines;
        }

        var lineNumber = 0;

        foreach (var line in json.Split('\n'))
        {
            lineNumber++;

            if (ReferenceProperty().Match(line) is { Success: true } match
                && !match.Groups[1].Value.StartsWith('#'))
            {
                lines[lineNumber] = match.Groups[1].Value;
            }
        }

        return lines;
    }
}
