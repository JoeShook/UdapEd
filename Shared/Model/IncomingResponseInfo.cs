#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Serialization;

namespace UdapEd.Shared.Model;

/// <summary>
/// The status line and headers a FHIR server sent back to UdapEd's server, before UdapEd's own pipeline
/// decompressed the body. The pair of <see cref="OutgoingRequestInfo"/>.
/// </summary>
public class IncomingResponseInfo
{
    public int StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public string Version { get; set; } = "1.1";
    public List<OutgoingRequestInfo.HeaderItem> Headers { get; set; } = [];

    [JsonIgnore]
    public string StatusLine => $"HTTP/{Version} {StatusCode} {ReasonPhrase}".TrimEnd();

    public string? Header(string name) =>
        Headers.FirstOrDefault(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;
}
