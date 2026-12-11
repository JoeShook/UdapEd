#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Udap.Tefca.Model;

namespace UdapEd.Shared.Model;

public record CertificationTemplate(
    string Name,
    string CertificationName,
    string CertificationDescription,
    List<string> CertificationUris,
    Dictionary<string, JsonElement>? AdditionalClaims = null)
{
    public const string ExchangePurposesClaim = "exchange_purposes";

    /// <summary>
    /// The additional claims for a client identified by <paramref name="subjectAltName"/>. When the template
    /// carries <c>exchange_purposes</c> and the SAN ends in an exchange purpose (<c>…#T-TRTMNT</c>), the
    /// certification declares that purpose: a TEFCA Basic App Certification must match the client's SAN.
    /// Otherwise the template's claims are returned unchanged.
    /// </summary>
    public Dictionary<string, JsonElement>? AdditionalClaimsFor(string? subjectAltName)
    {
        var code = ExchangePurposeFromSan(subjectAltName);

        if (AdditionalClaims == null || code == null || !AdditionalClaims.ContainsKey(ExchangePurposesClaim))
        {
            return AdditionalClaims;
        }

        return new Dictionary<string, JsonElement>(AdditionalClaims)
        {
            [ExchangePurposesClaim] = JsonSerializer.SerializeToElement(
                new[] { $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#{code}" })
        };
    }

    /// <summary>
    /// The exchange purpose code after the last <c>#</c> of a SAN URI, or null when there is none.
    /// </summary>
    public static string? ExchangePurposeFromSan(string? subjectAltName)
    {
        if (string.IsNullOrEmpty(subjectAltName))
        {
            return null;
        }

        var hashIndex = subjectAltName.LastIndexOf('#');

        return hashIndex < 0 || hashIndex == subjectAltName.Length - 1
            ? null
            : subjectAltName.Substring(hashIndex + 1);
    }
}

public static class CertificationTemplates
{
    public static readonly IReadOnlyList<CertificationTemplate> Entries = new List<CertificationTemplate>
    {
        new("Default (FhirLabs Admin)",
            "FhirLabs Administrator Certification",
            "Application can perform all CRUD operations against the FHIR server.",
            new List<string> { "https://certifications.fhirlabs.net/criteria/admin-2024.7" }),

        new("TEFCA Basic App",
            "TEFCA Basic App Certification",
            "TEFCA Basic App Certification for qualified health information network exchange.",
            new List<string> { "https://rce.sequoiaproject.org/udap/profiles/basic-app-certification" },
            new Dictionary<string, JsonElement>
            {
                ["exchange_purposes"] = JsonSerializer.SerializeToElement(
                    new[] { "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-IAS" }),
                ["home_community_id"] = JsonSerializer.SerializeToElement(
                    "urn:oid:2.16.840.1.113883.3.2054.2.4"),
            }),
    };
}
