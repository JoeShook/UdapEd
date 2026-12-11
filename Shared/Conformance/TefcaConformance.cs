#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Org.BouncyCastle.X509;
using Udap.Tefca.Model;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Conformance;

/// <summary>
/// TEFCA rules a registration request must meet in a TEFCA community (SOP: Facilitated FHIR Implementation v2.0).
/// They mirror what a TEFCA authorization server enforces, so UdapEd can flag a request before the server rejects it.
/// </summary>
public static class TefcaConformance
{
    /// <summary>The TEFCA communities UdapEd knows: the RCE community and the mock test community.</summary>
    public static readonly IReadOnlySet<string> Communities = new HashSet<string>(StringComparer.Ordinal)
    {
        "urn:oid:2.16.840.1.113883.3.7204.1.5",
        "tefca://test-community"
    };

    private const string UserScopePrefix = "user/";

    private static readonly string QualifiedExchangePurposePrefix = $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#";

    public static bool IsTefcaCommunity(string? community) =>
        !string.IsNullOrEmpty(community) && Communities.Contains(community);

    /// <param name="community">The community the registration is for.</param>
    /// <param name="softwareStatement">The signed software statement JWT.</param>
    /// <param name="certifications">The signed certification JWTs sent with the request, if any.</param>
    /// <param name="certificationsRequired">The server's udap_certifications_required, if known.</param>
    /// <returns>No checks outside a TEFCA community.</returns>
    public static List<ConformanceCheck> EvaluateRegistration(
        string? community,
        string softwareStatement,
        IEnumerable<string>? certifications,
        IEnumerable<string>? certificationsRequired = null)
    {
        var checks = new List<ConformanceCheck>();
        if (!IsTefcaCommunity(community))
        {
            return checks;
        }

        var statement = JwtInspection.Parse(softwareStatement);
        if (statement == null)
        {
            return checks;
        }

        AddX5cIntermediateCheck(checks, statement);
        AddUserScopeCheck(checks, statement);
        AddBasicAppCertificationChecks(checks, statement, certifications, certificationsRequired);

        return checks;
    }

    private static void AddX5cIntermediateCheck(List<ConformanceCheck> checks, JwtInspection statement)
    {
        const string requirement = "x5c SHALL carry the client certificate followed by the intermediate that issued it";

        if (statement.X5c.Count < 2)
        {
            checks.Add(new ConformanceCheck("tefca-ff:6.1", requirement, CheckOutcome.Fail,
                $"x5c holds {statement.X5c.Count} certificate{(statement.X5c.Count == 1 ? "" : "s")}; the issuing intermediate is missing"));
            return;
        }

        var leaf = ReadCertificate(statement.X5c[0]);
        var second = ReadCertificate(statement.X5c[1]);
        if (leaf == null || second == null)
        {
            checks.Add(new ConformanceCheck("tefca-ff:6.1", requirement, CheckOutcome.Fail,
                "An x5c certificate could not be read"));
            return;
        }

        checks.Add(ConformanceCheck.Of("tefca-ff:6.1", requirement, second.SubjectDN.Equivalent(leaf.IssuerDN),
            $"x5c[1] is {second.SubjectDN}; the client certificate was issued by {leaf.IssuerDN}"));
    }

    private static void AddUserScopeCheck(List<ConformanceCheck> checks, JwtInspection statement)
    {
        var scope = statement.Payload.String("scope");
        var userScopes = string.IsNullOrWhiteSpace(scope)
            ? []
            : scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Where(s => s.StartsWith(UserScopePrefix, StringComparison.Ordinal))
                .Distinct(StringComparer.Ordinal)
                .ToList();

        checks.Add(ConformanceCheck.Of("tefca-ff:6.11", "A TEFCA registration SHALL NOT request user/ scopes",
            userScopes.Count == 0, $"The statement requests {string.Join(" ", userScopes)}; the server answers invalid_scope"));
    }

    private static void AddBasicAppCertificationChecks(
        List<ConformanceCheck> checks,
        JwtInspection statement,
        IEnumerable<string>? certifications,
        IEnumerable<string>? certificationsRequired)
    {
        var basicApp = (certifications ?? [])
            .Select(JwtInspection.Parse)
            .OfType<JwtInspection>()
            .FirstOrDefault(c => c.Payload.Strings("certification_uris")?.Contains(TefcaConstants.Certification.BasicAppCertificationUri) == true);

        if (basicApp == null)
        {
            if (certificationsRequired?.Contains(TefcaConstants.Certification.BasicAppCertificationUri) == true)
            {
                checks.Add(new ConformanceCheck("tefca-ff:6.11", "The registration SHALL include the TEFCA Basic App Certification",
                    CheckOutcome.Fail, "The server requires it in udap_certifications_required; the request carries none"));
            }

            return;
        }

        var purposes = basicApp.Payload.Strings("exchange_purposes") ?? [];
        checks.Add(ConformanceCheck.Of("tefca-ff:6.11", "The certification's exchange_purposes SHALL hold exactly one exchange purpose",
            purposes.Count == 1,
            purposes.Count == 0 ? "exchange_purposes is missing or empty" : $"exchange_purposes holds {purposes.Count}: {string.Join(", ", purposes)}"));

        if (purposes.Count != 1)
        {
            return;
        }

        var certificationCode = NormalizeExchangePurpose(purposes[0]);
        var iss = statement.Payload.String("iss");
        var sanCode = CertificationTemplate.ExchangePurposeFromSan(iss);

        checks.Add(ConformanceCheck.Of("tefca-ff:6.11", "The certification's exchange purpose SHALL match the exchange purpose in the client's SAN",
            certificationCode != null && certificationCode == sanCode,
            $"The certification declares {certificationCode ?? purposes[0]}; the SAN {(sanCode == null ? $"({iss ?? "no iss"}) declares none" : $"declares {sanCode}")}"));
    }

    /// <summary>
    /// The exchange purpose code from the bare code or the code-system-qualified form; null when the value is empty
    /// or qualified with another code system.
    /// </summary>
    public static string? NormalizeExchangePurpose(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (value.StartsWith(QualifiedExchangePurposePrefix, StringComparison.Ordinal))
        {
            var code = value[QualifiedExchangePurposePrefix.Length..];
            return code.Length == 0 ? null : code;
        }

        return value.Contains('#') || value.Contains(':') ? null : value;
    }

    private static X509Certificate? ReadCertificate(string base64)
    {
        try
        {
            // BouncyCastle rather than X509Certificate2, so this also runs in the browser.
            return new X509CertificateParser().ReadCertificate(Convert.FromBase64String(base64));
        }
        catch (Exception)
        {
            return null;
        }
    }
}
