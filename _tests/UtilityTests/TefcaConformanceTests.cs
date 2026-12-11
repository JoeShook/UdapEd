#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using UdapEd.Shared.Conformance;

namespace UtilityTests;

public class TefcaConformanceTests
{
    private const string TefcaCommunity = "tefca://test-community";
    private const string RceCommunity = "urn:oid:2.16.840.1.113883.3.7204.1.5";
    private const string ClientSan = "urn:oid:2.999#T-TRTMNT";
    private const string BasicAppUri = "https://rce.sequoiaproject.org/udap/profiles/basic-app-certification";
    private const string XpPrefix = "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#";

    private static readonly long Now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    // ---------- applicability ----------

    [Theory]
    [InlineData("udap://fhirlabs.net/")]
    [InlineData("")]
    [InlineData(null)]
    public void NotAppliedOutsideTefcaCommunities(string? community)
    {
        var statement = Statement(scope: "user/*.read", withIntermediate: false);

        TefcaConformance.EvaluateRegistration(community, statement, [Certification("T-IAS")], [BasicAppUri]).ShouldBeEmpty();
    }

    [Theory]
    [InlineData(TefcaCommunity)]
    [InlineData(RceCommunity)]
    public void ConformantTefcaRegistrationPasses(string community)
    {
        var checks = TefcaConformance.EvaluateRegistration(community, Statement(), [Certification("T-TRTMNT")], [BasicAppUri]);

        checks.Count.ShouldBe(4);
        checks.ShouldAllBe(c => c.Outcome == CheckOutcome.Pass);
    }

    // ---------- x5c issuing intermediate (SOP 6.1) ----------

    [Fact]
    public void X5cWithoutTheIssuingIntermediateFails()
    {
        var check = Failed(Evaluate(Statement(withIntermediate: false)), "intermediate that issued it");

        check.Requirement.ShouldBe("x5c SHALL carry the client certificate followed by the intermediate that issued it");
        check.Detail.ShouldBe("x5c holds 1 certificate; the issuing intermediate is missing");
    }

    [Fact]
    public void X5cWithAnUnrelatedSecondCertificateFails()
    {
        Failed(Evaluate(Statement(wrongIntermediate: true)), "intermediate that issued it")
            .Detail!.ShouldContain("the client certificate was issued by CN=TEFCA Test Intermediate");
    }

    // ---------- user/ scopes (SOP 6.11 #10) ----------

    [Fact]
    public void UserScopesFail()
    {
        var check = Failed(Evaluate(Statement(scope: "system/*.read user/Patient.read user/*.read")), "user/ scopes");

        check.Requirement.ShouldBe("A TEFCA registration SHALL NOT request user/ scopes");
        check.Detail.ShouldBe("The statement requests user/Patient.read user/*.read; the server answers invalid_scope");
    }

    // ---------- Basic App Certification (SOP 6.11 #6) ----------

    [Fact]
    public void CertificationPurposeThatDiffersFromTheSanFails()
    {
        var check = Failed(Evaluate(Statement(), Certification(XpPrefix + "T-IAS")), "match the exchange purpose");

        check.Detail.ShouldBe("The certification declares T-IAS; the SAN declares T-TRTMNT");
    }

    [Theory]
    [InlineData("T-TRTMNT")]
    [InlineData(XpPrefix + "T-TRTMNT")]
    public void CertificationPurposeMatchesInBareOrQualifiedForm(string purpose)
    {
        Find(Evaluate(Statement(), Certification(purpose)), "match the exchange purpose").Outcome.ShouldBe(CheckOutcome.Pass);
    }

    [Fact]
    public void CertificationWithTwoPurposesFails()
    {
        var checks = Evaluate(Statement(), Certification("T-TRTMNT", "T-IAS"));

        Failed(checks, "exactly one exchange purpose").Detail.ShouldBe("exchange_purposes holds 2: T-TRTMNT, T-IAS");
        checks.ShouldNotContain(c => c.Requirement.Contains("match the exchange purpose"));
    }

    [Fact]
    public void SanWithoutAPurposeFailsTheMatch()
    {
        var checks = Evaluate(Statement(san: "https://client.example.com/app"), Certification("T-TRTMNT"));

        Failed(checks, "match the exchange purpose").Detail
            .ShouldBe("The certification declares T-TRTMNT; the SAN (https://client.example.com/app) declares none");
    }

    [Fact]
    public void MissingCertificationFailsOnlyWhenTheServerRequiresIt()
    {
        var statement = Statement();

        Failed(TefcaConformance.EvaluateRegistration(TefcaCommunity, statement, null, [BasicAppUri]), "Basic App Certification")
            .Detail.ShouldBe("The server requires it in udap_certifications_required; the request carries none");

        TefcaConformance.EvaluateRegistration(TefcaCommunity, statement, null, null)
            .ShouldNotContain(c => c.Requirement.Contains("Basic App Certification") || c.Requirement.Contains("exchange purpose"));
    }

    // ---------- helpers ----------

    private static List<ConformanceCheck> Evaluate(string statement, string? certification = null) =>
        TefcaConformance.EvaluateRegistration(TefcaCommunity, statement, certification == null ? null : [certification], [BasicAppUri]);

    private static ConformanceCheck Find(IEnumerable<ConformanceCheck> checks, string requirementContains) =>
        checks.Single(c => c.Requirement.Contains(requirementContains));

    private static ConformanceCheck Failed(IEnumerable<ConformanceCheck> checks, string requirementContains)
    {
        var check = Find(checks, requirementContains);
        check.Outcome.ShouldBe(CheckOutcome.Fail, check.Requirement);
        return check;
    }

    /// <summary>A software statement whose x5c holds a client certificate issued by a test intermediate.</summary>
    private static string Statement(string san = ClientSan, string scope = "system/*.read", bool withIntermediate = true, bool wrongIntermediate = false)
    {
        using var intermediateKey = RSA.Create(2048);
        var intermediateRequest = new CertificateRequest("CN=TEFCA Test Intermediate", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var intermediate = intermediateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));

        using var clientKey = RSA.Create(2048);
        var clientRequest = new CertificateRequest("CN=TEFCA Test Client", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddUri(new Uri(san));
        clientRequest.CertificateExtensions.Add(sanBuilder.Build());
        using var client = clientRequest.Create(intermediate, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1, 2, 3, 4]);

        var x5c = new JsonArray(Convert.ToBase64String(client.RawData));
        if (wrongIntermediate)
        {
            using var otherKey = RSA.Create(2048);
            using var other = new CertificateRequest("CN=Unrelated CA", otherKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
            x5c.Add(Convert.ToBase64String(other.RawData));
        }
        else if (withIntermediate)
        {
            x5c.Add(Convert.ToBase64String(intermediate.RawData));
        }

        var header = new JsonObject { ["alg"] = "RS256", ["x5c"] = x5c };
        var claims = new JsonObject
        {
            ["iss"] = san,
            ["sub"] = san,
            ["aud"] = "https://auth.example.com/connect/register",
            ["iat"] = Now,
            ["exp"] = Now + 300,
            ["jti"] = Guid.NewGuid().ToString(),
            ["client_name"] = "TEFCA Test App",
            ["grant_types"] = new JsonArray("client_credentials"),
            ["token_endpoint_auth_method"] = "private_key_jwt",
            ["scope"] = scope
        };

        return $"{Encode(header)}.{Encode(claims)}.c2lnbmF0dXJl";
    }

    private static string Certification(params string[] exchangePurposes)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["x5c"] = new JsonArray() };
        var claims = new JsonObject
        {
            ["certification_name"] = "TEFCA Basic App Certification",
            ["certification_uris"] = new JsonArray(BasicAppUri),
            ["exchange_purposes"] = new JsonArray(exchangePurposes.Select(p => (JsonNode)p).ToArray()),
            ["home_community_id"] = "urn:oid:2.16.840.1.113883.3.2054.2.4"
        };

        return $"{Encode(header)}.{Encode(claims)}.c2lnbmF0dXJl";
    }

    private static string Encode(JsonObject json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json.ToJsonString()));
}
