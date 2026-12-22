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
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Udap.Model.Registration;
using Udap.Model.Statement;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Registration;
using UdapEd.Shared.Services;

namespace UtilityTests;

public class DataHolderSessionTests
{
    private const string Issuer = "https://as.example.org";
    private const string EndSession = "https://as.example.org/connect/endsession";
    private const string Page = "https://udaped.example.org/udapConsumer";

    // ---------- iss ----------

    [Fact]
    public void ReadIssuer_ReadsIssWithoutValidatingTheToken()
    {
        DataHolderSession.ReadIssuer(Jwt(new JsonObject { ["iss"] = Issuer, ["sub"] = "user-1" })).ShouldBe(Issuer);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a token")]
    [InlineData("a.b.c")]
    public void ReadIssuer_NoToken_NoIssuer(string? token)
    {
        DataHolderSession.ReadIssuer(token).ShouldBeNull();
    }

    [Fact]
    public void ReadIssuer_TokenWithoutIss_NoIssuer()
    {
        DataHolderSession.ReadIssuer(Jwt(new JsonObject { ["sub"] = "user-1" })).ShouldBeNull();
    }

    [Theory]
    [InlineData("https://as.example.org", true)]
    [InlineData("http://localhost:5002", true)]
    [InlineData("urn:example:issuer", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("/connect/endsession", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsWebAddress_OnlyAbsoluteHttpAddresses(string? address, bool expected)
    {
        DataHolderSession.IsWebAddress(address).ShouldBe(expected);
    }

    // ---------- end session address ----------

    [Fact]
    public void BuildUrl_CarriesTheTokenAsHintAndTheReturnAddress_NoState()
    {
        var token = Jwt(new JsonObject { ["iss"] = Issuer });

        var url = DataHolderSession.BuildUrl(EndSession, token, Page);

        url.ShouldStartWith(EndSession + "?");
        var query = QueryHelpers.ParseQuery(new Uri(url).Query);
        query["id_token_hint"].ToString().ShouldBe(token);
        query["post_logout_redirect_uri"].ToString().ShouldBe(Page);
        query.ContainsKey("state").ShouldBeFalse();
        query.Count.ShouldBe(2);
    }

    [Theory]
    [InlineData(Page, Page)]
    [InlineData(Page + "?code=abc&state=1", Page)]
    [InlineData(Page + "#top", Page)]
    [InlineData(Page + "?code=abc#top", Page)]
    public void ReturnAddress_IsThePageWithoutQueryOrFragment(string pageAddress, string expected)
    {
        DataHolderSession.ReturnAddress(pageAddress).ShouldBe(expected);
    }

    // ---------- registration ----------

    [Fact]
    public void Registration_NamesTheRedirectUrisAsReturnAddresses()
    {
        var redirectUris = new List<string> { Page, "https://udaped.example.org/udapTieredOAuth" };
        var document = AuthorizationCodeDocument(redirectUris);

        DataHolderSession.AddPostLogoutRedirectUris(document, redirectUris);

        var json = JsonNode.Parse(JsonSerializer.Serialize(document))!;
        json["post_logout_redirect_uris"]!.AsArray().Select(n => n!.GetValue<string>()).ShouldBe(redirectUris);
        json["redirect_uris"]!.AsArray().Select(n => n!.GetValue<string>()).ShouldBe(redirectUris);
    }

    [Fact]
    public void Registration_NoRedirectUris_NoReturnAddresses()
    {
        var document = UdapDcrBuilderForClientCredentialsUnchecked.Create().Build();

        DataHolderSession.AddPostLogoutRedirectUris(document, null);
        DataHolderSession.AddPostLogoutRedirectUris(document, []);

        document.ContainsKey(DataHolderSession.PostLogoutRedirectUris).ShouldBeFalse();
    }

    /// <summary>
    /// The page sends the document to the signing side as JSON, shows the statement that comes back, and sends
    /// that text back to be signed. The signing side copies claims its builder has no method for. The field has
    /// to come out of both trips as an array of strings in the signed statement.
    /// </summary>
    [Fact]
    public void Registration_ReturnAddressesSurviveTheTripsToTheSigningSide()
    {
        var redirectUris = new List<string> { Page };
        var document = AuthorizationCodeDocument(redirectUris);
        DataHolderSession.AddPostLogoutRedirectUris(document, redirectUris);

        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=UdapEd test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

        // First trip: the document, as the page builds it.
        var statement = SignedPayload(JsonSerializer.Serialize(document), certificate);
        ReturnAddresses(statement).ShouldBe(redirectUris);

        // Second trip: the statement text the user saw, and may have edited.
        var edited = JsonNode.Parse(statement)!;
        edited["client_name"] = "Edited by the user";
        var signedAgain = SignedPayload(edited.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), certificate);

        ReturnAddresses(signedAgain).ShouldBe(redirectUris);
        JsonNode.Parse(signedAgain)!["client_name"]!.GetValue<string>().ShouldBe("Edited by the user");
    }

    [Fact]
    public void RegistrationResponse_ShowsTheReturnAddressesTheServerStored()
    {
        var response = JsonSerializer.Deserialize<RegistrationDocument>(
            $$"""{"client_id":"abc","redirect_uris":["{{Page}}"],"post_logout_redirect_uris":["{{Page}}"]}""")!;

        response.PostLogoutRedirectUris.ShouldBe([Page]);
        JsonSerializer.Serialize(response).ShouldContain("\"post_logout_redirect_uris\":[");
    }

    private static UdapDynamicClientRegistrationDocument AuthorizationCodeDocument(ICollection<string> redirectUris) =>
        UdapDcrBuilderForAuthorizationCodeUnchecked.Create()
            .WithAudience("https://as.example.org/connect/register")
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("UdapEd")
            .WithResponseTypes(new HashSet<string> { "code" })
            .WithRedirectUrls(redirectUris)
            .WithScope("openid")
            .Build();

    /// <summary>What the signing side does with a document it received as JSON: copy the claims over, sign, decode.</summary>
    private static string SignedPayload(string json, X509Certificate2 certificate)
    {
        var received = JsonSerializer.Deserialize<UdapDynamicClientRegistrationDocument>(json)!;
        var builder = UdapDcrBuilderForAuthorizationCodeUnchecked.Create([certificate]);

        builder
            .WithAudience(received.Audience)
            .WithExpiration(received.Expiration.GetValueOrDefault())
            .WithJwtId(received.JwtId)
            .WithClientName(received.ClientName!)
            .WithResponseTypes(received.ResponseTypes)
            .WithRedirectUrls(received.RedirectUris)
            .WithScope(received.Scope!);

        foreach (var claim in received)
        {
            if (!builder.Document.ContainsKey(claim.Key))
            {
                builder.Document[claim.Key] = claim.Value;
            }
        }

        var signed = SignedSoftwareStatementBuilder<UdapDynamicClientRegistrationDocument>
            .Create([certificate], builder.Document)
            .Build("RS256");

        return Base64UrlEncoder.Decode(signed.Split('.')[1]);
    }

    private static List<string> ReturnAddresses(string statement) =>
        JsonNode.Parse(statement)![DataHolderSession.PostLogoutRedirectUris]!.AsArray()
            .Select(n => n!.GetValue<string>())
            .ToList();

    private static string Jwt(JsonObject payload) =>
        $"{Base64UrlEncoder.Encode("""{"alg":"RS256","typ":"JWT"}""")}.{Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payload.ToJsonString()))}.c2ln";
}
