#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Shared.Model;

namespace UtilityTests;

/// <summary>The rules for the names of a set of certificates, which the page and the server both apply.</summary>
public class CertificateSetNamesTests
{
    private static CertificateSetKind Kind(params string[] prefixes) => new()
    {
        MinNames = 1, MaxNames = 3, NameTypes = ["uri", "dns", "email"], RequiredNameTypes = ["uri"], UriPrefixes = [.. prefixes]
    };

    private static CertificateName Uri(string value) => new("uri", value);

    [Fact]
    public void NamesThatFitHaveNoProblem() =>
        CertificateSetNames.Problem(Kind("https://client.example/"),
            [Uri("https://client.example/app"), new CertificateName("dns", "client.example"), new CertificateName("email", "me@client.example")]).ShouldBeNull();

    [Theory]
    [InlineData("uri", "https://elsewhere.example/app", "does not start with https://client.example/ or urn:client:")]
    [InlineData("uri", "HTTPS://client.example/app", "does not start with")]
    [InlineData("uri", "not a uri", "without spaces")]
    [InlineData("uri", "client.example", "is not a URI")]
    [InlineData("uri", "", "without spaces")]
    [InlineData("email", "client.example", "is not an email address")]
    [InlineData("email", "@client.example", "is not an email address")]
    [InlineData("email", "me@", "is not an email address")]
    [InlineData("ip", "10.0.0.1", "takes no names of the kind \"ip\"")]
    public void ANameThatDoesNotFitIsSaidInASentence(string type, string value, string sentence) =>
        CertificateSetNames.Problem(Kind("https://client.example/", "urn:client:"), new CertificateName(type, value)).ShouldNotBeNull().ShouldContain(sentence);

    [Fact]
    public void WithoutPrefixesAnyUriWillDo() =>
        CertificateSetNames.Problem(Kind(), Uri("urn:anything:at-all")).ShouldBeNull();

    [Fact]
    public void TheNumberOfNamesAndTheKindsThatMustBeThereAreChecked()
    {
        var kind = Kind();

        CertificateSetNames.Problem(kind, []).ShouldBe("Give 1 to 3 subject alternative names.");
        CertificateSetNames.Problem(kind, [Uri("urn:a"), Uri("urn:b"), Uri("urn:c"), Uri("urn:d")]).ShouldBe("Give 1 to 3 subject alternative names.");
        CertificateSetNames.Problem(kind, [new CertificateName("dns", "client.example")]).ShouldNotBeNull().ShouldContain("at least one name of the kind \"uri\"");
        CertificateSetNames.Problem(kind, [Uri("urn:a"), Uri("urn:a")]).ShouldBe("\"urn:a\" is given twice.");

        kind.MinNames = kind.MaxNames = 2;
        CertificateSetNames.Problem(kind, [Uri("urn:a")]).ShouldBe("Give exactly 2 subject alternative names.");
    }

    [Theory]
    [InlineData("uri", "https://client.example/app", "https://client.example/app/expired")]
    [InlineData("dns", "client.example", "expired.client.example")]
    [InlineData("email", "me@client.example", "me+expired@client.example")]
    [InlineData("ip", "10.0.0.1", "10.0.0.1")]
    public void APreviewAppliesThePatternOfItsKindOfName(string type, string value, string expected) =>
        CertificateSetNames.Preview(
            new CertificateSetNamePatterns { Uri = "{name}/expired", Dns = "expired.{name}", Email = "{local}+expired@{domain}" },
            new CertificateName(type, value)).ShouldBe(expected);

    [Fact]
    public void WithoutPatternsANameIsCarriedAsGiven() =>
        CertificateSetNames.Preview(null, Uri("https://client.example/app")).ShouldBe("https://client.example/app");
}
