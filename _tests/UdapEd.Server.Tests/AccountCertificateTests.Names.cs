#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A certificate that carries several names: they are asked for together, in the order and the spelling the person
/// gave them, and a renewal asks for the same ones again.
/// </summary>
public partial class AccountCertificateTests
{
    /// <summary>Not in alphabetical order, and each one a name something could tidy: no path, upper case, a trailing slash, no host.</summary>
    private static readonly string[] SeveralNames =
        ["https://udaped.example", "https://Client.Example/Apps/One/", "urn:oid:2.999.1#T-TREAT", Name];

    private static async Task<MyCertificate> OrderNaming(HttpClient person, IReadOnlyList<string> names)
    {
        var response = await Ask(person, names: names);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<MyCertificate>(body, Web)!;
    }

    /// <summary>The URIs in the signing request's subject alternative name, letter for letter. Any other kind of name fails the test.</summary>
    private static List<string> UrisAskedForIn(string csrPem)
    {
        var request = CertificateRequest.LoadSigningRequestPem(
            csrPem, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        var extension = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().ShouldHaveSingleItem();

        // Read as DER and not through Uri, which would hide a slash that was added.
        var names = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
        var uris = new List<string>();

        while (names.HasData)
        {
            // GeneralName, choice 6: uniformResourceIdentifier.
            uris.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6)));
        }

        return uris;
    }

    private static void ShouldCarry(MyCertificate certificate, IReadOnlyList<string> names)
    {
        certificate.SubjectAltNames.ShouldBe(names.Select(name => new CertificateName("uri", name)));
        certificate.SubjectAltName.ShouldBe(names[0]);
    }

    [Fact]
    public async Task ACertificateCarriesEveryNameAskedForInOrderAndAsTyped()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var issued = await OrderNaming(person, SeveralNames);

        var order = _sigyll.LastOrder.ShouldNotBeNull();
        order.GetProperty("subjectAltNames").EnumerateArray()
            .Select(name => (name.GetProperty("type").GetString(), name.GetProperty("value").GetString()))
            .ShouldBe(SeveralNames.Select(name => ((string?)"uri", (string?)name)));
        UrisAskedForIn(order.GetProperty("csr").GetString()!).ShouldBe(SeveralNames);

        ShouldCarry(issued, SeveralNames);
        ShouldCarry((await List(person)).ShouldHaveSingleItem(), SeveralNames);
    }

    [Theory]
    [MemberData(nameof(SubjectAltNameListTests.Unusable), MemberType = typeof(SubjectAltNameListTests))]
    public async Task NamesThatCannotAllBeTakenAreRefusedBeforeAKeyIsMadeOrSigyllIsAsked(string[] names, string sentence)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var response = await Ask(person, names: names);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).ShouldContain(sentence);
        _sigyll.ApiCalls.ShouldBe(0);
        _certificateKeys.Stored.ShouldBeEmpty();
        (await Rows()).ShouldBe(0);
    }

    [Fact]
    public async Task ARenewalAsksForEveryNameAgain()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var old = await OrderNaming(person, SeveralNames);

        var renewed = await Renew(person, old);

        renewed.SerialNumber.ShouldNotBe(old.SerialNumber);
        UrisAskedForIn(_sigyll.RenewalsAsked.ShouldHaveSingleItem().Text("csr").ShouldNotBeNull()).ShouldBe(SeveralNames);
        ShouldCarry(renewed, SeveralNames);
        ShouldCarry((await List(person)).ShouldHaveSingleItem(), SeveralNames);
    }
}

/// <summary>Which lists of names one certificate can be asked for with. Needs no server.</summary>
public class SubjectAltNameListTests
{
    private const string One = "https://client.example/one";
    private const string Two = "https://client.example/two";

    private static string[] Many(int count) => [.. Enumerable.Range(1, count).Select(number => $"https://client.example/{number}")];

    /// <summary>Lists that are refused, each with words from the sentence that says why.</summary>
    public static TheoryData<string[], string> Unusable => new()
    {
        { [], "Give the certificate a subject alternative name." },
        { Many(SubjectAltNameRules.MaxNames + 1), "at most 10 subject alternative names" },
        { [One, Two, One], "is given twice" },
        { [One, "client/my-laptop", Two], "A subject alternative name is a URI" },
        { [One, ""], "Give the certificate a subject alternative name." }
    };

    [Theory]
    [MemberData(nameof(Unusable))]
    public void AListWithAProblemIsNotTaken(string[] names, string sentence) =>
        SubjectAltNameRules.Problem(names).ShouldNotBeNull().ShouldContain(sentence);

    [Fact]
    public void NoListAtAllIsNotTaken() => SubjectAltNameRules.Problem((IReadOnlyList<string>?)null).ShouldNotBeNull();

    [Fact]
    public void ANameGivenTwiceIsTheOneNamed() => SubjectAltNameRules.Problem([One, Two, Two]).ShouldNotBeNull().ShouldContain(Two);

    [Theory]
    [InlineData(1)]
    [InlineData(SubjectAltNameRules.MaxNames)]
    public void AsManyNamesAsTheLimitAreTaken(int count) => SubjectAltNameRules.Problem(Many(count)).ShouldBeNull();

    /// <summary>A certificate carries names letter for letter, so these are two names and not one given twice.</summary>
    [Theory]
    [InlineData("https://client.example", "https://client.example/")]
    [InlineData("https://client.example/app", "https://client.example/App")]
    public void NamesThatDifferInOneCharacterAreDifferentNames(string name, string other) =>
        SubjectAltNameRules.Problem([name, other]).ShouldBeNull();
}
