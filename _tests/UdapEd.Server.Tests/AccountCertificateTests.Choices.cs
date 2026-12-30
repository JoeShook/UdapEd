#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Shouldly;
using UdapEd.Server.Certificates;

namespace UdapEd.Server.Tests;

/// <summary>
/// What a person may choose about a certificate besides its names: how long it lasts and what kind of key it has,
/// each within what the profile allows.
/// </summary>
public partial class AccountCertificateTests
{
    private const string PostQuantumKey = "ML-DSA-65";

    /// <summary>The lifetime in the order Sigyll received; null when the order leaves it to the profile.</summary>
    private int? DaysOrdered() =>
        _sigyll.LastOrder.ShouldNotBeNull().TryGetProperty("validityDays", out var days) && days.ValueKind != JsonValueKind.Null
            ? days.GetInt32()
            : null;

    /// <summary>The order was refused as a bad request by UdapEd itself: Sigyll received no order, and no key or record was kept.</summary>
    private async Task ShouldBeRefusedHere(HttpResponseMessage response, string sentence)
    {
        var said = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest, said);
        said.ShouldContain(sentence);
        _sigyll.LastOrder.ShouldBeNull();
        _certificateKeys.Stored.ShouldBeEmpty();
        (await Rows()).ShouldBe(0);
    }

    [Fact]
    public async Task TheOfferListsEveryKeyTheProfileAllowsThatUdapEdMakesTheDefaultFirst()
    {
        // In Sigyll's order, which is not UdapEd's, and with one UdapEd does not make.
        _sigyll.AllowedKeys[(Domain, Profile)] =
            [CertificateKeys.Rsa2048, PostQuantumKey, CertificateKeys.EcdsaP256, CertificateKeys.EcdsaP384];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var offered = (await Offered(person)).Profiles.ShouldHaveSingleItem();

        offered.KeyAlgorithms.ShouldBe([CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048]);
        offered.KeyAlgorithm.ShouldBe(offered.KeyAlgorithms[0]);
    }

    /// <summary>The profile's longest is 365 days; the server may be set to less, and then that is the longest.</summary>
    [Theory]
    [InlineData(null, 1, 1)]
    [InlineData(null, 7, 7)]
    [InlineData(null, 365, 365)]
    [InlineData(null, null, null)]
    [InlineData(90, 30, 30)]
    [InlineData(90, 90, 90)]
    [InlineData(90, null, 90)]
    [InlineData(1000, null, 365)]
    public async Task TheOrderCarriesTheLifetimeAskedForOrTheServersOwnWhenNoneIs(int? configured, int? asked, int? ordered)
    {
        var server = await ConnectedServer(validityDays: configured);
        using var person = server.SignedIn(Person());

        await Order(person, validityDays: asked);

        DaysOrdered().ShouldBe(ordered);
    }

    [Theory]
    [InlineData(null, 0, "at least one day")]
    [InlineData(null, -1, "at least one day")]
    [InlineData(null, 366, "at most 365 days")]
    [InlineData(90, 91, "at most 90 days")]
    public async Task ALifetimeTheKindDoesNotHaveIsRefusedBeforeAKeyIsKeptOrSigyllIsAsked(int? configured, int asked, string sentence)
    {
        var server = await ConnectedServer(validityDays: configured);
        using var person = server.SignedIn(Person());

        await ShouldBeRefusedHere(await Ask(person, validityDays: asked), sentence);
    }

    [Theory]
    [InlineData(CertificateKeys.Rsa2048)]
    [InlineData(CertificateKeys.EcdsaP256)]
    public async Task ACertificateHasTheKindOfKeyAskedForAndSoDoesItsRenewal(string asked)
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [.. CertificateKeys.Preferred];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        (await Offered(person)).Profiles.ShouldHaveSingleItem().KeyAlgorithm.ShouldNotBe(asked);

        var issued = await Order(person, keyAlgorithm: asked);

        ShouldHaveTheKeyAskedForIn(_sigyll.LastOrder.ShouldNotBeNull().GetProperty("csr").GetString()!, issued.CertificatePem);
        issued.KeyAlgorithm.ShouldBe(asked);
        (await List(person)).ShouldHaveSingleItem().KeyAlgorithm.ShouldBe(asked);
        await ShouldHaveAndUse(person, issued);

        var renewed = await Renew(person, issued);

        ShouldHaveTheKeyAskedForIn(_sigyll.RenewalsAsked.ShouldHaveSingleItem().Text("csr").ShouldNotBeNull(), renewed.CertificatePem);
        renewed.SerialNumber.ShouldNotBe(issued.SerialNumber);
        renewed.KeyAlgorithm.ShouldBe(asked);
        (await List(person)).ShouldHaveSingleItem().KeyAlgorithm.ShouldBe(asked);

        // The certificate is for the signing request's key, so the kind of the one is the kind of the other.
        void ShouldHaveTheKeyAskedForIn(string csr, string certificatePem)
        {
            var request = CertificateRequest.LoadSigningRequestPem(
                csr, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            using var certificate = X509Certificate2.CreateFromPem(certificatePem);
            certificate.PublicKey.ExportSubjectPublicKeyInfo().ShouldBe(request.PublicKey.ExportSubjectPublicKeyInfo());
            TestCertificateAuthority.KeyAlgorithmOf(certificate).ShouldBe(asked);
        }
    }

    [Theory]
    [InlineData(CertificateKeys.EcdsaP256)] // UdapEd makes it, the profile does not allow it.
    [InlineData(PostQuantumKey)] // The profile allows it, UdapEd does not make it.
    [InlineData("no such key")]
    public async Task AKeyThatIsNotOfferedIsRefusedBeforeOneIsKeptOrSigyllIsAsked(string asked)
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.EcdsaP384, CertificateKeys.Rsa2048, PostQuantumKey];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        await ShouldBeRefusedHere(
            await Ask(person, keyAlgorithm: asked), $"takes a key that is {CertificateKeys.EcdsaP384} or {CertificateKeys.Rsa2048}.");
    }
}

/// <summary>Which of the keys a profile allows UdapEd can make. Needs no server.</summary>
public class CertificateKeyChoiceTests
{
    /// <summary>What a profile allows, and what UdapEd makes of it, in the order it prefers.</summary>
    public static TheoryData<string[], string[]> Allowed => new()
    {
        { ["RSA-2048", "ECDSA-P256", "ECDSA-P384"], [CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048] },
        { ["RSA-2048", "ML-DSA-65", "RSA-4096", "ECDSA-P256"], [CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048, CertificateKeys.Rsa4096] },
        { ["RSA-4096", "RSA-3072", "RSA-2048", "ECDSA-P521"], [CertificateKeys.Rsa2048, CertificateKeys.Rsa3072, CertificateKeys.Rsa4096] },
        { ["Rsa2048", "ecdsa_p384"], [CertificateKeys.EcdsaP384, CertificateKeys.Rsa2048] },
        { ["ECDSA-P384", "ecdsa_p384", "EcdsaP384"], [CertificateKeys.EcdsaP384] },
        { ["ML-DSA-65", "ECDSA-P521"], [] },
        { [], [] }
    };

    [Theory]
    [MemberData(nameof(Allowed))]
    public void EveryAllowedKeyUdapEdMakesIsNamedItsOwnWayAndInItsOwnOrder(string[] allowed, string[] made)
    {
        CertificateKeys.AllAmong(allowed).ShouldBe(made);
        CertificateKeys.Among(allowed).ShouldBe(made.FirstOrDefault());
    }
}
