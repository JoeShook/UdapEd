#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Shouldly;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10

namespace UdapEd.Server.Tests;

/// <summary>
/// What a person may choose about a certificate besides its names: how long it lasts and what kind of key it has,
/// each within what the profile allows.
/// </summary>
public partial class AccountCertificateTests
{
    /// <summary>A key a profile may allow and UdapEd does not make on any platform.</summary>
    private const string NotMadeKey = "ECDSA-P521";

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
            [CertificateKeys.Rsa2048, NotMadeKey, CertificateKeys.EcdsaP256, CertificateKeys.EcdsaP384];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var offered = (await Offered(person)).Profiles.ShouldHaveSingleItem();

        offered.KeyAlgorithms.ShouldBe([CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048]);
        offered.KeyAlgorithm.ShouldBe(offered.KeyAlgorithms[0]);
    }

    [MlDsaFact]
    public async Task AProfileThatAllowsBothKindsOfKeyOffersThePostQuantumOneLastAndOrdersTheClassicalOneUnasked()
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.MlDsa87, CertificateKeys.Rsa2048, CertificateKeys.EcdsaP384];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var offered = (await Offered(person)).Profiles.ShouldHaveSingleItem();

        offered.KeyAlgorithms.ShouldBe([CertificateKeys.EcdsaP384, CertificateKeys.Rsa2048, CertificateKeys.MlDsa87]);
        offered.KeyAlgorithm.ShouldBe(CertificateKeys.EcdsaP384);
        (await Order(person)).KeyAlgorithm.ShouldBe(CertificateKeys.EcdsaP384);
    }

    [MlDsaFact]
    public async Task AnOrderWithAPostQuantumKeyIsShownHowItWentAndSignsASoftwareStatement()
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.MlDsa87];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        var response = await Ask(person, showMechanics: true);
        var said = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, said);
        var issued = JsonSerializer.Deserialize<MyCertificate>(said, Web)!;

        var mechanics = issued.Mechanics.ShouldNotBeNull();
        mechanics.Key.Single(f => f.Name == "Algorithm").Value.ShouldBe(CertificateKeys.MlDsa87);
        mechanics.SigningRequest.ShouldNotBeNull().Fields.Single(f => f.Name == "Public key").Value.ShouldBe("ML-DSA-87");
        mechanics.Certificate.ShouldNotBeNull().Fields.Single(f => f.Name == "Public key").Value.ShouldBe("ML-DSA-87");
        ShouldHoldNothingToUseAgain(said);

        await Use(person, issued);
        var loaded = await Loaded(person);
        loaded.SigningAlgorithm.ShouldBe(CertificateKeys.MlDsa87);
        SigningAlgorithmChoices.For(loaded).ShouldBe([CertificateKeys.MlDsa87]);

        var built = await person.PostAsJsonAsync($"Register/BuildSoftwareStatement/ClientCredentials?alg={loaded.SigningAlgorithm}", new
        {
            client_name = "test", grant_types = new[] { "client_credentials" }, token_endpoint_auth_method = "private_key_jwt",
            scope = "system/*.read", iss = issued.SubjectAltName, sub = issued.SubjectAltName, aud = "https://server.example/register"
        });
        built.StatusCode.ShouldBe(HttpStatusCode.OK, await built.Content.ReadAsStringAsync());
        using var header = JsonDocument.Parse((await built.Content.ReadFromJsonAsync<RawSoftwareStatementAndHeader>(Web))!.Header);
        header.RootElement.GetProperty("alg").GetString().ShouldBe(CertificateKeys.MlDsa87);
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
    [MlDsaInlineData(CertificateKeys.MlDsa87)]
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
    [InlineData(CertificateKeys.MlDsa87)] // Nor this one, whether or not the platform makes it.
    [InlineData(NotMadeKey)] // The profile allows it, UdapEd does not make it.
    [InlineData("no such key")]
    public async Task AKeyThatIsNotOfferedIsRefusedBeforeOneIsKeptOrSigyllIsAsked(string asked)
    {
        _sigyll.AllowedKeys[(Domain, Profile)] = [CertificateKeys.EcdsaP384, CertificateKeys.Rsa2048, NotMadeKey];
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());

        await ShouldBeRefusedHere(
            await Ask(person, keyAlgorithm: asked), $"takes a key that is {CertificateKeys.EcdsaP384} or {CertificateKeys.Rsa2048}.");
    }
}

/// <summary>Which of the keys a profile allows UdapEd can make. Needs no server.</summary>
public class CertificateKeyChoiceTests
{
    private static string[] WherePlatformMakes(params string[] postQuantum) => MLDsa.IsSupported ? postQuantum : [];

    /// <summary>What a profile allows, and what UdapEd makes of it, in the order it prefers.</summary>
    public static TheoryData<string[], string[]> Allowed => new()
    {
        { ["RSA-2048", "ECDSA-P256", "ECDSA-P384"], [CertificateKeys.EcdsaP384, CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048] },
        { ["RSA-2048", "ML-DSA-65", "RSA-4096", "ECDSA-P256"], [CertificateKeys.EcdsaP256, CertificateKeys.Rsa2048, CertificateKeys.Rsa4096, .. WherePlatformMakes(CertificateKeys.MlDsa65)] },
        { ["RSA-4096", "RSA-3072", "RSA-2048", "ECDSA-P521"], [CertificateKeys.Rsa2048, CertificateKeys.Rsa3072, CertificateKeys.Rsa4096] },
        { ["Rsa2048", "ecdsa_p384"], [CertificateKeys.EcdsaP384, CertificateKeys.Rsa2048] },
        { ["ECDSA-P384", "ecdsa_p384", "EcdsaP384"], [CertificateKeys.EcdsaP384] },
        { ["ML-DSA-65", "ECDSA-P521"], WherePlatformMakes(CertificateKeys.MlDsa65) },
        { ["ML-DSA-44", "ml_dsa_87", "MLDSA65"], WherePlatformMakes(CertificateKeys.MlDsa87, CertificateKeys.MlDsa65, CertificateKeys.MlDsa44) },
        { ["SLH-DSA-SHA2-128S", "ECDSA-P521"], [] },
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
