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
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Shouldly;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A person's certificates from a real Sigyll: its portal gives UdapEd a token for its key, its CA signs, and
/// what comes back is opened and checked against that CA. The recipe makes two certificates that work and three
/// that must not. Every certificate here counts towards Sigyll's hourly limit, so no test makes more than it needs.
/// </summary>
[Collection(DatabaseCollection.Name)]
[Trait("Category", "RealSigyll")]
public class RealSigyllTests(RealSigyll sigyll) : IClassFixture<RealSigyll>
{
    private const string Mine = "api/my-certificates";
    private const string ReadyMade = "api/my-certificate-sets/ready-made";
    private const string Password = "opens-it-once";

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private static readonly HttpClient Published = new();

    private static async Task<T> Read<T>(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return JsonSerializer.Deserialize<T>(body, Web)!;
    }

    private static async Task<MyCertificateSet> EnsureReadyMade(HttpClient person)
    {
        var answer = await Read<ReadyMadeCertificates>(await person.PostAsync(ReadyMade, null));
        answer.Available.ShouldBeTrue();
        answer.Fresh.ShouldBeTrue();

        return answer.Set.ShouldNotBeNull();
    }

    private static MyCertificate Entry(MyCertificateSet set, string label) => set.Certificates.Single(certificate => certificate.Label == label);

    /// <summary>The certificate's PKCS #12 file, downloaded and opened under a password the person chose.</summary>
    private static async Task<X509Certificate2Collection> Download(HttpClient person, MyCertificate certificate)
    {
        var response = await person.PostAsJsonAsync($"{Mine}/{certificate.Id}/download", new MyCertificateDownload { Password = Password });
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        return Pkcs12Reading.Open(await response.Content.ReadAsByteArrayAsync(), Password);
    }

    /// <summary>What a server that trusts the CA's root, and nothing else, finds wrong with the certificate. Revocation is looked at apart.</summary>
    private X509ChainStatusFlags ProblemsWith(X509Certificate2 certificate, params IEnumerable<X509Certificate2> sent)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(sigyll.Root);
        chain.ChainPolicy.ExtraStore.AddRange((X509Certificate2[])[sigyll.Issuing, .. sent]);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.Build(certificate);

        return chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, status) => all | status.Status);
    }

    /// <summary>The certificate's own revocation list, fetched from the address in it and signed by its CA.</summary>
    private async Task<X509Crl> RevocationList(X509Certificate2 certificate)
    {
        var points = CrlDistPoint.GetInstance(X509ExtensionUtilities.FromExtensionValue(
            new X509CertificateParser().ReadCertificate(certificate.RawData).GetExtensionValue(X509Extensions.CrlDistributionPoints)));
        var address = GeneralNames.GetInstance(points.GetDistributionPoints().ShouldHaveSingleItem().DistributionPointName.Name)
            .GetNames().ShouldHaveSingleItem().Name.ToString();
        var list = new X509CrlParser().ReadCrl(await Published.GetByteArrayAsync(address));
        list.Verify(new X509CertificateParser().ReadCertificate(sigyll.Issuing.RawData).GetPublicKey());

        return list;
    }

    private async Task<bool> IsRevoked(X509Certificate2 certificate) =>
        (await RevocationList(certificate)).IsRevoked(new X509CertificateParser().ReadCertificate(certificate.RawData));

    /// <summary>The certificate says where its issuer's certificate is, and it is there.</summary>
    private async Task ShouldLeadToItsIssuer(X509Certificate2 certificate)
    {
        var access = certificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().ShouldHaveSingleItem();
        var issuer = await Published.GetByteArrayAsync(access.EnumerateCAIssuersUris().ShouldHaveSingleItem());
        issuer.ShouldBe(sigyll.Issuing.RawData);
    }

    [RealSigyllFact]
    public async Task UdapEdSignsInWithItsKeyAndReadsWhatItWasGranted()
    {
        using var admin = sigyll.Administrator();

        var connection = await Read<SigyllConnectionResult>(await admin.PostAsync("api/admin/sigyll-connection/test", null));

        connection.Worked.ShouldBeTrue($"{connection.FailedStep} {connection.Status} {connection.Error}: {connection.Description}");
        connection.Profiles.ShouldBe([$"{sigyll.Sigyll.Profile} in {sigyll.Sigyll.TrustDomain}"]);

        var client = sigyll.Server.Services.GetRequiredService<SigyllClient>();
        (await client.GetProfilesAsync()).ShouldHaveSingleItem().KeyAlgorithms.ShouldBe(["RSA-2048", "ECDSA-P384"], ignoreOrder: true);
        var recipe = (await client.GetRecipesAsync()).ShouldHaveSingleItem();
        recipe.Recipe.ShouldBe(sigyll.Sigyll.Recipe);
        recipe.Certificates.Select(certificate => (certificate.Label, certificate.Fault?.Code)).ShouldBe(
            [("rsa", null), ("ecdsa", null), ("expired", "expired"), ("revoked", "revoked"), ("untrusted", "untrusted")]);
    }

    [RealSigyllFact]
    public async Task APersonsReadyMadeSetIsMadeTheFirstTimeAndOnlyReadAfterThat()
    {
        using var person = sigyll.NewPerson();
        var before = await Read<ReadyMadeCertificates>(await person.GetAsync(ReadyMade));
        before.Available.ShouldBeTrue();
        before.Set.ShouldBeNull();

        var made = await EnsureReadyMade(person);

        made.Complete.ShouldBeTrue();
        made.Failed.ShouldBeEmpty();
        made.Certificates.Select(certificate => (certificate.Label, certificate.ExpectedToWork, certificate.State)).ShouldBe(
        [
            ("ecdsa", true, MyCertificate.Issued), ("rsa", true, MyCertificate.Issued), ("expired", false, MyCertificate.Expired),
            ("revoked", false, MyCertificate.Revoked), ("untrusted", false, MyCertificate.Issued)
        ]);

        var again = await EnsureReadyMade(person);
        again.Id.ShouldBe(made.Id);
        again.RunId.ShouldBe(made.RunId);
        (await Read<List<MyCertificate>>(await person.GetAsync(Mine))).Count.ShouldBe(5);
    }

    [RealSigyllFact]
    public async Task EveryCertificateOfTheReadyMadeSetIsWhatItIsSaidToBe()
    {
        using var person = sigyll.NewPerson();
        var set = await EnsureReadyMade(person);

        foreach (var (label, keyAlgorithm, keySize) in new[] { ("rsa", "RSA", 2048), ("ecdsa", "ECC", 384) })
        {
            var good = (await Download(person, Entry(set, label))).ShouldHoldItsKeyAndIssuers(Entry(set, label).CertificatePem, sigyll.Issuing, sigyll.Root);
            good.PublicKey.Oid.FriendlyName.ShouldBe(keyAlgorithm);
            (good.GetRSAPublicKey()?.KeySize ?? good.GetECDsaPublicKey()!.KeySize).ShouldBe(keySize);
            ProblemsWith(good).ShouldBe(X509ChainStatusFlags.NoError);
            await ShouldLeadToItsIssuer(good);
            (await IsRevoked(good)).ShouldBeFalse();
        }

        // Wrong in one way each, and in no other.
        var expired = (await Download(person, Entry(set, "expired"))).ShouldHoldItsKeyAndIssuers(Entry(set, "expired").CertificatePem, sigyll.Issuing, sigyll.Root);
        expired.NotAfter.ShouldBeLessThan(DateTime.Now);
        ProblemsWith(expired).ShouldBe(X509ChainStatusFlags.NotTimeValid);
        (await IsRevoked(expired)).ShouldBeFalse();

        var revoked = (await Download(person, Entry(set, "revoked"))).ShouldHoldItsKeyAndIssuers(Entry(set, "revoked").CertificatePem, sigyll.Issuing, sigyll.Root);
        ProblemsWith(revoked).ShouldBe(X509ChainStatusFlags.NoError);
        (await IsRevoked(revoked)).ShouldBeTrue();

        var opened = await Download(person, Entry(set, "untrusted"));
        var untrusted = opened.Single(certificate => certificate.HasPrivateKey);
        var sent = opened.Where(certificate => !certificate.HasPrivateKey).ToList();
        opened.ShouldHoldItsKeyAndIssuers(Entry(set, "untrusted").CertificatePem, [.. sent]);
        untrusted.NotAfter.ShouldBeGreaterThan(DateTime.Now);
        sent.ShouldNotContain(certificate => certificate.Thumbprint == sigyll.Issuing.Thumbprint || certificate.Thumbprint == sigyll.Root.Thumbprint);
        ProblemsWith(untrusted, sent).ShouldBe(X509ChainStatusFlags.UntrustedRoot);
    }

    [RealSigyllFact]
    public async Task ACertificateNoCaCanRevokeIsRefusedInSigyllsWordsAndStaysAsItWas()
    {
        using var person = sigyll.NewPerson();
        var untrusted = Entry(await EnsureReadyMade(person), "untrusted");

        var response = await person.PostAsync($"{Mine}/{untrusted.Id}/revoke", null);
        var said = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict, said);
        said.ShouldContain("Sigyll said: This certificate cannot be revoked.");
        var after = (await Read<List<MyCertificate>>(await person.GetAsync(Mine))).Single(certificate => certificate.Id == untrusted.Id);
        after.State.ShouldBe(MyCertificate.Issued);
        after.RevokedAt.ShouldBeNull();
    }

    [RealSigyllFact]
    public async Task AReadyMadeSetThatNoLongerWorksIsReplacedAndNothingOfItIsLeft()
    {
        using var person = sigyll.NewPerson();
        var old = await EnsureReadyMade(person);

        foreach (var label in new[] { "rsa", "ecdsa" })
        {
            using var revoked = X509Certificate2.CreateFromPem(Entry(old, label).CertificatePem);
            (await Read<MyCertificate>(await person.PostAsync($"{Mine}/{Entry(old, label).Id}/revoke", null))).State.ShouldBe(MyCertificate.Revoked);
            (await IsRevoked(revoked)).ShouldBeTrue();
        }

        var made = await EnsureReadyMade(person);

        made.Id.ShouldNotBe(old.Id);
        // The old set holds a certificate no CA can revoke, and has to go all the same.
        (await Read<List<MyCertificateSet>>(await person.GetAsync("api/my-certificate-sets"))).Select(set => set.Id).ShouldBe([made.Id]);
        (await Read<List<MyCertificate>>(await person.GetAsync(Mine))).Select(certificate => certificate.Id)
            .ShouldBe(made.Certificates.Select(certificate => certificate.Id), ignoreOrder: true);
    }

    [RealSigyllFact]
    public async Task ASetWithACertificateNoCaCanRevokeIsDeletedWhole()
    {
        using var person = sigyll.NewPerson();
        var set = await EnsureReadyMade(person);

        var response = await person.DeleteAsync($"api/my-certificate-sets/{set.Id}");

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync());
        (await Read<List<MyCertificate>>(await person.GetAsync(Mine))).ShouldBeEmpty();
        // What still worked is worth nothing now.
        using var worked = X509Certificate2.CreateFromPem(Entry(set, "rsa").CertificatePem);
        (await IsRevoked(worked)).ShouldBeTrue();
    }

    [RealSigyllFact]
    public async Task ACertificateOrderedOnItsOwnHasTheKeyUdapEdChose()
    {
        const string name = "https://udaped.example.test/client/on-its-own";
        using var person = sigyll.NewPerson();

        var ordered = await Read<MyCertificate>(await person.PostAsJsonAsync(Mine, new MyCertificateRequest
        {
            TrustDomainId = sigyll.Sigyll.TrustDomainId, ProfileId = sigyll.Sigyll.ProfileId, Label = "On its own", SubjectAltNames = [name]
        }));

        ordered.KeyAlgorithm.ShouldBe("ECDSA-P384");
        ordered.SetId.ShouldBeNull();
        var certificate = (await Download(person, ordered)).ShouldHoldItsKeyAndIssuers(ordered.CertificatePem, sigyll.Issuing, sigyll.Root);
        certificate.GetECDsaPublicKey().ShouldNotBeNull().KeySize.ShouldBe(384);
        certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().ShouldHaveSingleItem().Format(false).ShouldContain(name);
        ProblemsWith(certificate).ShouldBe(X509ChainStatusFlags.NoError);
        await ShouldLeadToItsIssuer(certificate);
        (await IsRevoked(certificate)).ShouldBeFalse();
    }
}
