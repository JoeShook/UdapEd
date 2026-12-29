#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;

namespace SigyllE2E.Setup;

/// <summary>
/// What an administrator does on the pages of a new Sigyll before anyone can order from it, done with the
/// services behind those pages: a trust domain with a root and an issuing CA, a client profile that allows the
/// keys the recipe asks for, and a recipe the trust domain offers. The running Sigyll signs with these CAs.
/// </summary>
internal static class CertificateAuthority
{
    private const string TrustDomain = "udap://udaped-e2e";
    private const string Profile = "UDAP Client";
    private const string Recipe = "Ready-made test certificates";

    public static async Task<LabDescription> SetUpAsync(LabSettings lab)
    {
        KeyPasswordProtection.UseMasterKey(KeyPasswordProtection.ParseMasterKey(lab.MasterKey));

        await using var services = Services(lab).BuildServiceProvider(validateScopes: true);
        await using var scope = services.CreateAsyncScope();
        T Get<T>() where T : notnull => scope.ServiceProvider.GetRequiredService<T>();

        Get<OperatorContext>().RunAs(OperatorIdentity.System("udaped-e2e-setup", Enum.GetValues<Permission>()));

        var trustDomains = Get<TrustDomainService>();
        var trustDomain = await trustDomains.CreateAsync(TrustDomain, "For UdapEd's test against a real Sigyll.", [(lab.PublishUrl, lab.PublishFolder)]);

        // The profiles are the ones Sigyll made for itself when it started.
        var profiles = await Get<CertificateProfileService>().GetAllAsync();
        var root = await IssueCaAsync("Root CA", "UdapEd E2E Root", null);
        var issuing = await IssueCaAsync("Intermediate CA", "UdapEd E2E Issuing", root);

        await trustDomains.SetOrderIssuingCaAsync(trustDomain.Id, issuing);
        await trustDomains.SetApiSoftwareP12Async(trustDomain.Id, allowed: true, includesRoot: true);

        // The profile's default key is RSA-2048; ECDSA-P384 is the other one it allows.
        var client = profiles.Single(profile => profile.Name == Profile);
        client.AllowedKeys = "ECDSA-P384";
        await Get<CertificateProfileService>().SaveAsync(client);

        var recipe = await Get<CertificateRecipeService>().SaveAsync(new CertificateRecipe
        {
            Name = Recipe,
            Description = "Two certificates that work and three that must be refused.",
            Entries =
            [
                Entry("rsa", "RSA-2048"),
                Entry("ecdsa", "ECDSA-P384"),
                Entry("expired", "RSA-2048", RecipeFault.Expired),
                Entry("revoked", "RSA-2048", RecipeFault.Revoked),
                Entry("untrusted", "RSA-2048", RecipeFault.Untrusted)
            ]
        });
        await Get<CertificateRecipeService>().SetOfferedAsync(trustDomain.Id, [recipe.Id]);

        return new LabDescription(
            lab.PortalUrl, trustDomain.PublicId, TrustDomain, client.PublicId, Profile, recipe.PublicId, Recipe,
            await PemAsync(root), await PemAsync(issuing), typeof(CertificateAuthority).Assembly.Location);

        CertificateRecipeEntry Entry(string label, string key, RecipeFault? fault = null) =>
            new() { Label = label, CertificateProfileId = client.Id, KeyAlgorithm = key, Fault = fault?.Name };

        async Task<int> IssueCaAsync(string profile, string name, int? issuer)
        {
            var made = await Get<CertificateIssuanceService>().IssueCertificateAsync(new CertificateIssuanceRequest
            {
                ProfileId = profiles.Single(p => p.Name == profile).Id,
                TrustDomainId = trustDomain.Id,
                IssuingCaCertificateId = issuer,
                SubjectDn = $"CN={name}, O=UdapEd E2E",
                CertificateName = name,
                PfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24))
            });

            if (!made.Success)
            {
                throw new InvalidOperationException($"Sigyll did not make the CA \"{name}\": {made.Error}");
            }

            // Its certificate and its first CRL go where the certificates it signs say they are.
            await Get<CertificatePublishingService>().EnsureIssuerPublishedAsync(made.EntityId!.Value);

            return made.EntityId.Value;
        }

        async Task<string> PemAsync(int caId)
        {
            await using var db = await Get<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();

            return (await db.CaCertificates.SingleAsync(ca => ca.Id == caId)).X509CertificatePem;
        }
    }

    /// <summary>The services as Sigyll's own startup registers them, with the keys kept locally.</summary>
    private static IServiceCollection Services(LabSettings lab) => new ServiceCollection()
        .AddLogging()
        .AddDbContextFactory<SigyllDbContext>(options => options.UseNpgsql(lab.SigyllDb))
        .AddScoped(_ => new OperatorContext())
        .AddScoped<IOperatorContext>(services => services.GetRequiredService<OperatorContext>())
        .AddSingleton<ISigningProvider, LocalSigningProvider>()
        .AddSingleton(new PublishedFiles(new PublishingPathPolicy([lab.PublishFolder], requireAllowedRoot: true)))
        .AddScoped<AuditTrail>()
        .AddScoped<TrustDomainService>()
        .AddScoped<CertificateProfileService>()
        .AddScoped<CertificateIssuanceService>()
        .AddScoped<CrlGenerationService>()
        .AddScoped<CertificatePublishingService>()
        .AddScoped<CertificateRecipeService>();
}
