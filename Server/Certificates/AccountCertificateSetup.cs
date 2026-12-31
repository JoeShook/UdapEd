#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.DependencyInjection.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>Settings for the certificates a signed-in person asks for, section <c>AccountCertificates</c>.</summary>
public class AccountCertificateOptions
{
    public const string Section = "AccountCertificates";

    /// <summary>The name of the Secret Manager secret used when <see cref="KeySecret"/> is left out.</summary>
    public const string DefaultKeySecret = "udaped-account-certificate-keys";

    /// <summary>
    /// What the page suggests a certificate's name starts with when the certificate service sets no prefix for
    /// this UdapEd. <c>{origin}</c> is this UdapEd's public address (<see cref="PublicOrigin"/>).
    /// </summary>
    public string SubjectAltNamePrefix { get; set; } = "{origin}/client/";

    /// <summary>
    /// This UdapEd's public address, for example https://udaped.fhirlabs.net. Left out, it is the address the
    /// person's browser used, which is right on a developer's machine. Set it wherever something in front of
    /// the server could pass on a host name the server does not own.
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>How many certificates one person may have that are issued and not yet expired.</summary>
    public int MaxPerAccount { get; set; } = 5;

    /// <summary>
    /// How many sets of certificates one person may have that still hold a certificate which is issued and not
    /// yet expired. The certificates of a set do not count towards <see cref="MaxPerAccount"/>.
    /// </summary>
    public int MaxSetsPerAccount { get; set; } = 3;

    /// <summary>
    /// How many certificates one person may upload and have kept, whatever their dates say. They do not count
    /// towards <see cref="MaxPerAccount"/>.
    /// </summary>
    public int MaxUploadedPerAccount { get; set; } = 10;

    /// <summary>The recipe a person's ready-made test certificates are made from. Left out, the fixed files are offered.</summary>
    public ReadyMadeOptions ReadyMade { get; set; } = new();

    /// <summary>How long a certificate lasts, in days. Left out, and never longer than, the profile's own maximum.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>
    /// The certificate service's portal, where people ask for access of their own
    /// (<c>https://sigyll.example/</c>). Left out, the page does not point there.
    /// </summary>
    public string? PortalAddress { get; set; }

    /// <summary>Where the certificate service's API is described. Only shown together with <see cref="PortalAddress"/>.</summary>
    public string? PortalDocsAddress { get; set; }

    /// <summary>
    /// The certificate service's trust domains the card of each community orders from, by the card's key:
    /// <c>"ssraa": ["Fhirlabs UDAP SSRAA"]</c>. A card left out orders nothing from the certificate service.
    /// </summary>
    public Dictionary<string, List<string>> CardTrustDomains { get; set; } = [];

    /// <summary>How the certificates page is laid out here.</summary>
    public CertificateCards Cards => new()
    {
        ReadyMade = ReadyMade.Configured,
        TrustDomains = CardTrustDomains
            .Select(card => (card.Key, Names: card.Value.Where(name => !string.IsNullOrWhiteSpace(name)).Select(name => name.Trim()).ToList()))
            .Where(card => card.Names.Count > 0)
            .ToDictionary(card => card.Key, card => card.Names, StringComparer.OrdinalIgnoreCase),
        PortalAddress = Address(PortalAddress),
        PortalDocsAddress = Address(PortalAddress) == null ? null : Address(PortalDocsAddress)
    };

    /// <summary>An http or https address, or nothing: what is linked to is never anything else.</summary>
    private static string? Address(string? given) =>
        Uri.TryCreate(given?.Trim(), UriKind.Absolute, out var address) && address.Scheme is "https" or "http" ? address.ToString() : null;

    /// <summary>How many days before its end a certificate that is meant to work is shown as worth renewing.</summary>
    public int RenewalNoticeDays { get; set; } = 7;

    /// <summary>
    /// The Secret Manager secret that holds the certificates' private keys, one version per key:
    /// <c>projects/{project}/secrets/{name}</c>, or the name alone when it is in the same project as the Sigyll
    /// key's secret. Left out, it is <see cref="DefaultKeySecret"/> there.
    /// </summary>
    public string? KeySecret { get; set; }
}

/// <summary>Which of the certificate service's recipes makes a person's ready-made test certificates, section <c>AccountCertificates:ReadyMade</c>.</summary>
public class ReadyMadeOptions
{
    /// <summary>The trust domain's id at the certificate service (<c>td_…</c>).</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>The recipe's id at the certificate service (<c>rcp_…</c>). Ids stay the same when either is renamed there.</summary>
    public string? RecipeId { get; set; }

    /// <summary>What the person's set is called in their list.</summary>
    public string Name { get; set; } = "Ready-made test certificates";

    public bool Configured => !string.IsNullOrWhiteSpace(TrustDomainId) && !string.IsNullOrWhiteSpace(RecipeId);
}

public static class AccountCertificateSetup
{
    /// <summary>
    /// Registers a person's own certificates. They need UdapEd's database and its connection to Sigyll, so
    /// call this only where both are registered.
    /// </summary>
    public static void AddAccountCertificates(this WebApplicationBuilder builder)
    {
        builder.Services.Configure<AccountCertificateOptions>(builder.Configuration.GetSection(AccountCertificateOptions.Section));
        builder.Services.AddSingleton<AccountCertificateStore>();
        builder.Services.AddSingleton<CertificateExporter>();
        builder.Services.AddSingleton<CurrentRecipes>();
        builder.Services.AddSingleton<AccountCertificateService>();
        builder.Services.AddSingleton<CertificateSetStore>();
        builder.Services.AddSingleton<CertificateSetService>();
    }
}
