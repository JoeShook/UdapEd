#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.DependencyInjection.Extensions;

namespace UdapEd.Server.Certificates;

/// <summary>Settings for the certificates a signed-in person asks for, section <c>AccountCertificates</c>.</summary>
public class AccountCertificateOptions
{
    public const string Section = "AccountCertificates";

    /// <summary>The name of the Secret Manager secret used when <see cref="KeySecret"/> is left out.</summary>
    public const string DefaultKeySecret = "udaped-account-certificate-keys";

    /// <summary>
    /// The URI each certificate names. <c>{origin}</c> is this UdapEd's public address (<see cref="PublicOrigin"/>)
    /// and <c>{id}</c> a new random id, so no two certificates share a name.
    /// </summary>
    public string SubjectAltNameTemplate { get; set; } = "{origin}/client/{id}";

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

    /// <summary>How long a certificate lasts, in days. Left out, and never longer than, the profile's own maximum.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>
    /// The Secret Manager secret that holds the certificates' private keys, one version per key:
    /// <c>projects/{project}/secrets/{name}</c>, or the name alone when it is in the same project as the Sigyll
    /// key's secret. Left out, it is <see cref="DefaultKeySecret"/> there.
    /// </summary>
    public string? KeySecret { get; set; }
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
        builder.Services.TryAddSingleton<ISubjectAltNameBuilder, TemplateSubjectAltNameBuilder>();
        builder.Services.AddSingleton<AccountCertificateStore>();
        builder.Services.AddSingleton<CertificateExporter>();
        builder.Services.AddSingleton<AccountCertificateService>();
        builder.Services.AddSingleton<CertificateSetStore>();
        builder.Services.AddSingleton<CertificateSetService>();
    }
}
