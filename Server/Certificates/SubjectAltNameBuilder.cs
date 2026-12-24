#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Options;

namespace UdapEd.Server.Certificates;

/// <summary>What a subject alternative name can be built from.</summary>
/// <param name="CertificateId">The new certificate's id in UdapEd.</param>
/// <param name="RequestOrigin">Scheme and host the person's browser reached this UdapEd at, without a trailing slash.</param>
/// <param name="Issuer">Who signed the person in.</param>
/// <param name="Subject">The person, as that sign-in names them.</param>
/// <param name="TrustDomain">The trust domain the certificate is asked for in.</param>
public sealed record SubjectAltNameContext(Guid CertificateId, string RequestOrigin, string Issuer, string Subject, string TrustDomain);

/// <summary>
/// Decides the one URI a person's certificate names. The person never types it, so a certificate from here
/// cannot name another party. The certificate service may come to require a certain shape; that is a
/// different implementation of this, and nothing else changes.
/// </summary>
public interface ISubjectAltNameBuilder
{
    string Build(SubjectAltNameContext context);
}

/// <summary>
/// Fills in <see cref="AccountCertificateOptions.SubjectAltNameTemplate"/>: <c>{origin}</c> is this UdapEd's
/// public address and <c>{id}</c> the certificate's id.
/// </summary>
public sealed class TemplateSubjectAltNameBuilder(IOptions<AccountCertificateOptions> options) : ISubjectAltNameBuilder
{
    public string Build(SubjectAltNameContext context)
    {
        var settings = options.Value;
        var origin = string.IsNullOrWhiteSpace(settings.PublicOrigin) ? context.RequestOrigin : settings.PublicOrigin;

        var name = settings.SubjectAltNameTemplate
            .Replace("{origin}", origin.Trim().TrimEnd('/'), StringComparison.Ordinal)
            .Replace("{id}", context.CertificateId.ToString("N"), StringComparison.Ordinal);

        // A UDAP client's name is compared to its iss letter for letter, and a base URL there has no trailing slash.
        if (!Uri.TryCreate(name, UriKind.Absolute, out _) || name.EndsWith('/') || name.Any(char.IsWhiteSpace))
        {
            throw new InvalidOperationException(
                $"The setting {AccountCertificateOptions.Section}:{nameof(AccountCertificateOptions.SubjectAltNameTemplate)} does not make a URI without a trailing slash.");
        }

        return name;
    }
}
