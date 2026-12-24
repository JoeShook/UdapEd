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
/// <param name="UriPrefixes">What the certificate service says a URI name from this UdapEd must start with; empty when it sets no limit.</param>
public sealed record SubjectAltNameContext(
    Guid CertificateId, string RequestOrigin, string Issuer, string Subject, string TrustDomain, IReadOnlyList<string> UriPrefixes);

/// <summary>
/// Decides the one URI a person's certificate names. The person never types it, so a certificate from here
/// cannot name another party. The certificate service may come to require a certain shape; that is a
/// different implementation of this, and nothing else changes.
/// </summary>
public interface ISubjectAltNameBuilder
{
    string Build(SubjectAltNameContext context);

    /// <summary>One sentence for the page about where the names come from, before a certificate is asked for.</summary>
    /// <param name="requestOrigin">Scheme and host the person's browser reached this UdapEd at.</param>
    /// <param name="uriPrefixes">As in <see cref="SubjectAltNameContext.UriPrefixes"/>.</param>
    string Describe(string requestOrigin, IReadOnlyList<string> uriPrefixes);
}

/// <summary>
/// When the certificate service says what UdapEd's names must start with, the name is the first such prefix
/// followed by the certificate's id: the service's setting is then the only place the shape of a name is decided.
/// Otherwise it fills in <see cref="AccountCertificateOptions.SubjectAltNameTemplate"/>: <c>{origin}</c> is this
/// UdapEd's public address and <c>{id}</c> the certificate's id.
/// </summary>
public sealed class TemplateSubjectAltNameBuilder(IOptions<AccountCertificateOptions> options) : ISubjectAltNameBuilder
{
    private const string Id = "{id}";

    public string Build(SubjectAltNameContext context)
    {
        var id = context.CertificateId.ToString("N");
        var prefixed = context.UriPrefixes.Count > 0;
        var name = prefixed ? context.UriPrefixes[0] + id : Template(context.RequestOrigin).Replace(Id, id, StringComparison.Ordinal);

        // A UDAP client's name is compared to its iss letter for letter, and a base URL there has no trailing slash.
        if (!Uri.TryCreate(name, UriKind.Absolute, out _) || name.EndsWith('/') || name.Any(char.IsWhiteSpace))
        {
            throw new InvalidOperationException(prefixed
                ? $"The prefix the certificate service set for this UdapEd's names ({context.UriPrefixes[0]}) does not make a URI."
                : $"The setting {AccountCertificateOptions.Section}:{nameof(AccountCertificateOptions.SubjectAltNameTemplate)} does not make a URI without a trailing slash.");
        }

        return name;
    }

    public string Describe(string requestOrigin, IReadOnlyList<string> uriPrefixes)
    {
        if (uriPrefixes.Count > 0)
        {
            return $"Names start with {uriPrefixes[0]} as set for UdapEd in Sigyll.";
        }

        var template = Template(requestOrigin);
        var id = template.IndexOf(Id, StringComparison.Ordinal);

        return id > 0
            ? $"Names start with {template[..id]} which is this UdapEd's own address."
            : $"Names are made from this UdapEd's own address ({template}).";
    }

    /// <summary>The template with this UdapEd's address filled in, and the id still to come.</summary>
    private string Template(string requestOrigin)
    {
        var settings = options.Value;
        var origin = string.IsNullOrWhiteSpace(settings.PublicOrigin) ? requestOrigin : settings.PublicOrigin;

        return settings.SubjectAltNameTemplate.Replace("{origin}", origin.Trim().TrimEnd('/'), StringComparison.Ordinal);
    }
}
