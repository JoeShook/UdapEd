#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1.X509;
using X509Extension = System.Security.Cryptography.X509Certificates.X509Extension;

namespace UdapEd.Shared.Services.x509;

/// <summary>
/// Builds a Subject Alternative Name extension whose URI entries are written exactly as given.
/// <para>
/// <see cref="SubjectAlternativeNameBuilder.AddUri"/> encodes <see cref="Uri.AbsoluteUri"/>, and .NET gives a URI
/// with an empty path a trailing "/": a SAN of <c>https://idp.example.com</c> came out as
/// <c>https://idp.example.com/</c>. UDAP compares the JWT <c>iss</c> with the SAN as an exact string, and a base
/// URL must not end in "/", so such a certificate could not sign metadata or register.
/// </para>
/// </summary>
public static class SubjectAltName
{
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    /// <summary>A non-critical SAN extension with one uniformResourceIdentifier per entry, unchanged.</summary>
    public static X509Extension FromUris(IEnumerable<string> uris)
    {
        var names = uris.Select(uri =>
        {
            if (string.IsNullOrWhiteSpace(uri) || !Uri.TryCreate(uri, UriKind.Absolute, out _))
            {
                throw new ArgumentException($"A subject alt name must be an absolute URI: '{uri}'", nameof(uris));
            }

            return new GeneralName(GeneralName.UniformResourceIdentifier, uri);
        }).ToArray();

        return new X509Extension(SubjectAlternativeNameOid, new GeneralNames(names).GetDerEncoded(), critical: false);
    }
}
