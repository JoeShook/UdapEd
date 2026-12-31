#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Model;
using UdapEd.Shared.Extensions;

namespace UdapEd.Shared.Model;

/// <summary>
/// The signing algorithms a page offers for the client certificate that is loaded. Every page that signs asks
/// here, so a new kind of key is added in this one place.
/// </summary>
public static class SigningAlgorithmChoices
{
    private static readonly string[] Rsa = [UdapConstants.SupportedAlgorithm.RS256, UdapConstants.SupportedAlgorithm.RS384];
    private static readonly string[] EllipticCurve = [UdapConstants.SupportedAlgorithm.ES256, UdapConstants.SupportedAlgorithm.ES384];

    /// <summary>
    /// What can be chosen for this certificate; nothing when none is loaded or its key is of a kind this tool
    /// does not sign with. An ML-DSA key signs with its own parameter set only, so that one is the whole list.
    /// </summary>
    public static IReadOnlyList<string> For(CertificateStatusViewModel? certificate) => certificate?.PublicKeyAlgorithm switch
    {
        "RS" => Rsa,
        "ES" => EllipticCurve,
        CertificateExtensions.MlDsa when !string.IsNullOrEmpty(certificate.SigningAlgorithm) => [certificate.SigningAlgorithm],
        _ => []
    };
}
