#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

public class CertificateStatusViewModel
{
    public CertLoadedEnum CertLoaded { get; set;} = CertLoadedEnum.Negative;

    public List<string> SubjectAltNames { get; set;} = new List<string>();

    public string DistinguishedName { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string? PublicKeyAlgorithm { get; set; }

    /// <summary>
    /// The signing algorithm that fits the certificate's key (RS256, ES256, ES384): what a page selects when
    /// the certificate is chosen. Null when it is not known.
    /// </summary>
    public string? SigningAlgorithm { get; set; }

    public string Issuer { get; set; } = string.Empty;

    public bool UserSuppliedCertificate { get; set; } = false;

    /// <summary>
    /// The <see cref="PrePackagedAnchors"/> entry this anchor was loaded from; null for an uploaded anchor.
    /// </summary>
    public string? PrePackagedName { get; set; }
}