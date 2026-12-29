#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

public record ClientCertEntry(string Name, string CertificateName, string Description);

public static class PrePackagedClientCerts
{
    /// <summary>The one packaged client certificate of the mTLS page.</summary>
    public const string MutualTls = "FhirLabs_mTLS_Client.pfx";

    /// <summary>
    /// The client certificates everyone shares. None of a community this UdapEd issues certificates for: a
    /// shared certificate there has one registration at a server, which the next person to register replaces.
    /// People make their own on the Certificates page.
    /// </summary>
    public static readonly IReadOnlyList<ClientCertEntry> Entries = new List<ClientCertEntry>
    {
        new("EMR Direct Default", "CertificateStore/udap.emrdirect.client.certificate.p12",
            "Test client certificate for EMR Direct / UDAP.org test environment"),
        new("TEFCA RCE EMR Direct Cert", "CertificateStore/TefacaRce_EmrDirect_FhirLabs.pfx",
            "TEFCA RCE client certificate for FhirLabs community (urn:oid:2.16.840.1.113883.3.7204.1.5)"),
    };
}
