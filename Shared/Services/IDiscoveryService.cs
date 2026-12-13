#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using Udap.Smart.Model;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;

namespace UdapEd.Shared.Services;
public interface IDiscoveryService
{
    Task<MetadataVerificationModel?> GetUdapMetadataVerificationModel(string metadataUrl, string? community, CancellationToken token);

    /// <summary>
    /// Fetches and validates UDAP metadata like <see cref="GetUdapMetadataVerificationModel"/>, without making
    /// <paramref name="metadataUrl"/> the session's FHIR server. The Directory page probes every Endpoint it lists;
    /// the session's server (and the access token sent to it) must stay the one the user chose.
    /// Apps without a server session fetch the metadata the usual way.
    /// </summary>
    Task<MetadataVerificationModel?> ProbeUdapMetadata(string metadataUrl, CancellationToken token) =>
        GetUdapMetadataVerificationModel(metadataUrl, null, token);
    Task<CapabilityStatement?> GetCapabilityStatement(string url, CancellationToken token);
    Task<SmartMetadata?> GetSmartMetadata(string metadataUrl, CancellationToken token);
    Task<CertificateStatusViewModel?> UploadAnchorCertificate(string certBytes);
    Task<CertificateStatusViewModel?> LoadAnchor(string url);
    Task<CertificateStatusViewModel?> AnchorCertificateLoadStatus();

    /// <summary>Forgets the loaded trust anchor. Metadata is then shown without being validated.</summary>
    Task<CertificateStatusViewModel?> RemoveAnchorCertificate();
    Task<bool> SetBaseFhirUrl(string? baseFhirUrl, bool resetToken = false);
    Task<bool> SetClientHeaders(Dictionary<string, string> headers);

    Task<CertificateViewModel?> GetCertificateData(IList<string> base64EncodedCertificate,
        CancellationToken token);

    Task<CertificateViewModel?> GetCertificateData(string? base64EncodedCertificate,
        CancellationToken token);

    Task<string> GetFhirLabsCommunityList();

    /// <summary>The communities the server at <paramref name="baseUrl"/> lists, or an empty list.</summary>
    Task<List<string>> GetCommunities(string baseUrl, CancellationToken token);
}
