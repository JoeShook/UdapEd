#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Org.BouncyCastle.X509;
using System.Security.Cryptography.X509Certificates;
using UdapEd.Shared.Model;

using UdapEd.Shared.Services.x509;

namespace UdapEd.Shared.Services;
public interface IInfrastructure
{
    Task<string> GetMyIp();

    /// <summary>
    /// True when this is the hosted (deployed) UdapEd, where menus for local-only tools (SMART launch,
    /// CDS Hooks, mTLS client) are hidden. Local runs and the MAUI app show everything.
    /// </summary>
    Task<bool> IsHostedDeployment() => Task.FromResult(false);

    /// <summary>
    /// Package up a zip file containing an RSA and ECSD type certificates for use in the Fhirlabs community.
    /// </summary>
    /// <param name="subjAltNames"></param>
    /// <returns></returns>
    Task<byte[]> BuildMyTestCertificatePackage(List<string> subjAltNames, int validityDays = CertificateValidity.DefaultDays);

    /// <summary>
    /// Package up a zip file containing an RSA certificate
    /// for use in the TEFCA community.
    /// </summary>
    Task<byte[]> BuildTefcaTestCertificatePackage(List<string> subjAltNames, int validityDays = CertificateValidity.DefaultDays);

    Task<byte[]> JitFhirlabsCommunityCertificate(List<string> subjAltNames, string password, int validityDays = CertificateValidity.DefaultDays);

    Task<CertificateViewModel?> GetX509ViewModel(string url);

    Task<string?> GetIntermediateX509(string url, string? certContext = null);

    /// <summary>
    /// Resolve all AIA intermediate certificates for the currently loaded client cert
    /// and store them in the session under the appropriate key.
    /// </summary>
    Task ResolveAiaIntermediates(string? certContext = null);

    /// <summary>
    /// Includes the signing certificate's issuer chain in x5c (from the loaded PKCS#12 file, AIA, or an intermediate
    /// anchor) when the user asks for it, and returns the base64 certificates that were added.
    /// </summary>
    Task<List<string>> IncludeIssuerInX5c(string? certContext = null);

    /// <summary>
    /// Takes the intermediates out of x5c again, so the signing certificate goes alone. Intermediates read from the
    /// loaded PKCS#12 file stay available, so they can be included again.
    /// </summary>
    Task RemoveIntermediatesFromX5c(string? certContext = null);

    Task<CrlDescription> GetCrldata(string url);
    Task<X509CacheSettings?> GetX509StoreCache(string thumbprint);
    Task<CrlFileCacheSettings?> GetCryptNetUrlCache(string? path);
    Task RemoveFromX509Store(X509CacheSettings? settings);
    Task RemoveFromFileCache(CrlFileCacheSettings? settings);

    Task EnableFhirCompression(bool enable);

    Task<bool> GetFhirCompression();

    Task EnableCertificateCache(bool enable);

    Task<bool> GetCertificateCacheEnabled();

    /// <summary>How outbound connections are protected, and this session's hybrid post-quantum TLS switch.</summary>
    /// <remarks>Only UdapEd's server can limit TLS to hybrid post-quantum key exchange; elsewhere the switch is unavailable.</remarks>
    Task<OutboundTlsStatus> GetOutboundTlsStatus() => Task.FromResult(OutboundTlsStatus.NotAvailableHere);

    /// <summary>Turns this session's "Require hybrid post-quantum TLS" switch on or off.</summary>
    Task<OutboundTlsStatus> SetHybridPqcForSession(bool enable) => Task.FromResult(OutboundTlsStatus.NotAvailableHere);

    /// <summary>What UdapEd's server runs on: operating system, .NET runtime, cryptography library, post-quantum support.</summary>
    /// <remarks>Null where there is no UdapEd server to ask.</remarks>
    Task<HostPlatformInfo?> GetHostPlatform() => Task.FromResult<HostPlatformInfo?>(null);

    Task ClearAiaCache(string url);

    Task ClearCrlCache(string url);
}

public class X509CacheSettings
{
    public bool Cached { get; set; }

    public StoreName? StoreName { get; set; }
    public string? StoreNameDescription { get; set; }
    public StoreLocation? StoreLocation { get; set; }

    public string? Thumbprint { get; set; }
}

public class CrlFileCacheSettings
{
    public bool Cached { get; set; }

    public string? MetadataFile { get; set; }
    public string? ContentFile { get; set; }

    public string? UrlPath { get; set; }
}