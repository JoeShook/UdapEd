#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using Google.Cloud.Storage.V1;
using Microsoft.Extensions.Logging;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.X509;
using UdapEd.Shared.Model;
using Udap.Common.Certificates;
using UdapEd.Shared.Services.Fhir;
using UdapEd.Shared.Services.x509;

namespace UdapEd.Shared.Services;
public class Infrastructure : IInfrastructure
{
    protected readonly HttpClient HttpClient;
    private readonly CrlCacheService _crlCacheService;
    private readonly IFhirClientOptionsProvider _fhirClientOptionsProvider;
    private readonly CertificateCacheSettings _certificateCacheSettings;
    private readonly ICertificateDownloadCache _certificateDownloadCache;
    private readonly ILogger<Infrastructure> _logger;

    public Infrastructure(HttpClient httpClient, CrlCacheService crlCacheService, IFhirClientOptionsProvider fhirClientOptionsProvider, CertificateCacheSettings certificateCacheSettings, ICertificateDownloadCache certificateDownloadCache, ILogger<Infrastructure> logger)
    {
        HttpClient = httpClient;
        _crlCacheService = crlCacheService;
        _fhirClientOptionsProvider = fhirClientOptionsProvider;
        _certificateCacheSettings = certificateCacheSettings;
        _certificateDownloadCache = certificateDownloadCache;
        _logger = logger;
    }

    public Task<string> GetMyIp()
    {
       return Task.FromResult("0.0.0.0");
    }

    public async Task<byte[]> BuildMyTestCertificatePackage(List<string> subjAltNames, int validityDays = CertificateValidity.DefaultDays)
    {
        var notAfter = CertificateValidity.NotAfter(validityDays);

        if (!subjAltNames.Any())
        {
            return [];
        }

        var (caData, intermediateData) = await GetSigningCertificates();

        using var rootCa = X509CertificateLoader.LoadPkcs12(caData, "udap-test");
        using var subCa = X509CertificateLoader.LoadPkcs12(intermediateData, "udap-test");

        var certTooling = new CertificateTooling();

        var x500Builder = new X500DistinguishedNameBuilder();
        x500Builder.AddCommonName(subjAltNames.First());
        x500Builder.AddOrganizationalUnitName("UDAP");
        x500Builder.AddOrganizationName("Fhir Coding");
        x500Builder.AddLocalityName("Portland");
        x500Builder.AddStateOrProvinceName("Oregon");
        x500Builder.AddCountryOrRegion("US");

        var distinguishedName = x500Builder.Build();

        var rsaCertificate = certTooling.BuildUdapClientCertificate(
            subCa,
            rootCa,
            subCa.GetRSAPrivateKey()!,
            distinguishedName,
            subjAltNames,
            "http://crl.fhircerts.net/crl/surefhirlabsIntermediateCrl.crl",
            "http://crl.fhircerts.net/certs/intermediates/SureFhirLabs_Intermediate.cer",
            notAfter: notAfter
        );

        var ecdsaCertificate = certTooling.BuildClientCertificateECDSA(
            subCa,
            rootCa,
            subCa.GetRSAPrivateKey()!,
            distinguishedName,
            subjAltNames,
            "http://crl.fhircerts.net/crl/surefhirlabsIntermediateCrl.crl",
            "http://crl.fhircerts.net/certs/intermediates/SureFhirLabs_Intermediate.cer",
            notAfter: notAfter
        );


        using var memoryStream = new MemoryStream();
        using (var archive = new ZipArchive(memoryStream, ZipArchiveMode.Create, true))
        {
            // Create the first entry
            var entry1 = archive.CreateEntry($"fhirlabs_client_rsa.p12");
            await using (var entryStream = entry1.Open())
            await using (var binaryWriter = new BinaryWriter(entryStream))
            {
                binaryWriter.Write(rsaCertificate);
            }

            // Create the second entry
            var entry2 = archive.CreateEntry("fhirlabs_client_ecdsa.p12");
            await using (var entryStream = entry2.Open())
            await using (var binaryWriter = new BinaryWriter(entryStream))
            {
                binaryWriter.Write(ecdsaCertificate);
            }
        }

        // Return the zip file as a byte array
        return memoryStream.ToArray();
    }

    public async Task<byte[]> BuildTefcaTestCertificatePackage(List<string> subjAltNames, int validityDays = CertificateValidity.DefaultDays)
    {
        var notAfter = CertificateValidity.NotAfter(validityDays);

        if (!subjAltNames.Any())
        {
            return [];
        }

        var (caData, intermediateData) = await GetTefcaSigningCertificates();

        using var rootCa = X509CertificateLoader.LoadPkcs12(caData, "udap-test");
        using var subCa = X509CertificateLoader.LoadPkcs12(intermediateData, "udap-test");

        var certTooling = new CertificateTooling();

        var x500Builder = new X500DistinguishedNameBuilder();
        x500Builder.AddCommonName(subjAltNames.First());
        x500Builder.AddOrganizationalUnitName("TEFCA-TEST");
        x500Builder.AddOrganizationName("Fhir Coding");
        x500Builder.AddLocalityName("Portland");
        x500Builder.AddStateOrProvinceName("Oregon");
        x500Builder.AddCountryOrRegion("US");

        var distinguishedName = x500Builder.Build();

        var rsaCertificate = certTooling.BuildUdapClientCertificate(
            subCa,
            rootCa,
            subCa.GetRSAPrivateKey()!,
            distinguishedName,
            subjAltNames,
            "http://crl.fhircerts.net/crl/TefcaTestIntermediateCrl.crl",
            "http://crl.fhircerts.net/certs/intermediates/TEFCA_Test_Intermediate.cer",
            notAfter: notAfter
        );

        using var memoryStream = new MemoryStream();
        using (var archive = new ZipArchive(memoryStream, ZipArchiveMode.Create, true))
        {
            var entry = archive.CreateEntry("tefca_client_rsa.p12");
            await using (var entryStream = entry.Open())
            await using (var binaryWriter = new BinaryWriter(entryStream))
            {
                binaryWriter.Write(rsaCertificate);
            }
        }

        return memoryStream.ToArray();
    }

    public async Task<byte[]> JitFhirlabsCommunityCertificate(List<string> subjAltNames, string password, int validityDays = CertificateValidity.DefaultDays)
    {
        var notAfter = CertificateValidity.NotAfter(validityDays);

        var (caData, intermediateData) = await GetSigningCertificates();

        using var rootCa = X509CertificateLoader.LoadPkcs12(caData, "udap-test");
        using var subCa = X509CertificateLoader.LoadPkcs12(intermediateData, "udap-test");

        var certTooling = new CertificateTooling();

        var x500Builder = new X500DistinguishedNameBuilder();
        x500Builder.AddCommonName(subjAltNames.First());
        x500Builder.AddOrganizationalUnitName("UDAP");
        x500Builder.AddOrganizationName("Fhir Coding");
        x500Builder.AddLocalityName("Portland");
        x500Builder.AddStateOrProvinceName("Oregon");
        x500Builder.AddCountryOrRegion("US");

        var distinguishedName = x500Builder.Build();

        var rsaCertificate = certTooling.BuildUdapClientCertificate(
            subCa,
            rootCa,
            subCa.GetRSAPrivateKey()!,
            distinguishedName,
            subjAltNames,
            "http://crl.fhircerts.net/crl/surefhirlabsIntermediateCrl.crl",
            "http://crl.fhircerts.net/certs/intermediates/SureFhirLabs_Intermediate.cer",
            notAfter: notAfter
        );

        return rsaCertificate;

    }

    public async Task<CertificateViewModel?> GetX509ViewModel(string url)
    {
        try
        {
            var bytes = await HttpClient.GetByteArrayAsync(url);

            var cert = X509CertificateLoader.LoadCertificate(bytes);
            return new CertificateDisplayBuilder(cert).BuildCertificateDisplayData();
        }
        catch (Exception ex)
        {
            var model = new CertificateViewModel();
            var errorEntry = new Dictionary<string, string> { { "Error", ex.Message } };
            model.TableDisplay.Add(errorEntry);

            return model;
        }
    }

    /// <summary>
    /// Resolve certificate
    /// </summary>
    /// <param name="url"></param>
    /// <returns></returns>
    public virtual Task ResolveAiaIntermediates(string? certContext = null)
    {
        // Default no-op; overridden in platform-specific implementations
        return Task.CompletedTask;
    }

    public virtual Task<List<string>> IncludeIssuerInX5c(string? certContext = null)
    {
        // Default: nothing to include; the server-backed client implements it.
        return Task.FromResult(new List<string>());
    }

    public virtual Task RemoveIntermediatesFromX5c(string? certContext = null)
    {
        // Default: nothing was included; the server-backed client implements it.
        return Task.CompletedTask;
    }

    public virtual async Task<string?> GetIntermediateX509(string url, string? certContext = null)
    {
        var bytes = await HttpClient.GetByteArrayAsync(url);

        return Convert.ToBase64String(bytes);
    }

    public async Task<string?> GetCrldata(string url)
    {
        try
        {
            var crlUrl = url + (url.Contains("?") ? "&" : "?") + "nocache=" + Guid.NewGuid();
            var request = new HttpRequestMessage(HttpMethod.Get, crlUrl);
            request.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue
            {
                NoCache = true
            };
            request.Headers.Pragma.ParseAdd("no-cache");
            request.Headers.Add("Cache-Control", "no-cache");
            request.Headers.Add("Pragma", "no-cache");

            using var response = await HttpClient.SendAsync(request);
            response.EnsureSuccessStatusCode();
            var bytes = await response.Content.ReadAsByteArrayAsync();
            var crlParser = new X509CrlParser();
            var crl = crlParser.ReadCrl(bytes);
            return FormatCrl(crl);
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    private static string FormatCrl(X509Crl crl)
    {
        var sb = new StringBuilder();
        var tz = TimeZoneInfo.Local;

        sb.AppendLine($"  Version:      {crl.Version}");
        sb.AppendLine($"  IssuerDN:     {crl.IssuerDN}");
        sb.AppendLine($"  This Update:  {FormatDateWithTimezone(crl.ThisUpdate, tz)}");

        if (crl.NextUpdate != null)
        {
            sb.AppendLine($"  Next Update:  {FormatDateWithTimezone(crl.NextUpdate.Value, tz)}");
        }

        sb.AppendLine($"  Signature Algorithm: {crl.SigAlgName}");

        var revokedCerts = crl.GetRevokedCertificates();

        if (revokedCerts != null && revokedCerts.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"  Revoked Certificates: {revokedCerts.Count}");

            foreach (X509CrlEntry entry in revokedCerts)
            {
                sb.AppendLine($"    Serial Number:    {entry.SerialNumber:x}");
                sb.AppendLine($"    Revocation Date:  {FormatDateWithTimezone(entry.RevocationDate, tz)}");

                if (entry.HasExtensions)
                {
                    var reason = entry.GetExtensionValue(
                        Org.BouncyCastle.Asn1.X509.X509Extensions.ReasonCode);
                    if (reason != null)
                    {
                        sb.AppendLine($"    Reason:           {reason}");
                    }
                }

                sb.AppendLine();
            }
        }
        else
        {
            sb.AppendLine();
            sb.AppendLine("  Revoked Certificates: none");
        }

        return sb.ToString();
    }

    private static string FormatDateWithTimezone(DateTime date, TimeZoneInfo tz)
    {
        var utcDate = date.Kind == DateTimeKind.Utc
            ? date
            : date.ToUniversalTime();

        var localDate = TimeZoneInfo.ConvertTimeFromUtc(utcDate, tz);
        var tzAbbrev = tz.IsDaylightSavingTime(localDate) ? tz.DaylightName : tz.StandardName;

        return $"<span title=\"UTC: {utcDate:yyyy-MM-dd HH:mm:ss}\">{localDate:yyyy-MM-dd hh:mm:ss tt} ({tzAbbrev})</span>";
    }

    public Task<X509CacheSettings?> GetX509StoreCache(string thumbprint)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            // Define the stores to search on Windows
            var stores = new[]
            {
                //StoreName.My,
                // StoreName.Root,
                 StoreName.CertificateAuthority,
                // StoreName.TrustedPeople,
                // StoreName.TrustedPublisher
            };

            foreach (var storeName in stores)
            {
                using (var store = new X509Store(storeName, StoreLocation.LocalMachine))
                {
                    store.Open(OpenFlags.ReadOnly);
                    var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
                    if (cert.Count > 0)
                    {
                        return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                        {
                            StoreLocation = StoreLocation.LocalMachine,
                            StoreName = storeName,
                            StoreNameDescription = DescribeStoreName(storeName),
                            Cached = true,
                            Thumbprint = thumbprint
                        });
                    }
                }

                using (var store = new X509Store(storeName, StoreLocation.CurrentUser))
                {
                    store.Open(OpenFlags.ReadOnly);
                    var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
                    if (cert.Count > 0)
                    {
                        return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                        {
                            StoreLocation = StoreLocation.CurrentUser,
                            StoreName = storeName,
                            StoreNameDescription = DescribeStoreName(storeName),
                            Cached = true,
                            Thumbprint = thumbprint
                        });
                    }
                }
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            // On Linux, search the OpenSSL-based certificate store
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (cert.Count > 0)
            {
                return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                {
                    StoreLocation = StoreLocation.CurrentUser,
                    StoreName = StoreName.My,
                    StoreNameDescription = "OpenSSL-based store",
                    Cached = true,
                    Thumbprint = thumbprint
                });
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            // On macOS, search the Keychain
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (cert.Count > 0)
            {
                return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                {
                    StoreLocation = StoreLocation.CurrentUser,
                    StoreName = StoreName.My,
                    StoreNameDescription = "macOS Keychain",
                    Cached = true,
                    Thumbprint = thumbprint
                });
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.Create("ANDROID")))
        {
            // On Android, search the KeyStore
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (cert.Count > 0)
            {
                return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                {
                    StoreLocation = StoreLocation.CurrentUser,
                    StoreName = StoreName.My,
                    StoreNameDescription = "Android KeyStore",
                    Cached = true,
                    Thumbprint = thumbprint
                });
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.Create("MACCATALYST")))
        {
            // On Mac Catalyst, search the Keychain
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            var cert = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (cert.Count > 0)
            {
                return Task.FromResult<X509CacheSettings?>(new X509CacheSettings
                {
                    StoreLocation = StoreLocation.CurrentUser,
                    StoreName = StoreName.My,
                    StoreNameDescription = "Mac Catalyst Keychain",
                    Cached = true,
                    Thumbprint = thumbprint
                });
            }
        }

        return Task.FromResult<X509CacheSettings?>(new X509CacheSettings());
    }

    public Task<CrlFileCacheSettings?> GetCryptNetUrlCache(string? location)
    {
        if (location == null)
        {
            return Task.FromResult<CrlFileCacheSettings?>(new CrlFileCacheSettings()
            {
                Cached = false
            });
        }

        return Task.FromResult<CrlFileCacheSettings?>(_crlCacheService.Get(location));
    }

    public Task RemoveFromX509Store(X509CacheSettings? settings)
    {
        if(settings != null && 
           settings.StoreName.HasValue && 
           settings.StoreLocation.HasValue &&
           settings.Thumbprint != null)
        {
            try
            {
                using var store = new X509Store(settings.StoreName.Value, settings.StoreLocation.Value);
                store.Open(OpenFlags.ReadWrite);
                var certCollection = store.Certificates.Find(X509FindType.FindByThumbprint, settings.Thumbprint, false);

                if (certCollection.Count > 0)
                {
                    store.Remove(certCollection[0]);
                    Console.WriteLine($"Certificate with thumbprint {settings.Thumbprint} removed from {settings.StoreName} store at {settings.StoreLocation}.");
                }
                else
                {
                    Console.WriteLine($"Certificate with thumbprint {settings.Thumbprint} not found in {settings.StoreName} store at {settings.StoreLocation}.");
                }

                store.Close();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"An error occurred: {ex.Message}");
            }
        }
        else
        {
            Console.WriteLine("Invalid settings provided for certificate removal.");
        }


        return Task.CompletedTask;
    }

    public Task RemoveFromFileCache(CrlFileCacheSettings? settings)
    {
        if (settings != null)
        {
            _crlCacheService.Remove(settings);
        }

        return Task.CompletedTask;
    }

    public virtual Task EnableFhirCompression(bool enable)
    {
        _fhirClientOptionsProvider.SetDecompression(enable);

        return Task.CompletedTask;
    }

    public Task<bool> GetFhirCompression()
    {
        return _fhirClientOptionsProvider.GetDecompression();
    }

    public Task EnableCertificateCache(bool enable)
    {
        _certificateCacheSettings.Enabled = enable;
        return Task.CompletedTask;
    }

    public Task<bool> GetCertificateCacheEnabled()
    {
        return Task.FromResult(_certificateCacheSettings.Enabled);
    }

    public async Task ClearAiaCache(string url)
    {
        await _certificateDownloadCache.RemoveIntermediateAsync(url);
    }

    public async Task ClearCrlCache(string url)
    {
        await _certificateDownloadCache.RemoveCrlAsync(url);
    }

    private async Task<(byte[] caData, byte[] intermediateData)> GetSigningCertificates()
    {
        var caFilePath = "gs://cert_store_private/surefhirlabs_community/SureFhirLabs_CA.pfx";
        var intermediateFilePath = "gs://cert_store_private/surefhirlabs_community/intermediates/SureFhirLabs_Intermediate.pfx";

        byte[] caData = await DownloadFileFromGcs(caFilePath);
        byte[] intermediateData = await DownloadFileFromGcs(intermediateFilePath);
        return (caData, intermediateData);
    }
    

    private async Task<(byte[] caData, byte[] intermediateData)> GetTefcaSigningCertificates()
    {
        var caFilePath = "gs://cert_store_private/TEFCA_Community/TEFCA_Test_CA.pfx";
        var intermediateFilePath = "gs://cert_store_private/TEFCA_Community/intermediates/TEFCA_Test_Intermediate.pfx";

        byte[] caData = await DownloadFileFromGcs(caFilePath);
        byte[] intermediateData = await DownloadFileFromGcs(intermediateFilePath);
        return (caData, intermediateData);
    }

    private async Task<byte[]> DownloadFileFromGcs(string gcsFilePath)
    {
        var storageClient = StorageClient.Create();
        var bucketName = "cert_store_private";
        var objectName = gcsFilePath.Replace("gs://cert_store_private/", "");

        using var memoryStream = new MemoryStream();
        await storageClient.DownloadObjectAsync(bucketName, objectName, memoryStream);
        return memoryStream.ToArray();
    }


    private string? DescribeStoreName(StoreName storeName)
    {
        switch (storeName)
        {
            case StoreName.My:
                return "Personal";
            case StoreName.Root:
                return "Trusted Root Certification Authorities";
            case StoreName.CertificateAuthority:
                return "Intermediate Certification Authorities";
            case StoreName.TrustedPeople:
                return "Trusted People";
            case StoreName.TrustedPublisher:
                return "Trusted Publisher";
            default:
                return null;
        }
    }

}
