#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using UdapEd.Shared.Services.x509;
using Microsoft.Extensions.Logging;
using Udap.Common.Certificates;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEdAppMaui.Services.IOS;

/// <summary>
/// Running on iOS or MacCatalyst, this class implements the IInfrastructure interface to provide
/// access to non https endpoints such as AIA extensions, CRL data, and other infrastructure services.
/// 
/// Essentially this implementation call the hosted https://udaped.fhirlabs.net hosted endpoint.
/// </summary>
public class Infrastructure : IInfrastructure
{
    private HttpClient _httpClient;
    private readonly CertificateCacheSettings _certificateCacheSettings;
    private readonly ICertificateDownloadCache _certificateDownloadCache;
    private readonly ILogger<Infrastructure> _logger;

    public Infrastructure(HttpClient httpClient, CertificateCacheSettings certificateCacheSettings, ICertificateDownloadCache certificateDownloadCache, ILogger<Infrastructure> logger)
    {
        _httpClient = httpClient;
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
        var queryString = string.Join("&", subjAltNames.Select(name => $"subjAltNames={Uri.EscapeDataString(name)}"));
        var response = await _httpClient.GetAsync($"Infrastructure/BuildMyTestCertificatePackage?{queryString}&validityDays={validityDays}");

        if (response.IsSuccessStatusCode)
        {
            var contentBase64 = await response.Content.ReadAsStringAsync();
            return Convert.FromBase64String(contentBase64);
        }

        return new byte[] { };
    }

    public async Task<byte[]> BuildTefcaTestCertificatePackage(List<string> subjAltNames, int validityDays = CertificateValidity.DefaultDays)
    {
        var queryString = string.Join("&", subjAltNames.Select(name => $"subjAltNames={Uri.EscapeDataString(name)}"));
        var response = await _httpClient.GetAsync($"Infrastructure/BuildTefcaTestCertificatePackage?{queryString}&validityDays={validityDays}");

        if (response.IsSuccessStatusCode)
        {
            var contentBase64 = await response.Content.ReadAsStringAsync();
            return Convert.FromBase64String(contentBase64);
        }

        return new byte[] { };
    }

    /// <summary>
    /// Not implemented.  This is a web service to allow udap client certificates from the Fhirlabs community in automation workflows.
    /// Maybe something like HL7-FAST Foundry can use this to generate a client certificate for a UDAP Tiered enabled Authorization server.
    /// The implementation will only be exposed on the Web Service and not in the client UI.
    /// </summary>
    /// <param name="subjAltNames"></param>
    /// <returns></returns>
    /// <exception cref="NotImplementedException"></exception>
    public Task<byte[]> JitFhirlabsCommunityCertificate(List<string> subjAltNames, string password, int validityDays = CertificateValidity.DefaultDays)
    {
        throw new NotImplementedException();
    }

    public async Task<CertificateViewModel?> GetX509ViewModel(string url)
    {
        try{
            var response = await _httpClient.GetAsync($"Infrastructure/GetX509ViewModel?url={url}");

            return await response.Content.ReadFromJsonAsync<CertificateViewModel>();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed GetCertificateData from list");
            return null;
        }
    }

    public async Task ResolveAiaIntermediates(string? certContext = null)
    {
        try
        {
            var requestUrl = "Infrastructure/ResolveAiaIntermediates";
            if (!string.IsNullOrEmpty(certContext))
            {
                requestUrl += $"?certContext={Uri.EscapeDataString(certContext)}";
            }
            await _httpClient.GetAsync(requestUrl);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to resolve AIA intermediates");
        }
    }

    public async Task<List<string>> IncludeIssuerInX5c(string? certContext = null)
    {
        try
        {
            var requestUrl = "Infrastructure/ResolveAiaIntermediates";
            if (!string.IsNullOrEmpty(certContext))
            {
                requestUrl += $"?certContext={Uri.EscapeDataString(certContext)}";
            }

            return await _httpClient.GetFromJsonAsync<List<string>>(requestUrl) ?? new List<string>();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to include the issuer chain in x5c");
            return new List<string>();
        }
    }

    public async Task RemoveIntermediatesFromX5c(string? certContext = null)
    {
        var requestUrl = "Infrastructure/RemoveIntermediatesFromX5c";
        if (!string.IsNullOrEmpty(certContext))
        {
            requestUrl += $"?certContext={Uri.EscapeDataString(certContext)}";
        }

        var response = await _httpClient.PostAsync(requestUrl, null);
        response.EnsureSuccessStatusCode();
    }

    public async Task<string?> GetIntermediateX509(string url, string? certContext = null)
    {
        try
        {
            var requestUrl = $"Infrastructure/AddIntermediateX509?url={url}";
            if (!string.IsNullOrEmpty(certContext))
            {
                requestUrl += $"&certContext={Uri.EscapeDataString(certContext)}";
            }
            var response = await _httpClient.GetAsync(requestUrl);

            return await response.Content.ReadAsStringAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove from X509 store");
            throw;
        }
    }

    public async Task<CrlDescription> GetCrldata(string url)
    {
        const string unread = "The revocation list could not be read.";

        try
        {
            using var response = await _httpClient.GetAsync($"Infrastructure/GetCrldata?url={Uri.EscapeDataString(url)}");

            return response.IsSuccessStatusCode
                ? await response.Content.ReadFromJsonAsync<CrlDescription>() ?? CrlDescription.Unreadable(unread)
                : CrlDescription.Unreadable(unread);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to read a revocation list");
            return CrlDescription.Unreadable(unread);
        }
    }

    public async Task<X509CacheSettings?> GetX509StoreCache(string thumbprint)
    {
        try
        {
            var response = await _httpClient.GetAsync($"Infrastructure/GetX509StoreCache?thumbprint={thumbprint}");

            return await response.Content.ReadFromJsonAsync<X509CacheSettings>();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get X509 store cache");
            return null;
        }
    }
    public async Task<CrlFileCacheSettings?> GetCryptNetUrlCache(string location)
    {
        try
        {
            _logger.LogDebug($"Calling GetCryptNetUrlCache");
           var response = await _httpClient.GetAsync($"Infrastructure/GetCryptNetUrlCache?crlUrl={location}");

            return await response.Content.ReadFromJsonAsync<CrlFileCacheSettings>();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get file cache");
            return null;
        }
    }

    public async Task RemoveFromX509Store(X509CacheSettings? settings)
    {
        if (settings == null)
        {
            throw new ArgumentNullException(nameof(settings));
        }

        try
        {
            var response = await _httpClient.PostAsJsonAsync("Infrastructure/RemoveFromX509Store", settings);

            response.EnsureSuccessStatusCode();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove from X509 store");
            throw;
        }
    }

    public async Task RemoveFromFileCache(CrlFileCacheSettings? settings)
    {
        if (settings == null)
        {
            throw new ArgumentNullException(nameof(settings));
        }

        try
        {
            var response = await _httpClient.PostAsJsonAsync("Infrastructure/RemoveFromFileCache", settings);

            response.EnsureSuccessStatusCode();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove from file cache");
            throw;
        }
    }

    public async Task EnableFhirCompression(bool enable)
    {
        try
        {
            var response = await _httpClient.PutAsJsonAsync($"Infrastructure/SetFhirCompression", enable);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogError($"Failed to set FHIR compression setting. Status code: {response.StatusCode}");
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, $"Failed SetFhirCompression to {enable}");
            throw;
        }
    }

    public async Task<bool> GetFhirCompression()
    {
        try
        {
            var response = await _httpClient.GetAsync($"Infrastructure/GetFhirCompression");

            if (response.IsSuccessStatusCode)
            {
                var enabled = await response.Content.ReadFromJsonAsync<bool>();
                return enabled;
            }

            _logger.LogError($"Failed to get FHIR compression setting. Status code: {response.StatusCode}");
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, $"Failed GetFhirCompression");
            throw;
        }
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
}