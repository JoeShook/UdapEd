#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Services.Fhir;
using System.Net.Http.Json;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Microsoft.Extensions.Logging;
using Udap.Model;
using Udap.Smart.Model;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;
using UdapEd.Shared.Services;

namespace UdapEdAppMaui.Services.IOS;

public class DiscoveryService : IDiscoveryService
{
    readonly HttpClient _httpClient;
    private readonly ILogger<DiscoveryService> _logger;

    public DiscoveryService(HttpClient httpClient, ILogger<DiscoveryService> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    /// <summary>
    /// Get UDAP metadata. Included is a list of <see cref="MetadataVerificationModel.Notifications"/> indicating any reason for failed trust.
    /// </summary>
    /// <param name="metadataUrl"></param>
    /// <param name="community"></param>
    /// <param name="token"></param>
    /// <returns></returns>
    public async Task<MetadataVerificationModel?> GetUdapMetadataVerificationModel(string metadataUrl, string? community, CancellationToken token)
    {
        try
        {
            var loadedStatus = await AnchorCertificateLoadStatus();

            if (loadedStatus != null && (loadedStatus.CertLoaded == CertLoadedEnum.Positive))
            {
                var udapMetadataUrl = $"Metadata?metadataUrl={metadataUrl}";

                if (community != null)
                {
                    udapMetadataUrl += $"&{UdapConstants.Community}={community}";
                }

                return await _httpClient.GetFromJsonAsync<MetadataVerificationModel>(udapMetadataUrl, token);
            }
            else
            {
                var udapMetadataUrl = $"Metadata/UnValidated?metadataUrl={metadataUrl}";

                if (community != null)
                {
                    udapMetadataUrl += $"&{UdapConstants.Community}={community}";
                }

                return await _httpClient.GetFromJsonAsync<MetadataVerificationModel>(udapMetadataUrl, token);
            }
            
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed GET /Metadata?");
            return null;
        }
    }

    public async Task<CapabilityStatement?> GetCapabilityStatement(string url, CancellationToken token)
    {
        try
        {
            //var response = await _httpClient.GetStringAsync($"Metadata/metadata?metadataUrl={url}");
            var response = await _httpClient.GetStringAsync(url);
            var statement = FhirJson.Parse<CapabilityStatement>(response);
            
            return statement;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed GET /Metadata/metadata");
            return null;
        }
    }

    public async Task<SmartMetadata?> GetSmartMetadata(string metadataUrl, CancellationToken token)
    {
        var response = await _httpClient.GetAsync($"Metadata/Smart/?metadataUrl={Uri.EscapeDataString(metadataUrl)}", token);

        // 204: the server found no SMART configuration there.
        return response.StatusCode == System.Net.HttpStatusCode.NoContent
            ? null
            : await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<SmartMetadata>(token);
    }

    public async Task<CertificateStatusViewModel?> UploadAnchorCertificate(string certBytes)
    {
        var result = await _httpClient.PostAsJsonAsync("Metadata/UploadAnchorCertificate", certBytes);
        result.EnsureSuccessStatusCode();

        return await result.Content.ReadFromJsonAsync<CertificateStatusViewModel>();
    }
    
    public async Task<CertificateStatusViewModel?> LoadAnchor(string url)
    {
        var response = await _httpClient.PutAsJsonAsync("Metadata/LoadUdapOrgAnchor", url);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogInformation(await response.Content.ReadAsStringAsync());
        }

        return await response.Content.ReadFromJsonAsync<CertificateStatusViewModel>();
    }

    public async Task<CertificateStatusViewModel?> AnchorCertificateLoadStatus()
    {
        var response = await _httpClient.GetFromJsonAsync<CertificateStatusViewModel>("Metadata/IsAnchorCertificateLoaded");

        return response;
    }

    public async Task<CertificateStatusViewModel?> RemoveAnchorCertificate()
    {
        var response = await _httpClient.DeleteAsync("Metadata/AnchorCertificate");
        response.EnsureSuccessStatusCode();

        return await response.Content.ReadFromJsonAsync<CertificateStatusViewModel>();
    }

    public async Task<bool> SetBaseFhirUrl(string? baseFhirUrl, bool resetToken = false)
    {
        var response = await _httpClient.PutAsJsonAsync($"Metadata?resetToken={resetToken}", baseFhirUrl);

        if (response.IsSuccessStatusCode)
        {
            return true;
        }

        return false;
    }

    public async Task<bool> SetClientHeaders(Dictionary<string, string> headers)
    {
        var response = await _httpClient.PutAsJsonAsync("Metadata/SetClientHeaders", headers);

        if (response.IsSuccessStatusCode)
        {
            return true;
        }

        return false;
    }

    public async Task<CertificateViewModel?> GetCertificateData(IList<string> base64EncodedCertificate, CancellationToken token)
    {
        try
        {
            var udapMetadataUrl = $"Metadata/CertificateDisplayFromJwtHeader";
            var result = await _httpClient.PostAsJsonAsync(udapMetadataUrl, base64EncodedCertificate, cancellationToken: token);

            result.EnsureSuccessStatusCode();

            var contentString = await result.Content.ReadAsStringAsync(token);

            try
            {
                return await result.Content.ReadFromJsonAsync<CertificateViewModel>(cancellationToken: token);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to deserialize CertificateViewModel. Response content: {Content}", contentString);
                return null;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed GetCertificateData from list");
            return null;
        }
    }

    public async Task<CertificateViewModel?> GetCertificateData(string? base64EncodedCertificate, CancellationToken token)
    {
        try
        {
            var udapMetadataUrl = $"Metadata/CertificateDisplay";
            var result = await _httpClient.PostAsJsonAsync(udapMetadataUrl, base64EncodedCertificate, cancellationToken: token);

            result.EnsureSuccessStatusCode();

            var contentString = await result.Content.ReadAsStringAsync(token);

            try
            {
                return await result.Content.ReadFromJsonAsync<CertificateViewModel>(cancellationToken: token);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to deserialize CertificateViewModel. Response content: {Content}", contentString);
                return null;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed GetCertificateData");
            return null;
        }
    }

    public async Task<string> GetFhirLabsCommunityList()
    {
        var communityResponse = await _httpClient.GetAsync("Metadata/FhirLabsCommunityList");

        if (communityResponse.IsSuccessStatusCode)
        {
            return await communityResponse.Content.ReadAsStringAsync();
        }
        else
        {
            return "Failed to load https://fhirlabs.net/fhir/r4/.well-known/udap/communities/ashtml";
        }
    }

    public async Task<List<string>> GetCommunities(string baseUrl, CancellationToken token)
    {
        try
        {
            return await _httpClient.GetFromJsonAsync<List<string>>(
                $"Metadata/Communities?metadataUrl={Uri.EscapeDataString(baseUrl)}", token) ?? new List<string>();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "No community list for {BaseUrl}", baseUrl);
            return new List<string>();
        }
    }
}