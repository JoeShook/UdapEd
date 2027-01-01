#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Hl7.Fhir.Rest;
using Hl7.Fhir.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Smart.Model;
using Udap.Util.Extensions;
using UdapEd.Server.Extensions;
using UdapEd.Server.Services.Outbound;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;

namespace UdapEd.Server.Controllers;

[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class MetadataController : Controller
{
    private readonly IUdapClient _udapClient;
    private readonly ILogger<MetadataController> _logger;
    private readonly HttpClient _httpClient;
    private readonly UdapClientOptions _udapClientOptions;
    private readonly PublicAddressGuard _outbound;

    public MetadataController(IUdapClient udapClient, HttpClient httpClient, IOptionsMonitor<UdapClientOptions> udapClientOptions, PublicAddressGuard outbound, ILogger<MetadataController> logger)
    {
        _udapClient = udapClient;
        _outbound = outbound;
        _httpClient = httpClient;
        _udapClientOptions = udapClientOptions.CurrentValue;
        _logger = logger;
    }

    // get fully validated metadata from .well-known/udap  
    [HttpGet]
    // probe=true (the Directory page checking each Endpoint) validates without making metadataUrl the session's
    // FHIR server, which Patient Search and the access token follow.
    public async Task<IActionResult> Get([FromQuery] string metadataUrl, [FromQuery] string community, [FromQuery] bool probe = false)
    {
        var anchorString = HttpContext.Session.GetString(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE);

        if (anchorString != null)
        {
            var result = new MetadataVerificationModel();

            var certBytes = Convert.FromBase64String(anchorString);
            var anchorCert = X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
            var trustAnchorStore = new TrustAnchorMemoryStore()
            {
                AnchorCertificates = new HashSet<Anchor>
                {
                    new Anchor(anchorCert)
                }
            };

            
            _udapClient.Problem += element =>
                result.Problems.Add(
                    $"{element.Certificate.SubjectName.Name} :: \n" +
                    $"{element.Problems.Summarize(TrustChainValidator.DefaultProblemFlags)}");
            _udapClient.Untrusted += certificate2 => result.Untrusted.Add("Untrusted: " + certificate2.Subject);
            _udapClient.TokenError += message => result.TokenErrors.Add("TokenError: " + message);

            var response = await _udapClient.ValidateResource(
                metadataUrl,
                trustAnchorStore,
                community);

            // Show the metadata even when it failed validation, next to the problems found. The UdapClient keeps
            // only validated metadata in UdapServerMetadata; the response carries what was downloaded.
            result.UdapServerMetaData = _udapClient.UdapServerMetadata ?? response.UnvalidatedMetadata;

            if (!probe)
            {
                HttpContext.Session.SetString(UdapEdConstants.BASE_URL, metadataUrl);

                var trusted = _udapClient.UdapServerMetadata != null && result.Problems.Count == 0 && result.Untrusted.Count == 0 && result.TokenErrors.Count == 0;
                HttpContext.RecordActivity(ActivityKinds.Discovery, trusted, metadataUrl, community);
            }

            return Ok(result);
        }

        return BadRequest("Missing anchor");
    }

    /// <summary>
    /// This is run from the WASM client instead via DirectoryService.cs
    /// Leaving here for experimentation.
    /// </summary>
    /// <param name="metadataUrl"></param>
    /// <returns></returns>
    [HttpGet("metadata")]
    public async Task<IActionResult> Get([FromQuery] string metadataUrl)
    {
        try
        {
            using var httpClient = new HttpClient(_outbound.Pipeline(new SocketsHttpHandler()));
            var client = new FhirClient(metadataUrl, httpClient);
            var result = await client.CapabilityStatementAsync();

            if (result == null)
            {
                return NotFound();
            }
            
            return Ok(await new FhirJsonSerializer().SerializeToStringAsync(result));
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed loading metadata from {metadataUrl}", metadataUrl);
            return BadRequest();
        }
    }

    [HttpGet("Smart")]
    public async Task<IActionResult> GetSmartMetadata([FromQuery] string metadataUrl)
    {
        try
        {
            using var httpClient = new HttpClient(_outbound.Pipeline(new SocketsHttpHandler()));
            return Ok(await httpClient.GetFromJsonAsync<SmartMetadata>(metadataUrl, HttpContext.RequestAborted));
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or NotSupportedException)
        {
            // Expected: the Directory page probes every endpoint, and many publish no SMART configuration. No Content
            // (not an error status) keeps those misses out of the browser console; the client reads it as null.
            _logger.LogWarning("No SMART configuration from {metadataUrl}: {message}", metadataUrl, ex.Message);
            return NoContent();
        }
    }

    // get metadata from .well-known/udap  that is not validated and trust is not validated
    [HttpGet("UnValidated")]
    public async Task<IActionResult> GetUnValidated([FromQuery] string metadataUrl, [FromQuery] string community)
    {
        var baseUrl = metadataUrl;

        if (!metadataUrl.Contains(UdapConstants.Discovery.DiscoveryEndpoint))
        {
             baseUrl = baseUrl.EnsureTrailingSlash() + UdapConstants.Discovery.DiscoveryEndpoint;
        }
        
        if (!string.IsNullOrEmpty(community))
        {
            baseUrl += $"?{UdapConstants.Community}={community}";
        }

        var model = new MetadataVerificationModel
        {
            Untrusted = new List<string>
            {
                "UDAP anchor certificate is not loaded."
            }
        };

        _logger.LogDebug(baseUrl);

        try
        {
            var response = await _httpClient.GetStringAsync(baseUrl);
            var result = JsonSerializer.Deserialize<UdapMetadata>(response);
            model.UdapServerMetaData = result;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex.Message);

        }

        return Ok(model);
    }

    [HttpPost("UploadAnchorCertificate")]
    public IActionResult UploadAnchorCertificate([FromBody] string base64String)
    {
        var result =  new CertificateStatusViewModel { CertLoaded = CertLoadedEnum.Negative, UserSuppliedCertificate = true};

        try
        {
            var certBytes = Convert.FromBase64String(base64String);
            var certificate = X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
            result.DistinguishedName = certificate.SubjectName.Name;
            result.Thumbprint = certificate.Thumbprint;
            result.CertLoaded = CertLoadedEnum.Positive;
            result.Issuer = certificate.IssuerName.EnumerateRelativeDistinguishedNames().FirstOrDefault()?.GetSingleElementValue() ?? string.Empty;
            HttpContext.Session.SetString(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE, base64String);

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed loading certificate");
            _logger.LogDebug(ex,
                $"Failed loading certificate from {nameof(base64String)} {base64String}");
            
            return BadRequest(result);
        }
    }

    [HttpPut("LoadUdapOrgAnchor")]
    public async Task<IActionResult> LoadUdapOrgAnchor([FromBody] string anchorCertificate)
    {
        var result = new CertificateStatusViewModel { CertLoaded = CertLoadedEnum.Negative };

        try
        {
            var response = await _httpClient.GetAsync(new Uri(anchorCertificate));
            response.EnsureSuccessStatusCode();
            var certBytes = await response.Content.ReadAsByteArrayAsync();
            var certificate =  X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
            result.DistinguishedName = certificate.SubjectName.Name;
            result.Thumbprint = certificate.Thumbprint;
            result.CertLoaded = CertLoadedEnum.Positive;
            result.Issuer = certificate.IssuerName.EnumerateRelativeDistinguishedNames().FirstOrDefault()?.GetSingleElementValue() ?? string.Empty;
            HttpContext.Session.SetString(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE, Convert.ToBase64String(certBytes));

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed loading anchor from {anchorCertificate}", anchorCertificate);
            _logger.LogDebug(ex,
                $"Failed loading certificate from {nameof(anchorCertificate)} {anchorCertificate}");

            return BadRequest(result);
        }
    }

    [HttpGet("IsAnchorCertificateLoaded")]
    public IActionResult IsAnchorCertificateLoaded()
    {
        var result = new CertificateStatusViewModel
        {
            CertLoaded = CertLoadedEnum.Negative
        };

        try
        {
            var base64String = HttpContext.Session.GetString(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE);

            if (base64String != null)
            {
                var certBytes = Convert.FromBase64String(base64String);
                var certificate = X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
                result.DistinguishedName = certificate.SubjectName.Name;
                result.Thumbprint = certificate.Thumbprint;
                result.CertLoaded = CertLoadedEnum.Positive;
                result.Issuer = certificate.IssuerName.EnumerateRelativeDistinguishedNames().FirstOrDefault()?.GetSingleElementValue() ?? string.Empty;
            }
            else
            {
                result.CertLoaded = CertLoadedEnum.Negative;
            }

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex.Message);

            return Ok(result);
        }
    }

    [HttpDelete("AnchorCertificate")]
    public IActionResult RemoveAnchorCertificate()
    {
        HttpContext.Session.Remove(UdapEdConstants.UDAP_ANCHOR_CERTIFICATE);

        return Ok(new CertificateStatusViewModel { CertLoaded = CertLoadedEnum.Negative });
    }

    [HttpPut]
    public IActionResult SetBaseFhirUrl([FromBody] string? baseFhirUrl, [FromQuery] bool resetToken)
    {
        if (baseFhirUrl == null)
        {
            return new NoContentResult();
        }

        HttpContext.Session.SetString(UdapEdConstants.BASE_URL, baseFhirUrl);

        if (resetToken)
        {
            HttpContext.Session.Remove(UdapEdConstants.TOKEN);
        }

        return Ok();
    }

    // TODO: If I start building public and confidential base clients this should not exist?
    // Well confidential should not need this but public would.
    [HttpPut("Token")]
    public IActionResult SetToken([FromBody] string token)
    {
        HttpContext.Session.SetString(UdapEdConstants.TOKEN, token);

        return Ok();
    }


    [HttpGet("MyIp")]
    public IActionResult Get()
    {
        return Ok(Environment.GetEnvironmentVariable("MyIp"));
    }

    /// <summary>
    /// True on the hosted deployment (the container images set <c>GCPDeploy=true</c>); the client then hides
    /// the menus for local-only tools.
    /// </summary>
    [HttpGet("HostedDeployment")]
    public IActionResult HostedDeployment()
    {
        return Ok(string.Equals(Environment.GetEnvironmentVariable("GCPDeploy"), "true", StringComparison.OrdinalIgnoreCase));
    }

    [HttpPut("SetClientHeaders")]
    public IActionResult SetClientHeaders([FromBody] Dictionary<string, string> headers)
    {
        // HttpContext.Session.SetString(UdapEdConstants.CLIENT_HEADERS, JsonSerializer.Serialize<Dictionary<string, string>>(headers));
        _udapClientOptions.Headers = headers;

        return Ok();
    }

    [HttpGet("FhirLabsCommunityList")]
    public async Task<IActionResult> GetFhirLabsCommunityList()
    {
        var response = await _httpClient.GetStringAsync("https://fhirlabs.net/fhir/r4/.well-known/udap/communities/ashtml");
        
        return Ok(response);
    }

    /// <summary>
    /// The communities a server lists at {baseUrl}/.well-known/udap/communities (udap-dotnet servers do), so the
    /// Discovery page can offer them. An empty list when the server has no such list.
    /// </summary>
    [HttpGet("Communities")]
    public async Task<IActionResult> GetCommunities([FromQuery] string metadataUrl, CancellationToken token)
    {
        var url = CommunityScenarios.CommunitiesUrl(metadataUrl);
        if (url == null)
        {
            return Ok(new List<string>());
        }

        try
        {
            using var response = await _httpClient.GetAsync(url, token);
            return Ok(response.IsSuccessStatusCode
                ? CommunityScenarios.ParseCommunities(await response.Content.ReadAsStringAsync(token))
                : new List<string>());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogDebug(ex, "No community list at {Url}", url);
            return Ok(new List<string>());
        }
    }

    [HttpPost("CertificateDisplayFromJwtHeader")]
    public IActionResult BuildCertificateDisplay([FromBody] List<string> certificates)
    {
        long base64StringSize = System.Text.Encoding.UTF8.GetByteCount(certificates.First());
        var certBytes = Convert.FromBase64String(certificates.First());
        var cert = X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
        var result = new CertificateDisplayBuilder(cert).BuildCertificateDisplayData();

        if (result != null)
        {
            result.Size = base64StringSize;
            result.X5cWarning = X5cChain.MissingIssuerWarning(certificates);
        }

        return Ok(result);
    }

    [HttpPost("CertificateDisplay")]
    public IActionResult BuildCertificateDisplay([FromBody] string certificate)
    {
        var certBytes = Convert.FromBase64String(certificate);
        var cert = X509Certificate2.CreateFromPem(certBytes.ToPemFormat());
        var result = new CertificateDisplayBuilder(cert).BuildCertificateDisplayData();

        return Ok(result);

    }
}
