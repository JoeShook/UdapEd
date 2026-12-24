#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using UdapEd.Shared.Services.x509;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using UdapEd.Server.Accounts;
using UdapEd.Server.Extensions;
using UdapEd.Server.Services.Outbound;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Services;

namespace UdapEd.Server.Controllers;

[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class InfrastructureController : Controller
{
    private readonly IInfrastructure _infrastructure;
    private readonly ILogger<InfrastructureController> _logger;
    private readonly AccountOptions _accounts;

    public InfrastructureController(IInfrastructure infrastructure, ILogger<InfrastructureController> logger, IOptions<AccountOptions> accounts)
    {
        _infrastructure = infrastructure;
        _logger = logger;
        _accounts = accounts.Value;
    }

    /// <summary>How long one call may spend fetching issuer certificates named in a certificate, all of them together.</summary>
    public static readonly TimeSpan AiaTimeout = TimeSpan.FromSeconds(5);

    // Where UdapEd signs people in, the certificate packs of the Certificates page are for people who are
    // signed in. A server without sign-in hands them out as before.
    private bool MustSignInFirst => _accounts.Enabled && User.Identity?.IsAuthenticated != true;

    // A request that names no length gets the default; one that names a length that is not offered is refused.
    private bool TryValidity(int? requested, out int days, out IActionResult? refusal)
    {
        days = requested ?? CertificateValidity.DefaultDays;
        refusal = CertificateValidity.IsAllowed(days)
            ? null
            : BadRequest($"validityDays must be one of {string.Join(", ", CertificateValidity.AllowedDays)}.");

        return refusal == null;
    }

    [HttpGet("BuildMyTestCertificatePackage")]
    public async Task<IActionResult> BuildMyTestCertificatePackage(List<string> subjAltNames, int? validityDays, CancellationToken token)
    {
        if (MustSignInFirst)
        {
            return Unauthorized("Sign in to build certificates.");
        }

        if (!TryValidity(validityDays, out var days, out var refusal))
        {
            return refusal!;
        }

        try
        {
            var zip = await _infrastructure.BuildMyTestCertificatePackage(subjAltNames, days);
            var base64String = Convert.ToBase64String(zip);

            return Ok(base64String);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to build test certificate package");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("BuildTefcaTestCertificatePackage")]
    public async Task<IActionResult> BuildTefcaTestCertificatePackage(List<string> subjAltNames, int? validityDays, CancellationToken token)
    {
        if (MustSignInFirst)
        {
            return Unauthorized("Sign in to build certificates.");
        }

        if (!TryValidity(validityDays, out var days, out var refusal))
        {
            return refusal!;
        }

        try
        {
            var zip = await _infrastructure.BuildTefcaTestCertificatePackage(subjAltNames, days);
            var base64String = Convert.ToBase64String(zip);

            return Ok(base64String);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to build TEFCA test certificate package");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("JitFhirlabsCommunityCertificate")]
    public async Task<IActionResult> JitFhirlabsCommunityCertificate(List<string> subjAltNames, string password, int? validityDays, CancellationToken token)
    {
        if (!TryValidity(validityDays, out var days, out var refusal))
        {
            return refusal!;
        }

        try
        {
            var clientCertBytes = await _infrastructure.JitFhirlabsCommunityCertificate(subjAltNames, password, days);
            var base64String = Convert.ToBase64String(clientCertBytes);

            return Ok(base64String);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get JitFhirlabs community certificate");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("GetX509ViewModel")]
    public async Task<IActionResult> GetX509ViewModel(string url, CancellationToken token)
    {
        try
        {
            var viewModel = await _infrastructure.GetX509ViewModel(url);
            return Ok(viewModel);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get X509 data");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("AddIntermediateX509")]
    public async Task<IActionResult> AddIntermediateX509(string url, string? certContext, CancellationToken token)
    {
        try
        {
            var encodedCertificate = await _infrastructure.GetIntermediateX509(url);

            if (encodedCertificate != null)
            {
                byte[] certificateBytes = Convert.FromBase64String(encodedCertificate);
                var certificate = X509CertificateLoader.LoadCertificate(certificateBytes);
                var sessionKey = certContext == "certification"
                    ? UdapEdConstants.CERTIFICATION_INTERMEDIATE_CERTIFICATES
                    : UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES;
                var intermediatesStored = HttpContext.Session.GetString(sessionKey);
                var intermediateCerts = intermediatesStored.DeserializeCertificates();
                if (intermediateCerts.All(i => i.Thumbprint != certificate.Thumbprint))
                {
                    intermediateCerts.Add(certificate);
                    HttpContext.Session.SetString(sessionKey, intermediateCerts.SerializeCertificates());
                }
            }

            return Ok(encodedCertificate);
        }
        catch (HttpRequestException ex) when (OutboundAddressRefusedException.In(ex) is { } refused)
        {
            return BadRequest(refused.Message);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get X509 data");
            return StatusCode(500, "Internal server error");
        }
    }

    /// <summary>
    /// Includes the signing certificate's issuer chain in x5c: the issuer path found among the intermediates of the
    /// loaded PKCS#12 file, the certificates its AIA extension points to, and the loaded anchor when it is an
    /// intermediate. Called automatically for a TEFCA server, and when the user asks for the intermediate.
    /// Returns the base64 certificates that were added.
    /// </summary>
    /// <summary>
    /// Empties the x5c store for the certificate context, so the signing certificate goes alone in x5c. The PKCS#12
    /// intermediates are kept, so "Include issuing intermediate" can add them again.
    /// </summary>
    [HttpPost("RemoveIntermediatesFromX5c")]
    public IActionResult RemoveIntermediatesFromX5c(string? certContext)
    {
        HttpContext.Session.Remove(certContext == "certification"
            ? UdapEdConstants.CERTIFICATION_INTERMEDIATE_CERTIFICATES
            : UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);

        return Ok();
    }

    [HttpGet("ResolveAiaIntermediates")]
    public async Task<IActionResult> ResolveAiaIntermediates(string? certContext, CancellationToken token)
    {
        try
        {
            var certSessionKey = certContext == "certification"
                ? UdapEdConstants.CERTIFICATION_CERTIFICATE_WITH_KEY
                : UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY;
            var x5cSessionKey = certContext == "certification"
                ? UdapEdConstants.CERTIFICATION_INTERMEDIATE_CERTIFICATES
                : UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES;
            var pkcs12SessionKey = certContext == "certification"
                ? UdapEdConstants.CERTIFICATION_PKCS12_INTERMEDIATE_CERTIFICATES
                : UdapEdConstants.UDAP_PKCS12_INTERMEDIATE_CERTIFICATES;

            var clientCertWithKey = HttpContext.Session.GetString(certSessionKey);
            if (clientCertWithKey == null)
            {
                return Ok(new List<string>());
            }

            var certBytes = Convert.FromBase64String(clientCertWithKey);
            var clientCert = X509CertificateLoader.LoadPkcs12(certBytes, "ILikePasswords", X509KeyStorageFlags.Exportable);

            var aiaCerts = new List<X509Certificate2>();
            var aiaExtension = clientCert.Extensions["1.3.6.1.5.5.7.1.1"] as X509AuthorityInformationAccessExtension;

            if (aiaExtension != null)
            {
                // The addresses come out of the certificate, which may be anyone's upload, and the pages call
                // this as a step on the way to something else. So the whole of it gets a few seconds, and an
                // issuer that cannot be fetched or read is left out: what came in the PKCS#12 still counts.
                var deadline = DateTime.UtcNow + AiaTimeout;

                foreach (var aiaUrl in aiaExtension.EnumerateCAIssuersUris())
                {
                    var left = deadline - DateTime.UtcNow;

                    if (left <= TimeSpan.Zero)
                    {
                        _logger.LogWarning("The time for fetching issuer certificates ran out before {Url} was tried", aiaUrl);
                        break;
                    }

                    try
                    {
                        var encodedCert = await _infrastructure.GetIntermediateX509(aiaUrl).WaitAsync(left, token);
                        if (encodedCert != null)
                        {
                            aiaCerts.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(encodedCert)));
                        }
                    }
                    catch (Exception ex) when (ex is HttpRequestException or TimeoutException or TaskCanceledException
                                                   or InvalidOperationException or FormatException or System.Security.Cryptography.CryptographicException
                                               && !token.IsCancellationRequested)
                    {
                        _logger.LogWarning("The issuer certificate at {Url} could not be fetched: {Reason}", aiaUrl, ex.Message);
                    }
                }
            }

            var added = HttpContext.Session.IncludeIssuerChain(clientCert, x5cSessionKey, pkcs12SessionKey, aiaCerts);

            return Ok(added.Select(c => Convert.ToBase64String(c.RawData)).ToList());
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to resolve AIA intermediates");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("GetCrldata")]
    public async Task<IActionResult> GetCrldata(string url, CancellationToken token)
    {
        try
        {
            var viewModel = await _infrastructure.GetCrldata(url);
            return Ok(viewModel);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get CRL data");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("GetX509StoreCache")]
    public async Task<ActionResult<X509CacheSettings?>> GetX509StoreCache([FromQuery] string thumbprint)
    {
        try
        {
            var result = await _infrastructure.GetX509StoreCache(thumbprint);
            
            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get X509 store cache");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpPost("RemoveFromX509Store")]
    public async Task<IActionResult> RemoveFromX509Store([FromBody] X509CacheSettings? settings)
    {
        if (settings == null)
        {
            return BadRequest("Settings cannot be null");
        }

        try
        {
            await _infrastructure.RemoveFromX509Store(settings);
            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove from X509 store");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpGet("GetCryptNetUrlCache")]
    public async Task<ActionResult<X509CacheSettings?>> GetCryptNetUrlCache([FromQuery] string crlUrl)
    {
        try
        {
            var result = await _infrastructure.GetCryptNetUrlCache(crlUrl);
            
            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to get X509 store cache");
            return StatusCode(500, "Internal server error");
        }
    }


    [HttpPost("RemoveFromFileCache")]
    public async Task<IActionResult> RemoveFromFileCache([FromBody] CrlFileCacheSettings? settings)
    {
        if (settings == null)
        {
            return BadRequest("Settings cannot be null");
        }

        try
        {
            await _infrastructure.RemoveFromFileCache(settings);
            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove from X509 store");
            return StatusCode(500, "Internal server error");
        }
    }

    [HttpPut("SetFhirCompression")]
    public async Task<IActionResult> SetFhirCompression([FromBody] bool enable)
    {
        await _infrastructure.EnableFhirCompression(enable);

        return Ok();
    }

    [HttpGet("GetFhirCompression")]
    public async Task<IActionResult> GetFhirCompression()
    {
        var enabled = await _infrastructure.GetFhirCompression();

        return Ok(enabled);
    }

    [HttpGet("Platform")]
    public IActionResult GetPlatform() => Ok(HostPlatform.Current);

    [HttpGet("OutboundTls")]
    public IActionResult GetOutboundTls() => Ok(OutboundTls.Status(HttpContext));

    [HttpPut("OutboundTls/HybridPqc")]
    public IActionResult SetHybridPqc([FromBody] bool enable)
    {
        var status = OutboundTls.Status(HttpContext);
        if (!status.SwitchAvailable)
        {
            return Conflict(status);
        }

        OutboundTls.SetSessionValue(HttpContext, enable);
        _logger.LogInformation("Hybrid post-quantum TLS for this session: {Enabled}", enable);

        return Ok(OutboundTls.Status(HttpContext));
    }

    [HttpPut("SetCertificateCache")]
    public async Task<IActionResult> SetCertificateCache([FromBody] bool enable)
    {
        await _infrastructure.EnableCertificateCache(enable);

        return Ok();
    }

    [HttpGet("GetCertificateCache")]
    public async Task<IActionResult> GetCertificateCache()
    {
        var enabled = await _infrastructure.GetCertificateCacheEnabled();

        return Ok(enabled);
    }

    [HttpPost("ClearAiaCache")]
    public async Task<IActionResult> ClearAiaCache([FromBody] string url)
    {
        await _infrastructure.ClearAiaCache(url);

        return NoContent();
    }

    [HttpPost("ClearCrlCache")]
    public async Task<IActionResult> ClearCrlCache([FromBody] string url)
    {
        await _infrastructure.ClearCrlCache(url);

        return NoContent();
    }
}
