#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using Hl7.Fhir.Model;
using Hl7.Fhir.Rest;
using Hl7.Fhir.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using System.Net;
using UdapEd.Server.Extensions;
using UdapEd.Server.Services.Outbound;
using UdapEd.Server.Services.Fhir;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Search;
using UdapEd.Shared.Services;
using UdapEd.Server.Services.Authentication;
using UdapEd.Shared.Services.Fhir;
using FhirClientWithUrlProvider = UdapEd.Shared.Services.FhirClientWithUrlProvider;

namespace UdapEd.Server.Controllers;


[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class FhirController : FhirBaseController<FhirController>
{
    public FhirController(
        FhirClientWithUrlProvider fhirClient, 
        FhirClient fhirTerminologyClient, 
        ILogger<FhirController> logger,
        CustomDecompressionHandler customDecompressionHandler)
        : base(fhirClient, fhirTerminologyClient, logger, customDecompressionHandler)
    { }
}


[Route("[controller]")]
[EnableRateLimiting(RateLimitExtensions.Policy)]
public class FhirMtlsController : FhirBaseController<FhirMtlsController>
{
    public FhirMtlsController(
        FhirMTlsClientWithUrlProvider fhirClient, 
        FhirClient fhirTerminologyClient,
        ILogger<FhirMtlsController> logger,
        CustomDecompressionHandler customDecompressionHandler)
        : base(fhirClient, fhirTerminologyClient, logger, customDecompressionHandler)
    { }
}

public class FhirBaseController<T> : ControllerBase
{
    private readonly FhirClient _fhirClient;
    private readonly FhirClient _fhirTerminologyClient;
    private readonly ILogger<T> _logger;
    private readonly CustomDecompressionHandler _customDecompressionHandler;

    public FhirBaseController(
        FhirClient fhirClient, 
        FhirClient fhirTerminologyClient,
        ILogger<T> logger,
        CustomDecompressionHandler customDecompressionHandler)
    {
        _fhirClient = fhirClient;
        _fhirTerminologyClient = fhirTerminologyClient;
        _logger = logger;
        _customDecompressionHandler = customDecompressionHandler;
    }

    [HttpPost("SearchForPatient")]
    [NotesActivity(ActivityKinds.Data, "patient search", TargetSessionKey = UdapEdConstants.BASE_URL)]
    public async Task<IActionResult> SearchForPatient([FromBody] PatientSearchModel model)
    {
        try
        {
            _fhirClient.Settings.PreferredFormat = ResourceFormat.Json;


            if (model.GetResource)
            {
                var patient = await _fhirClient.ReadAsync<Patient>($"Patient/{model.Id}");
                var patientJson = await new FhirJsonSerializer().SerializeToStringAsync(patient);
                CopyCustomHeadersToResponse();
                return Ok(patientJson);
            }
            // new bundle
            if (model.Bundle.IsNullOrEmpty())
            {
                var bundle = await _fhirClient.SearchAsync<Patient>(SearchParamsExtensions.OrderBy(BuildSearchParams(model), "given"));
                var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);
                CopyCustomHeadersToResponse();
                return Ok(bundleJson);
            }
            // existing bundle... paging
            var links = FhirJson.Parse<Bundle>(model.Bundle);
            var nextBundle = await _fhirClient.ContinueAsync(links, model.PageDirection);
            CopyCustomHeadersToResponse();
            return Ok(await new FhirJsonSerializer().SerializeToStringAsync(nextBundle));
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            // hacky but mTLS is tougher to error handle
            if (ex.InnerException != null && ex.InnerException.Message.Contains("The decryption operation failed"))
            {
                return StatusCode(502, "Resource Server Error: Cannot create a successful mTLS connection.  Check logs.");
            }

            throw;
        }
    }

    private static SearchParams BuildSearchParams(PatientSearchModel model)
    {
        var searchParams = new SearchParams();

        if (!string.IsNullOrEmpty(model.Id))
        {
            searchParams.Add("_id", model.Id);
        }

        if (!string.IsNullOrEmpty(model.Identifier))
        {
            searchParams.Add("identifier", model.Identifier);
        }

        if (!string.IsNullOrEmpty(model.Family))
        {
            searchParams.Add("family", model.Family);
        }

        if (!string.IsNullOrEmpty(model.Given))
        {
            searchParams.Add("given", model.Given);
        }

        if (!string.IsNullOrEmpty(model.Name))
        {
            searchParams.Add("name", model.Name);
        }

        if (model.BirthDate.HasValue)
        {
            searchParams.Add("birthdate", model.BirthDate.Value.ToString("yyyy-MM-dd"));
        }

        searchParams.Add("_count", model.RowsPerPage.ToString());
        return searchParams;
    }

    [HttpPost("MatchPatient/{operation}")]
    [NotesActivity(ActivityKinds.Data, "patient match", TargetSessionKey = UdapEdConstants.BASE_URL)]
    public async Task<IActionResult> MatchPatient([FromRoute] string operation, [FromBody] string parametersJson)
    {
        try
        {
            _fhirClient.Settings.PreferredFormat = ResourceFormat.Json;
            var parametersResource = FhirJson.Parse<Parameters>(parametersJson);
            var bundle = await _fhirClient.TypeOperationAsync<Patient>(operation, parametersResource);
            var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);
            CopyCustomHeadersToResponse();
            return Ok(bundleJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                // Wrap OperationOutcome in a Bundle
                var bundle = WrapOperationOutcomeInBundle(ex.Outcome);
                var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);
                return StatusCode(statusCode, bundleJson);
            }
            else
            {
                // Also wrap generic error in a Bundle
                var outcome = new OperationOutcome
                {
                    Issue =
                    [
                        new OperationOutcome.IssueComponent
                        {
                            Diagnostics = "Resource Server Error: " + ex.Message
                        }
                    ]
                };
                var bundle = WrapOperationOutcomeInBundle(outcome);
                var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);
                return StatusCode(statusCode, bundleJson);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            throw;
        }
    }

    private static Bundle WrapOperationOutcomeInBundle(OperationOutcome outcome)
    {
        var bundle = new Bundle
        {
            Type = Bundle.BundleType.Searchset,
            Entry =
            [
                new Bundle.EntryComponent
                {
                    Resource = outcome
                }
            ]
        };
        return bundle;
    }

    /// <summary>
    /// Get code system.  Currently, needs a terminology server configured in DI
    /// </summary>
    /// <param name="location"></param>
    /// <returns></returns>
    [HttpGet("CodeSystem")]
    public async Task<IActionResult> GetCodeSystem([FromQuery] string location)
    {
        try
        {
            _fhirTerminologyClient.Settings.PreferredFormat = ResourceFormat.Json;
            var codeSystem = await _fhirTerminologyClient.ReadAsync<Hl7.Fhir.Model.CodeSystem>(location);
            var codeSystemJson = await new FhirJsonSerializer().SerializeToStringAsync(codeSystem);

            return Ok(codeSystemJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            throw;
        }
    }

    [HttpGet("ValueSet")]
    public async Task<IActionResult> GetValueSet([FromQuery] string location)
    {
        try
        {
            //
            // This technique only works if the hl7.fhir.r4.core@4.0.1 package has been downloaded and
            // extracted
            //

            // var resolver = new FhirPackageSource(ModelInfo.ModelInspector, @"hl7.fhir.us.identity-matching-2.0.0-draft.tgz");
            // var termService = new LocalTerminologyService(resolver);
            // var p = new ExpandParameters().WithValueSet(url: location);
            // var valueSet = await termService.Expand(p) as ValueSet;
            // var valueSetJson = await new FhirJsonSerializer().SerializeToStringAsync(valueSet);

            var valueSetJson = await System.IO.File.ReadAllTextAsync("hl7.fhir.us.identity-matching-2.0.0-draft-expanded.json");

            return Ok(valueSetJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            throw;
        }
    }

    [HttpPost("GetSearch")]
    [NotesActivity(ActivityKinds.Data, "search", TargetSessionKey = UdapEdConstants.BASE_URL)]
    public async Task<IActionResult> GetSearch([FromBody] string fullSearch)
    {
        try
        {
            using var httpClient = DirectoryHttpClient(fullSearch);
            var fhirClient = new FhirClient(fullSearch, httpClient, new FhirClientSettings() { PreferredFormat = ResourceFormat.Json });

            var bundle = await fhirClient.GetAsync(fullSearch);
            var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);

            CopyCustomHeadersToResponse();
            return Ok(bundleJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            throw;
        }
    }

    [HttpPost("PostSearch")]
    [NotesActivity(ActivityKinds.Data, "search", TargetSessionKey = UdapEdConstants.BASE_URL)]
    public async Task<IActionResult> PostSearch([FromBody] SearchForm searchForm)
    {
        try
        {
            using var httpClient = DirectoryHttpClient();
            var fhirClient = new FhirClient(searchForm.Url, httpClient, new FhirClientSettings() { PreferredFormat = ResourceFormat.Json });
            var searchParams = new SearchParams();

            foreach (var pair in searchForm.FormUrlEncoded)
            {
                var item = pair.Split('=', 2);
                searchParams.Add(item[0], item.Length > 1 ? item[1] : string.Empty);
            }

            var bundle = await fhirClient.SearchUsingPostAsync(searchParams, searchForm.Resource);
            var bundleJson = await new FhirJsonSerializer().SerializeToStringAsync(bundle);

            CopyCustomHeadersToResponse();
            return Ok(bundleJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex.Message);
            CopyCustomHeadersToResponse();
            throw;
        }
    }

    [HttpPost("Get")]
    [NotesActivity(ActivityKinds.Data, "read", TargetSessionKey = UdapEdConstants.BASE_URL)]
    public async Task<IActionResult> Get([FromBody] string resourcePath)
    {
        try
        {
            using var httpClient = DirectoryHttpClient();
            var fhirClient = new FhirClient(resourcePath, httpClient, new FhirClientSettings() { PreferredFormat = ResourceFormat.Json });

            var resource = await fhirClient.GetAsync(resourcePath);
            var resourceJson = await new FhirJsonSerializer().SerializeToStringAsync(resource);

            RecordStrictJsonIssues(resourcePath);
            CopyCustomHeadersToResponse();
            return Ok(resourceJson);
        }
        catch (FhirOperationException ex)
        {
            _logger.LogWarning(ex.Message);
            RecordStrictJsonIssues(resourcePath);
            CopyCustomHeadersToResponse();

            if (ex.Status == HttpStatusCode.Unauthorized)
            {
                var unauthorizedDetail = HttpContext.Items[UnauthorizedResponseHandler.UnauthorizedDetailKey] as string;
                return Unauthorized(unauthorizedDetail ?? ex.Message);
            }

            var statusCode = (int)ex.Status;

            if (ex.Outcome != null)
            {
                var outcomeJson = await new FhirJsonSerializer().SerializeToStringAsync(ex.Outcome);
                return StatusCode(statusCode, outcomeJson);
            }
            else
            {
                return StatusCode(statusCode, "Resource Server Error: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            // The server answered with something the FHIR client could not read (an HTML page with a 200, say), or did
            // not answer at all. Report it as a bad gateway with the reason, keeping the captured request and response
            // headers, rather than throwing them away with a 500.
            _logger.LogWarning(ex, "GET {ResourcePath} failed", resourcePath);
            RecordStrictJsonIssues(resourcePath);
            CopyCustomHeadersToResponse();
            return StatusCode((int)HttpStatusCode.BadGateway, "Resource Server Error: " + ex.Message);
        }
    }

    /// <summary>
    /// For a single read (a resource or /metadata), parse the body again strictly and pass on what is wrong with it: the
    /// FHIR client forgives errors such as <c>"operation": {}</c> that validators and test tools reject. GetSearch and
    /// PostSearch skip it; their Bundles can be large and the page reads them leniently.
    /// </summary>
    private void RecordStrictJsonIssues(string resourcePath)
    {
        if (HttpContext.Items[CustomDecompressionHandler.RawResponseBodyKey] is not string body
            || string.IsNullOrWhiteSpace(body))
        {
            return;
        }

        var issues = FhirJsonCheck.Issues(body);
        HttpContext.Items[UdapEdConstants.FhirClient.FhirJsonIssues] =
            Convert.ToBase64String(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(issues));
    }

    /// <summary>
    /// GetSearch, PostSearch and Get go to whatever absolute URL the page sends (a directory, its /metadata), so
    /// they skip the session's FhirClientWithUrlProvider and its access token. This pipeline still asks for
    /// compression and records the wire sizes, the outgoing request and the elapsed time for the page.
    /// </summary>
    /// <param name="exactUrl">The URL the page sent: put back as written if Firely re-encodes it (see <see cref="ExactRequestUrlHandler"/>).</param>
    private HttpClient DirectoryHttpClient(string? exactUrl = null)
    {
        var services = HttpContext.RequestServices;
        var accessor = services.GetRequiredService<IHttpContextAccessor>();

        return new HttpClient(new ExactRequestUrlHandler(exactUrl)
        {
            InnerHandler = new CustomDecompressionHandler(services.GetRequiredService<IFhirClientOptionsProvider>(), accessor)
            {
                InnerHandler = new RequestCaptureHandler(accessor)
                {
                    InnerHandler = services.GetRequiredService<PublicAddressGuard>().Pipeline(new SocketsHttpHandler())
                }
            }
        });
    }

    private void CopyCustomHeadersToResponse()
    {
        foreach (var kvp in HttpContext.Items.Where(i => i.Key is string key && key.StartsWith("X-")))
        {
            Response.Headers[(string)kvp.Key] = kvp.Value?.ToString();
        }
    }
}

