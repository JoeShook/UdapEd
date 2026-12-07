#region (c) 2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using UdapEd.Shared;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Services.Fhir;

/// <summary>
/// Captures the final outgoing HTTP request details (method, URL, headers, body)
/// and stores them in HttpContext.Items for propagation back to the Blazor client.
/// Registered as the innermost handler so it sees all headers added by the pipeline.
/// </summary>
public class RequestCaptureHandler : DelegatingHandler
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public RequestCaptureHandler(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var info = new OutgoingRequestInfo
        {
            Method = request.Method.Method,
            Url = request.RequestUri?.ToString() ?? string.Empty
        };

        // Capture request headers
        foreach (var header in request.Headers)
        {
            info.Headers.Add(new OutgoingRequestInfo.HeaderItem
            {
                Name = header.Key,
                Value = string.Join(", ", header.Value)
            });
        }

        // Capture content headers and body if present
        if (request.Content != null)
        {
            foreach (var header in request.Content.Headers)
            {
                info.Headers.Add(new OutgoingRequestInfo.HeaderItem
                {
                    Name = header.Key,
                    Value = string.Join(", ", header.Value)
                });
            }

            info.Body = await request.Content.ReadAsStringAsync(cancellationToken);
        }

        // Serialize and base64 encode to fit in a response header
        var json = JsonSerializer.Serialize(info);
        var httpContext = _httpContextAccessor.HttpContext;
        if (httpContext != null)
        {
            httpContext.Items[UdapEdConstants.FhirClient.FhirOutgoingRequest] =
                Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        }

        // Time the call to the FHIR server alone: this handler is innermost, so the UdapEd hop is not counted.
        var stopwatch = Stopwatch.StartNew();
        var response = await base.SendAsync(request, cancellationToken);
        stopwatch.Stop();

        if (httpContext != null)
        {
            httpContext.Items[UdapEdConstants.FhirClient.FhirElapsedMs] = stopwatch.ElapsedMilliseconds.ToString();
            httpContext.Items[UdapEdConstants.FhirClient.FhirResponseInfo] =
                Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(Capture(response)));
        }

        return response;
    }

    /// <summary>Longest header value kept; the whole set travels back to the browser in one response header.</summary>
    private const int MaxHeaderValueLength = 1024;
    private const int MaxHeaders = 60;

    /// <summary>
    /// The status line and headers as the FHIR server sent them: this handler is innermost, so the decompression
    /// handler has not yet replaced the body and its Content-Type and Content-Encoding.
    /// </summary>
    private static IncomingResponseInfo Capture(HttpResponseMessage response)
    {
        var info = new IncomingResponseInfo
        {
            StatusCode = (int)response.StatusCode,
            ReasonPhrase = response.ReasonPhrase,
            Version = response.Version.ToString()
        };

        var headers = response.Headers.AsEnumerable();
        if (response.Content != null)
        {
            headers = headers.Concat(response.Content.Headers);
        }

        foreach (var header in headers.Take(MaxHeaders))
        {
            var value = string.Join(", ", header.Value);
            info.Headers.Add(new OutgoingRequestInfo.HeaderItem
            {
                Name = header.Key,
                Value = value.Length > MaxHeaderValueLength ? value[..MaxHeaderValueLength] + "…" : value
            });
        }

        return info;
    }
}
