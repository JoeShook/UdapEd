#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Server.Services.Fhir;

/// <summary>
/// Sends a directory request with the URL exactly as the page wrote it. Firely's FhirClient re-encodes the query,
/// turning <c>organization:missing=true</c> into <c>organization%3Amissing=true</c> and <c>Organization/x</c> into
/// <c>Organization%2Fx</c>. Servers should decode both, but the CMS NPD's check for a co-selective parameter reads
/// the raw names, so <c>PractitionerRole?network=…&amp;organization:missing=true</c> is refused once re-encoded.
/// The original URL is put back only when it decodes to the same request, so nothing else about it changes.
/// </summary>
public class ExactRequestUrlHandler : DelegatingHandler
{
    private readonly Uri? _exact;

    public ExactRequestUrlHandler(string? exactUrl)
    {
        _exact = Uri.TryCreate(exactUrl, UriKind.Absolute, out var uri) ? uri : null;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (_exact != null && request.Method == HttpMethod.Get && request.RequestUri is { } sent
            && Uri.UnescapeDataString(sent.AbsoluteUri) == Uri.UnescapeDataString(_exact.AbsoluteUri))
        {
            request.RequestUri = _exact;
        }

        return base.SendAsync(request, cancellationToken);
    }
}
