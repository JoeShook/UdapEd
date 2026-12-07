#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Hl7.Fhir.Model;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Search;

public enum DirectoryMetadataState
{
    Loading,
    Loaded,
    Failed
}

/// <summary>
/// What the Directory page learned when it read a directory's <c>/metadata</c>: whether the call went out, what came
/// back and how long it took. The page shows it next to the base URL so a request is never silent.
/// </summary>
public sealed class DirectoryMetadataCheck
{
    public required string Url { get; init; }
    public DirectoryMetadataState State { get; private init; }
    public DateTimeOffset StartedAt { get; private init; }
    public CapabilityStatement? CapabilityStatement { get; private init; }
    /// <summary>A resource that came back but is not a CapabilityStatement (an OperationOutcome, usually).</summary>
    public Resource? OtherResource { get; private init; }
    public HttpStatusCode? StatusCode { get; private init; }
    public long? ElapsedMs { get; private init; }
    public OutgoingRequestInfo? OutgoingRequest { get; private init; }
    /// <summary>The status line and headers the directory sent, as UdapEd's server received them.</summary>
    public IncomingResponseInfo? Response { get; private init; }
    /// <summary>What a strict FHIR JSON parse found wrong with the body; null when it was not checked.</summary>
    public IReadOnlyList<string>? JsonIssues { get; private init; }
    public bool HasJsonIssues => JsonIssues is { Count: > 0 };
    /// <summary>Why the read failed, in the words of whatever answered.</summary>
    public string? Problem { get; private init; }

    public static DirectoryMetadataCheck Started(string url, DateTimeOffset at) =>
        new() { Url = url, State = DirectoryMetadataState.Loading, StartedAt = at };

    public DirectoryMetadataCheck Completed(FhirResultModel<Resource> result)
    {
        if (result.Result is CapabilityStatement capabilityStatement)
        {
            return new DirectoryMetadataCheck
            {
                Url = Url,
                StartedAt = StartedAt,
                State = DirectoryMetadataState.Loaded,
                CapabilityStatement = capabilityStatement,
                StatusCode = result.HttpStatusCode ?? HttpStatusCode.OK,
                ElapsedMs = result.FhirElapsedMs,
                OutgoingRequest = result.OutgoingRequestInfo,
                Response = result.ResponseInfo,
                JsonIssues = result.FhirJsonIssues
            };
        }

        var problem = result.UnAuthorized
            ? result.UnauthorizedMessage ?? "Unauthorized"
            : Diagnostics(result.OperationOutcome)
              ?? (result.Result != null
                  ? $"Expected a CapabilityStatement but the directory returned a {result.Result.TypeName}."
                  : "No resource came back.");

        return new DirectoryMetadataCheck
        {
            Url = Url,
            StartedAt = StartedAt,
            State = DirectoryMetadataState.Failed,
            OtherResource = result.Result ?? result.OperationOutcome,
            // The directory's own status when UdapEd's server saw it: an HTML page served with a 200 reaches the page
            // as UdapEd's 502, and the 200 is the useful part.
            StatusCode = result.UnAuthorized
                ? HttpStatusCode.Unauthorized
                : result.ResponseInfo is { } response ? (HttpStatusCode)response.StatusCode : result.HttpStatusCode,
            ElapsedMs = result.FhirElapsedMs,
            OutgoingRequest = result.OutgoingRequestInfo,
            Response = result.ResponseInfo,
            JsonIssues = result.FhirJsonIssues,
            Problem = problem
        };
    }

    public DirectoryMetadataCheck Failed(Exception exception) =>
        new()
        {
            Url = Url,
            StartedAt = StartedAt,
            State = DirectoryMetadataState.Failed,
            Problem = exception.Message
        };

    /// <summary>The indicator's text, e.g. "metadata: 200 OK · 476 ms · 16 JSON issues" or "metadata: 404 NotFound".</summary>
    public string Summary
    {
        get
        {
            if (State == DirectoryMetadataState.Loading)
            {
                return "metadata: reading…";
            }

            var parts = new List<string>();

            if (StatusCode is { } status)
            {
                parts.Add($"{(int)status} {status}");

                if (State == DirectoryMetadataState.Failed && (int)status is >= 200 and < 300)
                {
                    parts.Add(OtherResource is { } other and not OperationOutcome
                        ? $"{other.TypeName}, not a CapabilityStatement"
                        : "not FHIR");
                }
            }
            else if (State == DirectoryMetadataState.Failed)
            {
                parts.Add("failed");
            }

            if (ElapsedMs is { } elapsed)
            {
                parts.Add($"{elapsed} ms");
            }

            if (HasJsonIssues)
            {
                parts.Add(JsonIssues!.Count == 1 ? "1 JSON issue" : $"{JsonIssues.Count} JSON issues");
            }

            return "metadata: " + string.Join(" · ", parts);
        }
    }

    /// <summary>
    /// How the directory says it is protected, from <c>rest.security</c>: the services it names (SMART-on-FHIR,
    /// UDAP, OAuth), its description and CORS. Null when the CapabilityStatement declares nothing.
    /// </summary>
    public string? Security
    {
        get
        {
            var security = CapabilityStatement?.Rest.Select(r => r.Security).FirstOrDefault(s => s != null);

            if (security == null)
            {
                return null;
            }

            var parts = new List<string>();
            var services = security.Service
                .SelectMany(s => s.Coding.Select(c => c.Code ?? c.Display).Append(s.Text))
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (services.Count > 0)
            {
                parts.Add($"services: {string.Join(", ", services)}");
            }

            if (!string.IsNullOrWhiteSpace(security.Description))
            {
                parts.Add(security.Description.Trim());
            }

            if (security.Cors == true
                && security.Description?.Contains("CORS", StringComparison.OrdinalIgnoreCase) != true)
            {
                parts.Add("CORS enabled");
            }

            return parts.Count == 0 ? null : string.Join(" · ", parts);
        }
    }

    private static string? Diagnostics(OperationOutcome? outcome)
    {
        var text = outcome?.Issue
            .Select(i => i.Diagnostics ?? i.Details?.Text)
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .ToList();

        return text is { Count: > 0 } ? string.Join(Environment.NewLine, text) : null;
    }
}
