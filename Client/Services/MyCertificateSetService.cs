#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using System.Text.Json;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Client.Services;

public class MyCertificateSetService(HttpClient http) : IMyCertificateSetService
{
    private const string Sets = "api/my-certificate-sets";

    public async Task<CertificateSetOffer> GetOfferAsync()
    {
        using var response = await http.GetAsync($"{Sets}/kinds");

        // A server without the feature, or an older one, answers 404; a visitor gets 401. Neither is offered anything.
        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<CertificateSetOffer>() ?? new CertificateSetOffer()
            : new CertificateSetOffer();
    }

    public async Task<List<MyCertificateSet>> ListAsync()
    {
        using var response = await http.GetAsync(Sets);

        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<List<MyCertificateSet>>() ?? []
            : [];
    }

    public async Task<MyCertificateSet> AskAsync(CertificateSetRequest request)
    {
        using var response = await http.PostAsJsonAsync(Sets, request);

        if (response.IsSuccessStatusCode)
        {
            return (await response.Content.ReadFromJsonAsync<MyCertificateSet>())!;
        }

        // A refusal that comes with how far the request got is an object, not the bare sentence.
        var said = (await response.Content.ReadAsStringAsync()).Trim();

        throw (int)response.StatusCode is 400 or 409 && said.StartsWith('{') && JsonSerializer.Deserialize<MyCertificateRefusal>(said, JsonSerializerOptions.Web) is { } refusal
            ? new MyCertificateRefusedException(refusal.Message, refusal.Mechanics)
            : new MyCertificateRefusedException(Reason(response, said));
    }

    public async Task<ReadyMadeCertificates> GetReadyMadeAsync()
    {
        using var response = await http.GetAsync($"{Sets}/ready-made");

        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<ReadyMadeCertificates>() ?? new ReadyMadeCertificates()
            : new ReadyMadeCertificates();
    }

    public async Task<ReadyMadeCertificates> EnsureReadyMadeAsync()
    {
        using var response = await http.PostAsync($"{Sets}/ready-made", null);

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(Reason(response, await response.Content.ReadAsStringAsync()));
        }

        return (await response.Content.ReadFromJsonAsync<ReadyMadeCertificates>())!;
    }

    public async Task<DownloadedFile> DownloadAsync(Guid id, string password)
    {
        using var response = await http.PostAsJsonAsync($"{Sets}/{id}/download", new MyCertificateDownload { Password = password });

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(Reason(response, await response.Content.ReadAsStringAsync()));
        }

        return new DownloadedFile(
            response.Content.Headers.ContentDisposition?.FileNameStar ?? response.Content.Headers.ContentDisposition?.FileName?.Trim('"') ?? "certificates.zip",
            response.Content.Headers.ContentType?.MediaType ?? "application/zip",
            await response.Content.ReadAsByteArrayAsync());
    }

    public async Task<MyCertificateSet> AddNewAsync(Guid id)
    {
        using var response = await http.PostAsync($"{Sets}/{id}/add-new", null);

        return response.IsSuccessStatusCode
            ? (await response.Content.ReadFromJsonAsync<MyCertificateSet>())!
            : throw new InvalidOperationException(Reason(response, await response.Content.ReadAsStringAsync()));
    }

    public async Task DeleteAsync(Guid id)
    {
        using var response = await http.DeleteAsync($"{Sets}/{id}");

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(Reason(response, await response.Content.ReadAsStringAsync()));
        }
    }

    /// <summary>The server's own sentence about why it refused, or one for an answer that carries none.</summary>
    private static string Reason(HttpResponseMessage response, string said)
    {
        var reason = said.Trim().Trim('"');

        return (int)response.StatusCode switch
        {
            400 or 409 when reason.Length > 0 => reason,
            401 => "Sign in first.",
            404 => "That set was not found.",
            _ => $"The server answered {(int)response.StatusCode}."
        };
    }
}
