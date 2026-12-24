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

public class MyCertificateService(HttpClient http) : IMyCertificateService
{
    private const string Certificates = "api/my-certificates";

    public async Task<MyCertificateOffer> GetOfferAsync()
    {
        using var response = await http.GetAsync($"{Certificates}/profiles");

        // A server without the feature, or an older one, answers 404; a visitor gets 401. Neither is offered anything.
        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<MyCertificateOffer>() ?? new MyCertificateOffer()
            : new MyCertificateOffer();
    }

    public async Task<List<MyCertificate>> ListAsync()
    {
        using var response = await http.GetAsync(Certificates);

        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<List<MyCertificate>>() ?? []
            : [];
    }

    public async Task<MyCertificate> OrderAsync(MyCertificateRequest request)
    {
        using var response = await http.PostAsJsonAsync(Certificates, request);

        // A refusal that comes with how far the order got is an object, not the bare sentence.
        if ((int)response.StatusCode is 400 or 409)
        {
            var said = (await response.Content.ReadAsStringAsync()).Trim();

            throw said.StartsWith('{') && JsonSerializer.Deserialize<MyCertificateRefusal>(said, JsonSerializerOptions.Web) is { } refusal
                ? new MyCertificateRefusedException(refusal.Message, refusal.Mechanics)
                : new MyCertificateRefusedException(said.Trim('"'));
        }

        return await Read<MyCertificate>(response);
    }

    public async Task<CertificateDetails?> DetailsAsync(Guid id)
    {
        using var response = await http.GetAsync($"{Certificates}/{id}/details");

        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<CertificateDetails>() : null;
    }

    public async Task<CertificateStatusViewModel> UseAsync(Guid id)
    {
        using var response = await http.PostAsync($"{Certificates}/{id}/use", null);

        return await Read<CertificateStatusViewModel>(response);
    }

    public async Task<MyCertificate> RevokeAsync(Guid id)
    {
        using var response = await http.PostAsync($"{Certificates}/{id}/revoke", null);

        return await Read<MyCertificate>(response);
    }

    /// <summary>The answer, or the server's own sentence about why there is none.</summary>
    private static async Task<T> Read<T>(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)
        {
            return (await response.Content.ReadFromJsonAsync<T>())!;
        }

        var reason = (await response.Content.ReadAsStringAsync()).Trim().Trim('"');

        throw new InvalidOperationException((int)response.StatusCode switch
        {
            400 or 409 when reason.Length > 0 => reason,
            401 => "Sign in first.",
            404 => "That certificate was not found.",
            _ => $"The server answered {(int)response.StatusCode}."
        });
    }
}
