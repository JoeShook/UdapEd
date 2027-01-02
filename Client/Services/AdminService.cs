#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Client.Services;

public class AdminService(HttpClient http) : IAdminService
{
    private static string Keys(string purpose) => $"api/admin/{Uri.EscapeDataString(purpose)}-keys";

    public async Task<ApiClientKeys> GetKeysAsync(string purpose) =>
        await http.GetFromJsonAsync<ApiClientKeys>(Keys(purpose)) ?? new ApiClientKeys();

    public async Task<ApiClientKey> CreateKeyAsync(string purpose, DateTimeOffset? expiresAt = null)
    {
        var address = expiresAt is { } expires ? $"{Keys(purpose)}?expires={Uri.EscapeDataString(expires.ToUniversalTime().ToString("O"))}" : Keys(purpose);
        using var response = await http.PostAsync(address, null);
        await Check(response);
        return (await response.Content.ReadFromJsonAsync<ApiClientKey>())!;
    }

    public async Task ConfirmKeyAsync(string purpose, string keyId)
    {
        using var response = await http.PostAsync($"{Keys(purpose)}/{Uri.EscapeDataString(keyId)}/confirm", null);
        await Check(response);
    }

    public async Task DiscardKeyAsync(string purpose, string keyId)
    {
        using var response = await http.DeleteAsync($"{Keys(purpose)}/{Uri.EscapeDataString(keyId)}");
        await Check(response);
    }

    public async Task<SignInProviderCheck> VerifySignInProviderAsync()
    {
        using var response = await http.PostAsync("api/admin/sign-in-provider/verify", null);
        await Check(response);
        return (await response.Content.ReadFromJsonAsync<SignInProviderCheck>())!;
    }

    public async Task<ActivityReport> GetActivityAsync(int hours)
    {
        using var response = await http.GetAsync($"api/admin/activity?hours={hours}");

        // 404 is the server saying it keeps no activity, or that this is not an administrator.
        return response.IsSuccessStatusCode ? (await response.Content.ReadFromJsonAsync<ActivityReport>())! : new ActivityReport();
    }

    public async Task<List<ActivityStep>> GetPersonActivityAsync(string issuer, string subject) =>
        await http.GetFromJsonAsync<List<ActivityStep>>(
            $"api/admin/activity/person?issuer={Uri.EscapeDataString(issuer)}&subject={Uri.EscapeDataString(subject)}") ?? [];

    public async Task<List<ActivityStep>> GetVisitorActivityAsync(string mark) =>
        await http.GetFromJsonAsync<List<ActivityStep>>($"api/admin/activity/visitor?mark={Uri.EscapeDataString(mark)}") ?? [];

    private static async Task Check(HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode)
        {
            var detail = await response.Content.ReadAsStringAsync();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(detail) ? $"The server answered {(int)response.StatusCode}." : detail.Trim('"'));
        }
    }
}
