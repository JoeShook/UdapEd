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
    private const string Keys = "api/admin/sigyll-keys";

    public async Task<ApiClientKeys> GetSigyllKeysAsync() =>
        await http.GetFromJsonAsync<ApiClientKeys>(Keys) ?? new ApiClientKeys();

    public async Task<ApiClientKey> CreateSigyllKeyAsync()
    {
        using var response = await http.PostAsync(Keys, null);
        await Check(response);
        return (await response.Content.ReadFromJsonAsync<ApiClientKey>())!;
    }

    public async Task ConfirmSigyllKeyAsync(string keyId)
    {
        using var response = await http.PostAsync($"{Keys}/{Uri.EscapeDataString(keyId)}/confirm", null);
        await Check(response);
    }

    public async Task DiscardSigyllKeyAsync(string keyId)
    {
        using var response = await http.DeleteAsync($"{Keys}/{Uri.EscapeDataString(keyId)}");
        await Check(response);
    }

    private static async Task Check(HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode)
        {
            var detail = await response.Content.ReadAsStringAsync();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(detail) ? $"The server answered {(int)response.StatusCode}." : detail.Trim('"'));
        }
    }
}
