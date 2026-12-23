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

public class SigyllConnectionService(HttpClient http) : ISigyllConnectionService
{
    private const string Connection = "api/admin/sigyll-connection";

    public async Task<SigyllConnectionStatus> GetStatusAsync()
    {
        using var response = await http.GetAsync(Connection);

        // A server without the connection, or an older one, answers 404: the same as not set up.
        return response.IsSuccessStatusCode
            ? await response.Content.ReadFromJsonAsync<SigyllConnectionStatus>() ?? new SigyllConnectionStatus()
            : new SigyllConnectionStatus();
    }

    public async Task<SigyllConnectionStatus> SaveAsync(SigyllConnectionSettings settings)
    {
        using var response = await http.PutAsJsonAsync(Connection, settings);

        if (!response.IsSuccessStatusCode)
        {
            var reason = await response.Content.ReadAsStringAsync();
            throw new InvalidOperationException(response.StatusCode == System.Net.HttpStatusCode.BadRequest && !string.IsNullOrWhiteSpace(reason)
                ? reason.Trim('"')
                : $"The server answered {(int)response.StatusCode}.");
        }

        return (await response.Content.ReadFromJsonAsync<SigyllConnectionStatus>())!;
    }

    public async Task<SigyllConnectionResult> TestAsync()
    {
        using var response = await http.PostAsync($"{Connection}/test", null);

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"The server answered {(int)response.StatusCode}.");
        }

        return (await response.Content.ReadFromJsonAsync<SigyllConnectionResult>())!;
    }
}
