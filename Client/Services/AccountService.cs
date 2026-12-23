#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Client.Services;

/// <summary>Asks this UdapEd's server who is signed in, and reads and saves their profile there.</summary>
public class AccountService(HttpClient http) : IAccountService
{
    private Task<AccountInfo>? _account;

    public Task<AccountInfo> GetAccountAsync() => _account ??= LoadAccountAsync();

    private async Task<AccountInfo> LoadAccountAsync()
    {
        try
        {
            return await http.GetFromJsonAsync<AccountInfo>("api/account") ?? new AccountInfo();
        }
        catch (Exception ex)
        {
            // An older server, or no network: carry on as a visitor.
            Console.WriteLine($"Could not read the account: {ex.Message}");
            return new AccountInfo();
        }
    }

    public async Task<ServerProfile?> GetProfileAsync()
    {
        using var response = await http.GetAsync("api/profile");

        return response.StatusCode == HttpStatusCode.OK
            ? await response.Content.ReadFromJsonAsync<ServerProfile>()
            : null;
    }

    public async Task<long?> SaveProfileAsync(string profileJson, long revision)
    {
        using var response = await http.PutAsJsonAsync("api/profile", new ServerProfile { Revision = revision, Profile = profileJson });

        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();

        return (await response.Content.ReadFromJsonAsync<ServerProfile>())?.Revision;
    }
}
