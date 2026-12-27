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

    public event Action? Changed;

    public Task<AccountInfo> GetAccountAsync() => _account ??= FirstAnswerAsync();

    public async Task<AccountInfo> RefreshAsync()
    {
        var before = await GetAccountAsync();

        if (await AskAsync() is not { } now)
        {
            return before;
        }

        _account = Task.FromResult(now);

        if (now.SignedIn != before.SignedIn || now.Email != before.Email || now.IsAdmin != before.IsAdmin)
        {
            Changed?.Invoke();
        }

        return now;
    }

    // An older server, or no network: carry on as a visitor.
    private async Task<AccountInfo> FirstAnswerAsync() => await AskAsync() ?? new AccountInfo();

    private async Task<AccountInfo?> AskAsync()
    {
        try
        {
            return await http.GetFromJsonAsync<AccountInfo>("api/account");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Could not read the account: {ex.Message}");
            return null;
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
