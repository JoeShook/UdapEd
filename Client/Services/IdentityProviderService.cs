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

/// <summary>The host does the OpenID Connect work; the browser only follows its redirects.</summary>
public class IdentityProviderService(HttpClient httpClient) : IIdentityProviderService
{
    public async Task<List<IdentityProviderInfo>> List()
    {
        try
        {
            return await httpClient.GetFromJsonAsync<List<IdentityProviderInfo>>("IdentityProvider") ?? [];
        }
        catch (HttpRequestException)
        {
            return [];
        }
    }

    public string SignInUrl(string name, string returnPath) =>
        $"IdentityProvider/SignIn?name={Uri.EscapeDataString(name)}&returnPath={Uri.EscapeDataString(returnPath)}";

    public string SignOutUrl(string returnPath) =>
        $"IdentityProvider/SignOut?returnPath={Uri.EscapeDataString(returnPath)}";

    public async Task<IdentityProviderStatus> Current()
    {
        try
        {
            return await httpClient.GetFromJsonAsync<IdentityProviderStatus>("IdentityProvider/Current") ?? new();
        }
        catch (HttpRequestException)
        {
            return new IdentityProviderStatus();
        }
    }

    public async Task Forget()
    {
        await httpClient.DeleteAsync("IdentityProvider/Current");
    }
}
