#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

/// <summary>
/// Signs the user in at an identity service with OpenID Connect and keeps the identity token, so a page can
/// carry it to a data holder.
/// </summary>
public interface IIdentityProviderService
{
    /// <summary>The identity services this host is set up to use. Empty when there are none.</summary>
    Task<List<IdentityProviderInfo>> List();

    /// <summary>The address that starts a sign-in and comes back to <paramref name="returnPath"/>.</summary>
    string SignInUrl(string name, string returnPath);

    Task<IdentityProviderStatus> Current();

    /// <summary>
    /// The address that forgets the identity token, ends the user's session at the identity service and comes
    /// back to <paramref name="returnPath"/>. Empty on a host that cannot do that.
    /// </summary>
    string SignOutUrl(string returnPath);

    /// <summary>Forgets the identity token. The user's session at the identity service is not ended.</summary>
    Task Forget();
}

/// <summary>For a host with no identity services, such as the device app.</summary>
public class NullIdentityProviderService : IIdentityProviderService
{
    public Task<List<IdentityProviderInfo>> List() => Task.FromResult(new List<IdentityProviderInfo>());

    public string SignInUrl(string name, string returnPath) => string.Empty;
    public string SignOutUrl(string returnPath) => string.Empty;

    public Task<IdentityProviderStatus> Current() => Task.FromResult(new IdentityProviderStatus());

    public Task Forget() => Task.CompletedTask;
}
