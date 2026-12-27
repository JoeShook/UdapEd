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

/// <summary>Who is signed in to this UdapEd, and their profile on the server.</summary>
public interface IAccountService
{
    /// <summary>Asked once and remembered: signing in or out here reloads the app.</summary>
    Task<AccountInfo> GetAccountAsync();

    /// <summary>
    /// Asks again. A sign-in ends on its own (it times out, or the person signs out in another tab) while the app
    /// stays loaded. When the server cannot be reached the last answer stands.
    /// </summary>
    Task<AccountInfo> RefreshAsync();

    /// <summary>Raised when asking again found someone else, or nobody, signed in.</summary>
    event Action? Changed;

    /// <summary>The signed-in person's profile, or null when the server has none yet.</summary>
    Task<ServerProfile?> GetProfileAsync();

    /// <summary>
    /// Saves the profile from the revision last read (0 for a first save). Returns the new revision, or null when
    /// the server's copy has moved on and must be read again.
    /// </summary>
    Task<long?> SaveProfileAsync(string profileJson, long revision);
}

/// <summary>For hosts with no accounts, such as the desktop app: nobody is signed in and nothing is kept on a server.</summary>
public class NullAccountService : IAccountService
{
    public Task<AccountInfo> GetAccountAsync() => Task.FromResult(new AccountInfo());

    public Task<AccountInfo> RefreshAsync() => GetAccountAsync();

    public event Action? Changed { add { } remove { } }

    public Task<ServerProfile?> GetProfileAsync() => Task.FromResult<ServerProfile?>(null);

    public Task<long?> SaveProfileAsync(string profileJson, long revision) => Task.FromResult<long?>(null);
}
