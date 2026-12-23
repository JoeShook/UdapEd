#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>What this UdapEd offers for accounts, and who is signed in, if anyone.</summary>
public class AccountInfo
{
    /// <summary>True when this UdapEd is set up to sign people in. False in the desktop app and on a server without the settings.</summary>
    public bool SignInAvailable { get; set; }

    public bool SignedIn { get; set; }

    public string? Name { get; set; }

    public string? Email { get; set; }

    /// <summary>True when the signed-in account is an administrator of this UdapEd.</summary>
    public bool IsAdmin { get; set; }

    /// <summary>True when the server can keep the signed-in person's profile.</summary>
    public bool ProfileOnServer { get; set; }

    /// <summary>What to call the person on screen.</summary>
    public string DisplayName => !string.IsNullOrWhiteSpace(Name) ? Name! : Email ?? "Signed in";
}

/// <summary>A profile as the server holds it. <see cref="Revision"/> goes up by one on every save.</summary>
public class ServerProfile
{
    public long Revision { get; set; }

    /// <summary>The profile, a JSON object.</summary>
    public string Profile { get; set; } = "{}";
}
