#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>
/// What a check of the sign-in provider found: whether it answers at its address, and whether it accepts
/// each key UdapEd may sign with. Nobody is signed in by the check.
/// </summary>
public class SignInProviderCheck
{
    /// <summary>The provider's address, as this UdapEd is set up with it.</summary>
    public string? Address { get; set; }

    /// <summary>The provider answered and described itself.</summary>
    public bool Answers { get; set; }

    /// <summary>The issuer the provider names itself by, when it answered.</summary>
    public string? Issuer { get; set; }

    /// <summary>Why the provider counts as not answering, in words for an administrator.</summary>
    public string? Problem { get; set; }

    /// <summary>One entry for each key UdapEd may sign with: a waiting key first, then the one in use.</summary>
    public List<SignInProviderKeyCheck> Keys { get; set; } = [];
}

public class SignInProviderKeyCheck
{
    public string KeyId { get; set; } = string.Empty;

    /// <summary>True when the provider accepts the key, false when it refuses it, null when its answer does not tell.</summary>
    public bool? Accepted { get; set; }

    /// <summary>What the provider said, when the key is not accepted.</summary>
    public string? Detail { get; set; }
}
