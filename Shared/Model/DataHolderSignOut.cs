#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>What the page sends to learn where the data holder ends the user's login session.</summary>
public class DataHolderSignOutRequest
{
    /// <summary>The identity token from the last token response. Its <c>iss</c> names the server to ask.</summary>
    public string? IdentityToken { get; set; }

    /// <summary>Where the server sends the browser afterwards: one of the client's registered addresses.</summary>
    public string? PostLogoutRedirectUri { get; set; }
}

/// <summary>The data holder's end session address to send the browser to, or why there is none.</summary>
public class DataHolderSignOutResult
{
    public string? Url { get; set; }

    public string? Error { get; set; }
}
