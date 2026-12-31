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
/// The token pages of UdapEd a registered client can be used on.
/// </summary>
[Flags]
public enum ClientFlows
{
    None = 0,
    BusinessToBusiness = 1,
    Consumer = 2,
    TieredOAuth = 4
}

public static class ClientFlowsExtensions
{
    // The last path segment of a page's redirect URI is the page's route.
    private static readonly (string Page, ClientFlows Flow)[] Pages =
    [
        ("udapBusinessToBusiness", ClientFlows.BusinessToBusiness),
        ("udapConsumer", ClientFlows.Consumer),
        ("udapTieredOAuth", ClientFlows.TieredOAuth)
    ];

    /// <summary>
    /// A client_credentials client works on the B2B page, which needs no redirect. An authorization_code client
    /// works on each page it registered a redirect URI for: the server sends the user back to no other.
    /// </summary>
    public static ClientFlows UsableFlows(this ClientRegistration? client)
    {
        if (client == null)
        {
            return ClientFlows.None;
        }

        if (client.GrantType == "client_credentials")
        {
            return ClientFlows.BusinessToBusiness;
        }

        var flows = ClientFlows.None;

        foreach (var redirectUri in client.RedirectUri ?? [])
        {
            var path = redirectUri.AsSpan();
            var end = path.IndexOfAny('?', '#');
            path = (end < 0 ? path : path[..end]).TrimEnd('/');
            var page = path[(path.LastIndexOf('/') + 1)..];

            foreach (var (name, flow) in Pages)
            {
                if (page.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    flows |= flow;
                }
            }
        }

        return flows;
    }
}
