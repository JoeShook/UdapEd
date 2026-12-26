#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Services;

namespace UdapEd.Client.Services;

/// <summary>Counts every call the app makes to its server as something the person is waiting for.</summary>
public sealed class ActivityHandler(ActivityIndicator activity) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using (activity.Begin())
        {
            return await base.SendAsync(request, cancellationToken);
        }
    }
}
