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
/// Follows the redirects an authorization endpoint answers with, the way a browser with no session would, to the
/// first page the server shows the user. It stays at the authorization server: a redirect to any other host is
/// recorded and not followed, so a code or an error is never delivered to the app, and no other site is called.
/// Cookies are carried between the hops and then dropped with the chain.
/// </summary>
public static class AuthorizeRedirectChain
{
    public const int MaxHops = 8;

    /// <param name="client">A client that does not follow redirects and does not keep cookies itself.</param>
    /// <param name="requestUrl">The address the first request was sent to.</param>
    /// <param name="method">The first request's method.</param>
    /// <param name="first">The answer to the first request. It is not disposed here.</param>
    public static async Task<List<AuthorizeHop>> FollowAsync(
        HttpMessageInvoker client,
        Uri requestUrl,
        string method,
        HttpResponseMessage first,
        CancellationToken cancellationToken = default)
    {
        var hops = new List<AuthorizeHop>();
        var jar = new Dictionary<string, string>(StringComparer.Ordinal);
        var url = requestUrl;
        var response = first;

        try
        {
            while (true)
            {
                var hop = new AuthorizeHop
                {
                    Method = method,
                    Url = url.AbsoluteUri,
                    Status = (int)response.StatusCode,
                    Location = response.Headers.Location == null ? null : new Uri(url, response.Headers.Location).AbsoluteUri
                };

                Collect(response, jar, hop.Cookies);
                hops.Add(hop);

                if (!hop.IsRedirect)
                {
                    break;
                }

                var next = new Uri(hop.Location!);

                if (next.Scheme != requestUrl.Scheme ||
                    !string.Equals(next.Host, requestUrl.Host, StringComparison.OrdinalIgnoreCase) ||
                    next.Port != requestUrl.Port)
                {
                    hop.NotFollowed = "Not followed: it leaves the authorization server.";
                    break;
                }

                if (hops.Count >= MaxHops)
                {
                    hop.NotFollowed = $"Not followed: UdapEd stops after {MaxHops} requests.";
                    break;
                }

                var request = new HttpRequestMessage(HttpMethod.Get, next);

                if (jar.Count != 0)
                {
                    request.Headers.TryAddWithoutValidation("Cookie", string.Join("; ", jar.Select(c => $"{c.Key}={c.Value}")));
                }

                if (!ReferenceEquals(response, first))
                {
                    response.Dispose();
                }

                response = await client.SendAsync(request, cancellationToken);
                url = next;
                method = "GET";
            }
        }
        finally
        {
            if (!ReferenceEquals(response, first))
            {
                response.Dispose();
            }
        }

        return hops;
    }

    private static void Collect(HttpResponseMessage response, Dictionary<string, string> jar, List<string> names)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            return;
        }

        foreach (var cookie in cookies)
        {
            var pair = cookie.Split(';', 2)[0];
            var equals = pair.IndexOf('=');

            if (equals <= 0)
            {
                continue;
            }

            var name = pair[..equals].Trim();
            var value = pair[(equals + 1)..].Trim();

            // An empty value is the server deleting the cookie.
            if (value.Length == 0)
            {
                jar.Remove(name);
                continue;
            }

            jar[name] = value;

            if (!names.Contains(name))
            {
                names.Add(name);
            }
        }
    }
}
