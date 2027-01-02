#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Server.Tracking;

/// <summary>
/// Where a request came from, as coarsely as is useful: a country and a kind of browser. Nothing here can be
/// traced to a device. Both are read from what the request itself carries and neither is trusted for anything.
/// </summary>
public static class RequestOrigin
{
    /// <summary>The header the load balancer sets to the two-letter country it places the client in.</summary>
    public const string CountryHeader = "X-Client-Region";

    // What comes first wins: a browser built on another names that one too (Edge says Chrome, Chrome says Safari).
    private static readonly (string Token, string Name)[] Browsers =
    [
        ("Edg", "Edge"), ("OPR", "Opera"), ("SamsungBrowser", "Samsung Internet"), ("Firefox", "Firefox"), ("FxiOS", "Firefox"),
        ("CriOS", "Chrome"), ("Chrome", "Chrome"), ("Safari", "Safari")
    ];

    private static readonly (string Token, string Name)[] Systems =
    [
        ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("Mac OS X", "macOS"),
        ("CrOS", "ChromeOS"), ("Linux", "Linux")
    ];

    // Scripts, test drivers and crawlers, by a word their name carries.
    private static readonly string[] Programs = ["bot", "crawl", "spider", "curl", "wget", "python", "Playwright", "Headless", "Postman", "Go-http", "dotnet"];

    /// <summary>The country code in upper case, or null when the header is missing or is not two letters.</summary>
    public static string? Country(HttpRequest request)
    {
        var value = request.Headers[CountryHeader].ToString().Trim();

        return value.Length == 2 && char.IsAsciiLetter(value[0]) && char.IsAsciiLetter(value[1]) ? value.ToUpperInvariant() : null;
    }

    /// <summary>For example "Chrome on Windows", "Safari on iPhone", "A program" for a script or a crawler. Null when nothing is said.</summary>
    public static string? Browser(string? described)
    {
        if (string.IsNullOrWhiteSpace(described))
        {
            return null;
        }

        if (Programs.Any(program => described.Contains(program, StringComparison.OrdinalIgnoreCase)))
        {
            return "A program";
        }

        var browser = Named(Browsers, described);
        var system = Named(Systems, described);

        return (browser, system) switch
        {
            (null, null) => "Unknown",
            (null, _) => $"Unknown on {system}",
            (_, null) => browser,
            _ => $"{browser} on {system}"
        };
    }

    private static string? Named((string Token, string Name)[] known, string described)
    {
        foreach (var (token, name) in known)
        {
            if (described.Contains(token, StringComparison.Ordinal))
            {
                return name;
            }
        }

        return null;
    }
}
