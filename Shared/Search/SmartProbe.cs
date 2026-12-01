#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Smart.Model;

namespace UdapEd.Shared.Search;

/// <summary>Reads what the Directory page's probe of an endpoint's .well-known/smart-configuration found.</summary>
public static class SmartProbe
{
    /// <summary>
    /// A JSON 200 that is not a SMART configuration (an OperationOutcome, <c>{}</c>) deserializes into an empty
    /// <see cref="SmartMetadata"/>. Count it as SMART only when it names a token or authorization endpoint.
    /// </summary>
    public static bool Publishes(SmartMetadata? metadata) =>
        metadata != null
        && (!string.IsNullOrEmpty(metadata.token_endpoint) || !string.IsNullOrEmpty(metadata.authorization_endpoint));

    /// <summary>One line on what the configuration offers: client authentication, PKCE, registration, capabilities.</summary>
    public static string Summary(SmartMetadata metadata)
    {
        var parts = new List<string>();

        if (metadata.token_endpoint_auth_methods_supported is { Count: > 0 } auth)
        {
            parts.Add($"auth: {string.Join(", ", auth)}");
        }

        if (metadata.code_challenge_methods_supported is { Count: > 0 } pkce)
        {
            parts.Add($"PKCE {string.Join(", ", pkce)}");
        }

        if (!string.IsNullOrEmpty(metadata.registration_endpoint))
        {
            parts.Add("registration endpoint");
        }

        if (metadata.capabilities is { Count: > 0 } capabilities)
        {
            parts.Add($"{capabilities.Count} capabilities");
        }

        return string.Join(" · ", parts);
    }
}
