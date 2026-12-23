#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Nodes;

namespace UdapEd.Shared.Services;

/// <summary>
/// The part of the saved app state that is a person's profile and may be kept on the server: which servers
/// they work with, the clients they registered, and their preferences.
/// Everything else stays in the browser. In particular nothing secret or short-lived is in the list: no
/// tokens, client assertions, authorization requests, patient context, or custom request headers (which can
/// carry keys).
/// </summary>
public static class ProfileSubset
{
    /// <summary>The app state properties that make up the profile.</summary>
    public static readonly IReadOnlyList<string> Properties =
    [
        "BaseUrl",
        "Community",
        "BaseUrls",
        "ClientRegistrations",
        "PatientSearchPref",
        "ClientMode",
        "Oauth2Flow",
        "AuthorizationExtObjects"
    ];

    /// <summary>The profile part of a saved app state, as a JSON object with its properties in a fixed order.</summary>
    public static string Extract(string? stateJson)
    {
        var state = Parse(stateJson);
        var profile = new JsonObject();

        foreach (var name in Properties)
        {
            if (Find(state, name) is { } key && state[key] is { } value)
            {
                profile[name] = value.DeepClone();
            }
        }

        return profile.ToJsonString();
    }

    /// <summary>
    /// The saved app state with its profile part replaced by <paramref name="profileJson"/>. A profile property
    /// the server does not have is removed, so it falls back to its default. Everything else is left alone.
    /// </summary>
    public static string Merge(string? stateJson, string? profileJson)
    {
        var state = Parse(stateJson);
        var profile = Parse(profileJson);

        foreach (var name in Properties)
        {
            if (Find(state, name) is { } existing)
            {
                state.Remove(existing);
            }

            if (Find(profile, name) is { } key && profile[key] is { } value)
            {
                state[name] = value.DeepClone();
            }
        }

        return state.ToJsonString();
    }

    /// <summary>The names in a profile that are not profile properties. The server refuses a profile that has any.</summary>
    public static IReadOnlyList<string> UnknownProperties(string? profileJson) =>
        Parse(profileJson).Select(p => p.Key)
            .Where(key => !Properties.Contains(key, StringComparer.OrdinalIgnoreCase))
            .ToList();

    private static string? Find(JsonObject json, string name) =>
        json.Select(p => p.Key).FirstOrDefault(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase));

    private static JsonObject Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new JsonObject();
        }

        try
        {
            return JsonNode.Parse(json) as JsonObject ?? new JsonObject();
        }
        catch (JsonException)
        {
            return new JsonObject();
        }
    }
}
