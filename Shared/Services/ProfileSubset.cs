#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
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

    // The profile properties that are collections a person adds to, one entry at a time, each under its own key.
    private static readonly string[] Collections = ["BaseUrls", "AuthorizationExtObjects"];

    // The registered clients are such a collection too, one level down.
    private const string Registrations = "ClientRegistrations";
    private const string RegistrationEntries = "Registrations";

    /// <summary>
    /// The saved app state with its profile part made of <paramref name="profileJson"/> and, added to it, what
    /// only this browser holds: the registered clients, servers and authorization extension objects that the
    /// profile does not have under the same key. Where both have an entry the profile's is kept, and the single
    /// settings (the selected server, community, flow and so on) are the profile's, as in <see cref="Merge"/>.
    /// This is for a browser whose state is not a copy of the profile: someone worked in it before signing in,
    /// and signing in must not take that work away.
    /// </summary>
    /// <param name="added">True when the browser held something the profile did not, so the profile has grown.</param>
    public static string Join(string? stateJson, string? profileJson, out bool added)
    {
        var state = Parse(stateJson);
        var profile = Parse(profileJson);
        added = false;

        foreach (var name in Properties)
        {
            var held = Find(state, name) is { } existing ? Detach(state, existing) : null;
            var kept = Find(profile, name) is { } key ? profile[key]?.DeepClone() : null;

            if (Collections.Contains(name))
            {
                kept = WithMissingEntries(kept, held, ref added);
            }
            else if (name == Registrations && held is JsonObject heldRegistrations && Member(heldRegistrations, RegistrationEntries) is { } heldEntries)
            {
                var registrations = kept as JsonObject ?? new JsonObject();
                var entriesKey = Find(registrations, RegistrationEntries) ?? RegistrationEntries;
                var entries = WithMissingEntries(Detach(registrations, entriesKey), heldEntries, ref added);

                if (entries != null)
                {
                    registrations[entriesKey] = entries;
                    kept = registrations;
                }
            }

            if (kept != null)
            {
                state[name] = kept;
            }
        }

        return state.ToJsonString();
    }

    /// <summary>
    /// A short name for a profile's exact text. A browser keeps the one of the profile it last had in step with
    /// the server; when its state no longer matches, something changed in it that the server never received.
    /// </summary>
    public static string Fingerprint(string profileJson) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(profileJson)));

    /// <summary><paramref name="kept"/> with the entries of <paramref name="held"/> whose keys it does not have.</summary>
    private static JsonNode? WithMissingEntries(JsonNode? kept, JsonNode? held, ref bool added)
    {
        if (held is not JsonObject { Count: > 0 } heldEntries)
        {
            return kept;
        }

        var entries = kept as JsonObject ?? new JsonObject();

        // The keys are data (a client id, a server's address), so they are compared exactly.
        foreach (var (key, value) in heldEntries)
        {
            if (!entries.ContainsKey(key))
            {
                entries[key] = value?.DeepClone();
                added = true;
            }
        }

        return entries;
    }

    private static JsonNode? Member(JsonObject json, string name) => Find(json, name) is { } key ? json[key] : null;

    /// <summary>Takes a member out of its object, so it can be put into another.</summary>
    private static JsonNode? Detach(JsonObject json, string key)
    {
        var value = json[key];
        json.Remove(key);

        return value;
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
