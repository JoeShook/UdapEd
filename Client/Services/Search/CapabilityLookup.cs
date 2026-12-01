#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Hl7.Fhir.Model;
using UdapEd.Shared;
using UdapEd.Shared.Search;
using UdapEd.Shared.Services.Search;
using Task = System.Threading.Tasks.Task;

namespace UdapEd.Client.Services.Search;
public class CapabilityLookup : ICapabilityLookup
{
    private readonly HttpClient _httpClient;
    private bool _built;

    public CapabilityLookup(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public List<ResourceToSearchParamMap> SearchParamMap { get; set; } = [];
    public Dictionary<string, List<string>> IncludeMap { get; set; } = new Dictionary<string, List<string>>();
    public Dictionary<string, List<string>> ReverseIncludeMap { get; set; } = new Dictionary<string, List<string>>();

    public async Task Build()
    {
        if (_built)
        {
            return;
        }

        //
        // Get definition from Capability Statement
        //

        // Maybe read from metadata first?
        // There are two other less constrained capability statement you could use.

        try
        {
            var json = await _httpClient.GetStringAsync(UdapEdConstants.NationalDirectory.CapabilityStatementUrl);
            Read(json, SearchParamMap, IncludeMap, ReverseIncludeMap);
        }
        catch (Exception ex)
        {
            // The IG statement only adds options on demand, and stands in when /metadata fails; the page works without it.
            Console.WriteLine($"Could not load the NDH IG CapabilityStatement: {ex.Message}");
        }

        _built = true;
    }

    /// <summary>
    /// Reads the resources, search parameters and includes from a CapabilityStatement with System.Text.Json.
    /// The Firely parser cannot be used here: in the published (trimmed) WebAssembly build it throws
    /// IndexOutOfRangeException (FhirJsonNode.deriveMainName) on the NDH statement.
    /// </summary>
    public static void Read(string json, List<ResourceToSearchParamMap> searchParamMap,
        Dictionary<string, List<string>> includeMap, Dictionary<string, List<string>> reverseIncludeMap)
    {
        using var document = JsonDocument.Parse(json);

        if (!document.RootElement.TryGetProperty("rest", out var rest))
        {
            return;
        }

        foreach (var resource in rest.EnumerateArray()
                     .Where(r => r.TryGetProperty("resource", out _))
                     .SelectMany(r => r.GetProperty("resource").EnumerateArray()))
        {
            var type = Text(resource, "type");
            if (string.IsNullOrEmpty(type) || includeMap.ContainsKey(type))
            {
                continue;
            }

            var definitions = Items(resource, "searchParam")
                .Select(p => new ModelInfo.SearchParamDefinition
                {
                    Resource = type,
                    Code = Text(p, "name"),
                    Type = Enum.TryParse<SearchParamType>(Text(p, "type"), true, out var t) ? t : default,
                    Url = Text(p, "definition"),
                    Description = Text(p, "documentation")
                })
                .Where(d => !string.IsNullOrEmpty(d.Code))
                .ToList();

            searchParamMap.Add(new ResourceToSearchParamMap(type, definitions));
            includeMap.Add(type, Strings(resource, "searchInclude"));
            reverseIncludeMap.Add(type, Strings(resource, "searchRevInclude"));
        }

        static IEnumerable<JsonElement> Items(JsonElement element, string name) =>
            element.TryGetProperty(name, out var array) && array.ValueKind == JsonValueKind.Array
                ? array.EnumerateArray()
                : [];

        static List<string> Strings(JsonElement element, string name) =>
            Items(element, name).Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList();

        static string? Text(JsonElement element, string name) =>
            element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }
}