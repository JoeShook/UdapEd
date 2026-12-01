#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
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

        CapabilityStatement capabilityStatement;
        try
        {
            var response = await _httpClient.GetAsync(UdapEdConstants.NationalDirectory.CapabilityStatementUrl);
            var json = WithoutPrimitiveExtensions(await response.Content.ReadAsStringAsync());
            capabilityStatement = await new FhirJsonParser().ParseAsync<CapabilityStatement>(json);
        }
        catch (Exception ex)
        {
            // The IG statement only fills in options the directory does not advertise; the page works without it.
            Console.WriteLine($"Could not load the NDH IG CapabilityStatement: {ex.Message}");
            _built = true;
            return;
        }


        foreach (var resourceComponent in capabilityStatement.Rest.SelectMany(restComponent => restComponent.Resource))
        {
            var spDefinition = new List<ModelInfo.SearchParamDefinition>();
            foreach (var searchParam in resourceComponent.SearchParam)
            {
                //_testOutputHelper.WriteLine($"\t\t{searchParam.Name} :: {searchParam.Type}");
                spDefinition.Add(new ModelInfo.SearchParamDefinition() { Resource = resourceComponent.Type, Code = searchParam.Name, Type = searchParam.Type.GetValueOrDefault(), Url = searchParam.Definition, Description = searchParam.Documentation});

            }
            
            SearchParamMap.Add(new ResourceToSearchParamMap(resourceComponent.Type, spDefinition.Select(sp => sp).ToList()));
            
            IncludeMap.Add(resourceComponent.Type, resourceComponent.SearchInclude.ToList());
            ReverseIncludeMap.Add(resourceComponent.Type, resourceComponent.SearchRevInclude.ToList());
        }

        _built = true;
    }

    /// <summary>
    /// Drops the "_name" members (extensions on primitive values, here the IG's conformance expectations on
    /// searchInclude, searchRevInclude and supportedProfile). In the published (Release) WebAssembly build the Firely
    /// parser throws IndexOutOfRangeException on them (FhirJsonNode.deriveMainName), which took the Directory page
    /// down on load. Nothing here reads those extensions.
    /// </summary>
    private static string WithoutPrimitiveExtensions(string json)
    {
        var node = System.Text.Json.Nodes.JsonNode.Parse(json);
        Strip(node);
        return node?.ToJsonString() ?? json;

        static void Strip(System.Text.Json.Nodes.JsonNode? n)
        {
            switch (n)
            {
                case System.Text.Json.Nodes.JsonObject obj:
                    foreach (var key in obj.Select(p => p.Key).Where(k => k.StartsWith('_')).ToList())
                    {
                        obj.Remove(key);
                    }
                    foreach (var child in obj.Select(p => p.Value).ToList())
                    {
                        Strip(child);
                    }
                    break;
                case System.Text.Json.Nodes.JsonArray array:
                    foreach (var child in array)
                    {
                        Strip(child);
                    }
                    break;
            }
        }
    }
}