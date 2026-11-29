#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Ganss.Xss;
using Hl7.Fhir.ElementModel;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Hl7.FhirPath;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.JSInterop;
using MudBlazor;
using System.Net;
using Udap.Common.Extensions;

#pragma warning disable SDK0001 // ToTypedElement is experimental in Firely SDK 6
#pragma warning disable SDK0002 // ToScopedNode is experimental in Firely SDK 6
using Udap.Model;
using UdapEd.Shared.Components;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;
using UdapEd.Shared.Search;
using UdapEd.Shared.Services;
using UdapEd.Shared.Services.Search;
using Color = MudBlazor.Color;
using T = System.Threading.Tasks;

namespace UdapEd.Shared.Pages;


public partial class Directory
{
    [CascadingParameter] public CascadingAppState AppState { get; set; } = null!;
    [Inject] private IJSRuntime Js { get; set; } = null!;
    [Inject] private IFhirService FhirService { get; set; } = null!;
    [Inject] IDiscoveryService MetadataService { get; set; } = null!;
    [Inject] IMutualTlsService MtlsService { get; set; } = null!;
    [Inject] private ICapabilityLookup CapabilityLookup { get; set; } = null!;
    [Inject] public required IDialogService DialogService { get; set; }
    [Inject] public HtmlSanitizer HtmlSanitizer { get; set; }
    private ErrorBoundary? _errorBoundary;
    /// <summary>
    /// Directories known to answer NDH searches, offered in the Base Url field (any other URL can be typed).
    /// The first is the default. Checked 2026-11-29.
    /// </summary>
    private static readonly IReadOnlyList<(string Url, string Note)> KnownDirectories =
    [
        ("https://directory.cms.gov/fhir", "CMS National Provider Directory (anonymous search)"),
        ("https://ndh-server.fast.hl7.org/fhir", "HL7 NDH reference server, Connectathon 43 (anonymous search)"),
        ("https://national-directory.fast.hl7.org/fhir", "HL7 FAST directory (needs a UDAP B2B token)")
    ];

    private readonly FhirSearch _fhirSearch = new(){BaseUrl = KnownDirectories[0].Url};

    private T.Task<IEnumerable<string>> SearchKnownDirectories(string? text, CancellationToken token) =>
        T.Task.FromResult(KnownDirectories.Select(d => d.Url)
            .Where(u => string.IsNullOrWhiteSpace(text) || u == _fhirSearch.BaseUrl
                        || u.Contains(text, StringComparison.OrdinalIgnoreCase)));

    private static string? DirectoryNote(string? url) =>
        KnownDirectories.FirstOrDefault(d => string.Equals(d.Url, url, StringComparison.OrdinalIgnoreCase)).Note;
    private string _searchString = string.Empty;
    private string _postSearchString = string.Empty;
    private List<string>? _postSearchParams;
    private const string ValidStyle = "pre udap-indent-1";
    private const string UdapType = "udap";
    private const string UdapAbsentType = "udap-absent";
    private const int MaxConcurrentProbes = 6;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(20);
    private FhirResults _fhirResults = new FhirResults();
    private string? _outComeMessage;
    private List<Hl7.Fhir.Model.Bundle.EntryComponent?>? _entries;
    private FhirJsonSerializer _fhirJsonSerializer = new FhirJsonSerializer();
/// <summary>
/// Hl7.Fhir.Model.ModelInfo.SupportedResources is a source of truth for Resource names
/// </summary>
private readonly List<string> _supportedResources = new List<string>()
    {
        "Practitioner", "PractitionerRole", "Organization", "OrganizationAffiliation",
        "InsurancePlan", "Endpoint", "Location"
    };


    /// <summary>
    /// Method invoked when the component is ready to start, having received its
    /// initial parameters from its parent in the render tree.
    /// Override this method if you will perform an asynchronous operation and
    /// want the component to refresh when that operation is completed.
    /// </summary>
    /// <returns>A <see cref="T:System.Threading.Tasks.Task" /> representing any asynchronous operation.</returns>
    protected override async T.Task OnInitializedAsync()
    {
        await CapabilityLookup.Build();
        await base.OnInitializedAsync();
    }

    protected override void OnParametersSet()
    {
        _errorBoundary?.Recover();
    }

    private async T.Task AddSearchParam()
    {
        var searchParam = new FhirSearchParam();

        if (_fhirSearch.ResourceName == "Organization")
        {
            searchParam = new FhirSearchParam("name", "", null, "FhirLabsOrg");
        }
        else if (_fhirSearch.ResourceName == "Endpoint")
        {
            // NDH STU2 dropped the dynamic-registration-trust-profile search parameter. UDAP support is found
            // by probing each endpoint's .well-known/udap instead, so start from the active endpoints.
            searchParam = new FhirSearchParam("status", "", null, "active");
        }


        if (_fhirSearch.SearchParams.Any())
        {
            var paramLookups = CapabilityLookup.SearchParamMap
                .Where(m => m.Resource == _fhirSearch.ResourceName)
                .SelectMany(s => s.ParamDefinitions)
                .ToList();

            if (!paramLookups.Any())
            {
                return;
            }

            foreach (var param in paramLookups)
            {
                if (_fhirSearch.SearchParams.Any(pl => pl.Name == param.Code))
                {
                    continue;
                }

                searchParam.Name = param.Code!;
                searchParam.ModifierName = SearchModifierValueSet.SearchModifiers.First().Name;
                searchParam.Modifier = SearchModifierValueSet.SearchModifiers.First().Value;
                if (searchParam.Name == "active")
                {
                    searchParam.Value = "true";
                }
                else if(searchParam.Value != "FhirLabsOrg")
                {
                    searchParam.Value = string.Empty;
                }
                
                break;
            }
        }

        searchParam.Id = _fhirSearch.SearchParams.Any() ? _fhirSearch.SearchParams.Max(sp => sp.Id) + 1 : 0;
        _fhirSearch.SearchParams.Add(searchParam);

        await T.Task.Delay(1);
        BuildSearch();
    }

    private void DeleteParam(FhirSearchParam fhirSearchParam)
    {
        _fhirSearch.SearchParams?.Remove(fhirSearchParam);
        BuildSearch();
        StateHasChanged();
    }
    
    private void ActiveModifierChanged(bool obj)
    {
        BuildSearch();
    }

    private void BuildSearch()
    {
        _searchString = string.Empty;
        _postSearchString = string.Empty;
        var queryParameters = new List<string>();

        foreach (var param in _fhirSearch.SearchParams)
        {
            var modifier = SearchModifierValueSet.SearchModifiers.Find(sm => sm.Name == param.ModifierName)?.Value;
            queryParameters.Add($"{param.Name}{modifier.Prefix(":")}={param.Value}");
           
        }

        foreach (var include in _fhirSearch.Includes.Where(i => i.Value))
        {
            queryParameters.Add($"_include={include.Key}");
        }

        foreach (var revInclude in _fhirSearch.RevIncludes.Where(i => i.Value))
        {
            queryParameters.Add($"_revinclude={revInclude.Key}");
        }

        _searchString = string.Join('&', queryParameters);
        _postSearchString = string.Join("\n", queryParameters);
        _postSearchParams = queryParameters;

    }

    private void BuildManualGetSearch(string obj)
    {
        _searchString = obj;
    }

    private void BuildManualPostSearch(string obj)
    {
        _postSearchParams = obj.Split("\n").ToList();
    }

    private bool IsSearching = false;

    private async T.Task SearchGet()
    {
        IsSearching = true;
        try
        {
            _fhirResults = new FhirResults();

            StateHasChanged();
            await T.Task.Delay(100);

            var result =
                await FhirService.SearchGet($" {_fhirSearch.BaseUrl}/{_fhirSearch.ResourceName}?{_searchString}");
            await SearchHandler(result);
            StateHasChanged();
            await AugmentHandler();
        }
        finally
        {
            IsSearching = false;
        }
    }
    
    private async T.Task SearchPost()
    {
        IsSearching = true;
        try
        {
            _fhirResults = new FhirResults();
        
            StateHasChanged();
            await T.Task.Delay(100);

            var formSearch = new SearchForm()
            {
                Url = _fhirSearch.BaseUrl,
                Resource = _fhirSearch.ResourceName,
                FormUrlEncoded = _postSearchParams
            };

            var result = await FhirService.SearchPost(formSearch);
            await SearchHandler(result);
            StateHasChanged();
            await AugmentHandler();
        }
        finally
        {
            IsSearching = false;
        }
    }

    private async T.Task SearchHandler(FhirResultModel<Hl7.Fhir.Model.Bundle> result)
    {
        if (result.UnAuthorized)
        {
            _outComeMessage = HttpStatusCode.Unauthorized.ToString();
        }
        else if (result.HttpStatusCode == HttpStatusCode.PreconditionFailed)
        {
            // await DiscoveryService.SetBaseFhirUrl(AppState.BaseUrl);
            _outComeMessage = "PreconditionFailed";
        }

        else if (result.OperationOutcome != null)
        {
            _fhirResults.Entries = null;
            string? errorMessage = null;

            foreach (var issue in result.OperationOutcome.Issue)
            {
                errorMessage += $"Error:: Details: {issue.Details?.Text}.<br/>"
                                + $"Diagnostics: {HtmlSanitizer.Sanitize(issue.Diagnostics)}.<br/>"
                                + $"IssueType: {issue.Code}.<br/>";
            }

            _outComeMessage = errorMessage;
        }
        else
        {
            _outComeMessage = null;

            if (result.HttpStatusCode != null)
            {
                _fhirResults.HttpStatus = $"HTTP/{result.Version} {(int)result.HttpStatusCode} {result.HttpStatusCode}";
            }

            if (result.Result != null)
            {
                _fhirResults.RawFhir = await new FhirJsonSerializer()
                    .SerializeToStringAsync(result.Result);

                var scopeNode = result.Result.ToTypedElement().ToScopedNode();
                var references = scopeNode.Select(
                    "Bundle.entry.resource.descendants().select(reference)");

                if (_fhirSearch.ResourceName == "Endpoint")
                {
                    var endpoints =
                        scopeNode.Select(
                            $"Bundle.entry.resource.select($this).where($this is Endpoint)");
                    await BuildTreeviewForEndpoints(endpoints);
                    return;
                }

                var treeChildren = new List<TreeItemData<FhirHierarchyEntry>>();
                foreach (var referenceContext in scopeNode.Select($"Bundle.entry.resource.where($this.is ({_fhirSearch.ResourceName}))"))
                {
                    var domainResource = referenceContext.ToPoco<DomainResource>();
                    var nameElement = domainResource.ToTypedElement().Children("name").FirstOrDefault();
                    var resource = referenceContext.ToPoco<DomainResource>();
                    // TreeItemData takes (id, name): the list shows the name, falling back to the id.
                    var orgEntry = new TreeItemData(resource?.Id ?? "Unknown", nameElement?.Value?.ToString() ?? resource?.Id ?? "Unknown", $"{resource?.TypeName}/{resource?.Id}");

                    treeChildren.Add(orgEntry);
                }
                _fhirResults.TreeViewStore.Children = treeChildren;
                
                foreach (var referenceItem in references)
                {
                    //Organization/FhirLabsOrg
                    var parentReferencedId =
                        scopeNode.Select(
                            $"Bundle.entry.where($this.resource is {_fhirSearch.ResourceName} and $this.fullUrl.endsWith('{referenceItem.Value}')).resource.id");
                    
                    foreach (var typedElement in parentReferencedId)
                    {

                        var parentEntry = _fhirResults.TreeViewStore.Children?.FirstOrDefault(tv => tv.Value?.Id == typedElement.Value as string) as TreeItemData<FhirHierarchyEntry>;

                        // Get Endpoint addresses
                        var endpoints =
                            scopeNode.Select(
                                $"Bundle.entry.resource.select($this).where($this is Endpoint and $this.descendants().reference.endsWith('{_fhirSearch.ResourceName}/{typedElement.Value}'))");

                        await BuildTreeviewForEndpoints(endpoints, parentEntry);
                    }
                }

                _fhirResults.Entries = result.Result?.Entry
                    .Where(e => e.Resource != null)
                    .Select(e => e)
                    .ToList();
            }
            else
            {
                _fhirResults.RawFhir = string.Empty;
            }
        }
    }

    private async T.Task BuildTreeviewForEndpoints(IEnumerable<ITypedElement> endpoints, TreeItemData<FhirHierarchyEntry>? parentEntry = null)
    {
        var treeStore = parentEntry ??  _fhirResults.TreeViewStore;
        var storeChildren = (treeStore.Children as List<TreeItemData<FhirHierarchyEntry>>) ?? new List<TreeItemData<FhirHierarchyEntry>>();

        foreach (var endpoint in endpoints)
        {
            var endpointResource = endpoint.ToPoco<Endpoint>();
            if (storeChildren.Any(ts => ts.Value?.Id == endpointResource.Id))
            {
                continue;
            }

            var endPointTreeItem = new TreeItemData(endpointResource.Id, endpointResource.Name, $"{endpointResource?.TypeName}/{endpointResource?.Id}");
            var endpointChildren = new List<TreeItemData<FhirHierarchyEntry>>();

            storeChildren.Add(endPointTreeItem);

            // NDH STU2 removed the base-ext-dynamicRegistration extension, and nothing else on Endpoint marks it
            // as UDAP. Every http(s) endpoint gets a UDAP node that AugmentHandler resolves by probing
            // {address}/.well-known/udap.
            if (IsHttpAddress(endpointResource.Address))
            {
                endpointChildren.Add(new TreeItemData(
                    id: endpointResource.Id,
                    name: endpointResource.Name,
                    resourceReference: $"{endpointResource.TypeName}/{endpointResource.Id}",
                    icon: Icons.Material.TwoTone.DynamicForm,
                    iconColor: Color.Default,
                    link: AppendUdapWellKnown(endpointResource.Address),
                    type: UdapType
                ));
            }

            // STU1 extension, still read for directories that carry it.
            var dynamicEndpointTypes = endpointResource.ToTypedElement().Select(
                $"extension.where($this.url in 'http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-dynamicRegistration').descendants().select($this.descendants().coding.code)");


            foreach (var dynamicEndpointType in dynamicEndpointTypes)
            {
                if (dynamicEndpointType.Value?.ToString() == "smart")
                {
                    var results =
                        await MetadataService.GetSmartMetadata(
                            $"{endpointResource.Address.EnsureTrailingSlash()}.well-known/smart-configuration", default);

                    endpointChildren.Add(new TreeItemData(
                        endpointResource.Id,
                        endpointResource.Name,
                        $"{endpointResource?.TypeName}/{endpointResource?.Id}",
                        Icons.Material.TwoTone.SmartDisplay,
                        results == null ? Color.Error : Color.Success,
                        endpointResource.Address,
                        dynamicEndpointType.Value?.ToString()));
                }
            }


            var mTlsEndpointTypes = endpointResource.ToTypedElement().Select(
                $"extension.where($this.url = 'http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-secureExchangeArtifacts').select($this.where($this.descendants().coding.code in 'x509-mtls-certificate'))");


            foreach (var mTlsEndpointType in mTlsEndpointTypes)
            {
                var mtlsEncodeCertificate = GetMtlsServerCertificate(mTlsEndpointType);
                var notifications = await MtlsService.VerifyMtlsTrust(mtlsEncodeCertificate);

                endpointChildren.Add(new TreeItemData(
                    endpointResource.Id,
                    endpointResource.Name,
                    $"{endpointResource?.TypeName}/{endpointResource?.Id}",
                    Icons.Material.TwoTone.DynamicForm,
                    notifications != null && notifications.Any() ? Color.Error : Color.Success,
                    endpointResource.Address,
                    mTlsEndpointType.Select("extension.descendants().coding.code").First().Value?.ToString(),
                    null,
                    notifications,
                    null,
                    null,
                    mtlsEncodeCertificate
                    ));
            }

            if (endpointChildren.Count > 0)
            {
                endPointTreeItem.Children = endpointChildren;
            }


            // var nondynamicEndpointTypes = endpointResource.ToTypedElement().Select(
            //     $"extension.where($this.url != 'http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-dynamicRegistration').descendants().select($this.descendants().coding.code)");
            //
            // foreach (var nonDynamicEndpointType in nondynamicEndpointTypes)
            // {
            //     endPointTreeItem.TreeItems.Add(new FhirHierarchyEntries()
            //     {
            //         Id = endpointResource.Id,
            //         Name = endpointResource.Name,
            //         Link = endpointResource.Address,
            //         Type = nonDynamicEndpointType.Value?.ToString(),
            //         // IconColor = Color.Default,
            //         // Icon = Icons.Material.TwoTone.Link
            //     });
            // }
        }
        treeStore.Children = storeChildren;
    }

    /// <summary>
    /// Probes .well-known/udap for every UDAP node still loading, at any depth of the tree (an Endpoint sits
    /// under its Organization or PractitionerRole). Nodes that share an address are probed once. The tree
    /// re-renders as each probe finishes.
    /// </summary>
    private async T.Task AugmentHandler()
    {
        var probesByLink = Flatten(_fhirResults.TreeViewStore.Children)
            .Select(item => item.Value)
            .OfType<FhirHierarchyEntry>()
            .Where(entry => entry is { IsLoading: true, Type: UdapType, Link: not null })
            .GroupBy(entry => entry.Link!, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (probesByLink.Count == 0)
        {
            return;
        }

        using var throttle = new SemaphoreSlim(MaxConcurrentProbes);

        await T.Task.WhenAll(probesByLink.Select(async group =>
        {
            await throttle.WaitAsync();
            MetadataVerificationModel? result;
            try
            {
                result = await ProbeUdap(group.Key);
            }
            finally
            {
                throttle.Release();
            }

            foreach (var entry in group)
            {
                ApplyProbeResult(entry, result);
            }

            await InvokeAsync(StateHasChanged);
        }));
    }

    private async T.Task<MetadataVerificationModel?> ProbeUdap(string link)
    {
        using var timeout = new CancellationTokenSource(ProbeTimeout);
        try
        {
            return await MetadataService.ProbeUdapMetadata(link, timeout.Token);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    private static void ApplyProbeResult(FhirHierarchyEntry entry, MetadataVerificationModel? result)
    {
        entry.IsLoading = false;

        if (!PublishesUdap(result?.UdapServerMetaData))
        {
            entry.Type = UdapAbsentType;
            return;
        }

        entry.UdapMetadata = result;
        entry.Untrusted = result!.Untrusted;
        entry.TokenErrors = result.TokenErrors;
        entry.Problems = result.Problems;
    }

    /// <summary>
    /// A 200 that is not UDAP metadata (an HTML page, an OperationOutcome) can still deserialize into an empty
    /// <see cref="UdapMetadata"/>. Count it as UDAP only when it names a UDAP version or carries signed metadata.
    /// </summary>
    private static bool PublishesUdap(UdapMetadata? metadata) =>
        metadata != null
        && (metadata.UdapVersionsSupported?.Count > 0 || !string.IsNullOrEmpty(metadata.SignedMetadata));

    private static IEnumerable<ITreeItemData<FhirHierarchyEntry>> Flatten(
        IEnumerable<ITreeItemData<FhirHierarchyEntry>>? items) =>
        items?.SelectMany(item => Flatten(item.Children).Prepend(item)) ?? [];

    private static bool IsHttpAddress(string? address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);

    private string? AppendUdapWellKnown(string endpointResourceAddress)
    {
        if (!endpointResourceAddress.Contains(UdapConstants.Discovery.DiscoveryEndpoint))
        {
            return endpointResourceAddress.EnsureTrailingSlash() + UdapConstants.Discovery.DiscoveryEndpoint;
        }

        return endpointResourceAddress;
    }

    private static string? GetMtlsServerCertificate(ITypedElement mTlsEndpointType)
    {
        try
        {
            return mTlsEndpointType.Select("extension.where(url = 'certificate').value").FirstOrDefault().Value.ToString();
        }
        catch { return "Can't parse"; }
    }

    private void DynamicallyRegister(FhirHierarchyEntry item)
    {
        AppState.SetProperty(this, nameof(AppState.MetadataVerificationModel), item.UdapMetadata);
        AppState.SetProperty(this, nameof(AppState.BaseUrl), item.Link);
        AppState.SetProperty(this, nameof(AppState.Community), string.Empty);
        Js.InvokeVoidAsync("open", ($"/udapRegistration?BaseUrl={item.Link}"), "_blank");
    }

    private async T.Task OpenMtlsAnchorDialogAsync()
    {
        var dialog = await DialogService.ShowAsync<MtlsAnchorDialog>("Options Dialog");
        await dialog.Result;
        await SearchGet();
    }

    private async T.Task OpenUdapAnchorDialogAsync()
    {
        var dialog = await DialogService.ShowAsync<UdapAnchorDialog>("Options Dialog");
        await dialog.Result;
        await SearchGet();
    }

    public class TreeItemData : TreeItemData<FhirHierarchyEntry>
    {
        public TreeItemData(string id, string name, 
            string resourceReference,
            string? icon = null, Color? iconColor = null,
            string? link = null, string? type = null, 
            MetadataVerificationModel? metadata = null, 
            List<string>? untrusted = null,
            List<string>? tokenErrors = null,
            List<string>? problems = null,
            string? mtlCertificate = null,
            bool isLoading = true) : base(new FhirHierarchyEntry())
        {
            Value!.Id = id;
            Value.Name = name;
            Value.ResourceReference = resourceReference;
            Value.IconColor = iconColor ?? default;
            Value.Icon = icon;
            Value.Link = link;
            Value.Type = type;
            Value.UdapMetadata = metadata;
            Value.Untrusted = untrusted;
            Value.TokenErrors = tokenErrors;
            Value.Problems = problems;
            Value.MtlsServerCertificate = mtlCertificate;
            Value.IsLoading = isLoading;
        }
    }

    public record FhirHierarchyEntry
    {
        public string Id;
        public string Name;
        public string ResourceReference;
        public string? Type;
        public string? Link;
        public bool IsLoading { get; set; } = true;

        public string? Icon { get; set; }
        public Color IconColor { get; set; } = Color.Warning;

        public string? Metadata { get; set; }

        public List<string>? Untrusted { get; set; } = null;
        public List<string>? TokenErrors { get; set; } = null;
        public List<string>? Problems { get; set; } = null;
        public MetadataVerificationModel? UdapMetadata { get; set; } = null;
        public string? MtlsServerCertificate { get; set; }
    }


    record FhirResults
    {
        public string HttpStatus { get; set; }
        public string RawFhir { get; set; }
        public List<Hl7.Fhir.Model.Bundle.EntryComponent>? Entries { get; set; }
        public TreeItemData<FhirHierarchyEntry> TreeViewStore = new () { Children = new List<TreeItemData<FhirHierarchyEntry>>() };
    }


    public class ObjectToFhirBoolConverter : IReversibleConverter<string, bool?>
    {
        public bool? Convert(string input)
        {
            return input switch
            {
                "true" => true,
                "false" => false,
                _ => null
            };
        }

        public string ConvertBack(bool? input)
        {
            return input == true ? "true" : "false";
        }
    }
}
