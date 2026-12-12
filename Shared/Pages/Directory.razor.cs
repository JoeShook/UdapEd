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
using Udap.Model;
using Udap.Smart.Model;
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
    [Inject] public HtmlSanitizer HtmlSanitizer { get; set; } = null!;
    private ErrorBoundary? _errorBoundary;

    /// <summary>
    /// Directories known to answer NDH searches, offered in the Base Url field (any other URL can be typed).
    /// The first is the default. Checked 2026-11-29.
    /// </summary>
    private static readonly IReadOnlyList<(string Url, string Note)> KnownDirectories =
    [
        ("https://directory.cms.gov/fhir", "CMS National Provider Directory (anonymous search)"),
        ("https://ndh-server.fast.hl7.org/fhir", "HL7 NDH reference server, Connectathon 43 (anonymous search)")
    ];

    private const int DefaultPageSize = 20;
    private const string ValidStyle = "pre udap-indent-1";
    private const string ResourceType = "resource";
    private const string RelatedType = "related";
    private const string EndpointType = "endpoint";
    private const string UnresolvedType = "unresolved";
    private const string UdapType = "udap";
    private const string UdapAbsentType = "udap-absent";
    private const string SmartType = "smart";
    private const string SmartAbsentType = "smart-absent";
    private const string SmartWellKnown = ".well-known/smart-configuration";
    private const int MaxConcurrentProbes = 6;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(20);

    private readonly FhirSearch _fhirSearch = new()
    {
        BaseUrl = KnownDirectories[0].Url,
        ResourceName = "Organization",
        ResultCountPerPage = DefaultPageSize
    };

    private DirectoryCapabilities _igCapabilities = new();
    /// <summary>What the directory's own <c>/metadata</c> lists; null when it could not be read.</summary>
    private DirectoryCapabilities? _directoryCapabilities;
    /// <summary>Also offer the NDH IG options the directory does not list (greyed), to test what it should support.</summary>
    private bool _showIgOptions;
    private DirectoryCapabilities _capabilities = new();
    private string? _capabilitiesLoadedFor;
    /// <summary>The latest read of the directory's <c>/metadata</c>; null when the base URL is not an http(s) address.</summary>
    private DirectoryMetadataCheck? _metadataCheck;
    private CancellationTokenSource? _metadataDebounce;
    /// <summary>The READ tab: an id, Type/id, Type/id/_history/vid or a full resource URL.</summary>
    private string? _readInput;
    private string? _readVersion;
    private IReadOnlyCollection<string> _readIncludes = [];
    private IReadOnlyCollection<string> _readRevIncludes = [];
    private int _requestTab;
    private const int ReadTabIndex = 2;
    /// <summary>The search a read replaced in the results card.</summary>
    private SearchSnapshot? _searchSnapshot;

    private sealed record SearchSnapshot(FhirResults Results, string? Request, string? OutcomeMessage, Severity OutcomeSeverity);
    private static readonly TimeSpan MetadataDebounce = TimeSpan.FromMilliseconds(750);
    private string _searchString = string.Empty;
    private string _postSearchString = string.Empty;
    private List<string>? _postSearchParams;
    private FhirResults _fhirResults = new();
    private string? _outComeMessage;
    private Severity _outComeSeverity = Severity.Error;
    /// <summary>The request the results came from, so it is clear which directory answered.</summary>
    private string? _lastRequest;
    private bool _isSearching;

    private IReadOnlyList<string> Resources =>
        _capabilities.Resources.Count > 0 ? _capabilities.Resources : DirectoryCapabilities.DefaultResources;

    private async T.Task PickDirectory(string url)
    {
        _fhirSearch.BaseUrl = url;
        _metadataDebounce?.Cancel();
        await LoadDirectoryCapabilities();
        BuildSearch();
    }

    private static string? DirectoryNote(string? url) =>
        KnownDirectories.FirstOrDefault(d => string.Equals(d.Url, url, StringComparison.OrdinalIgnoreCase)).Note;

    private string CapabilitiesNote =>
        _directoryCapabilities == null
            ? $"Parameters and includes from the {IgLabel} IG (the directory's CapabilityStatement could not be read)."
            : _showIgOptions
                ? $"Resources, parameters and includes from {_directoryCapabilities.Source}. Greyed options marked ({IgLabel}) are not listed there and the directory may ignore or reject them."
                : $"Resources, parameters and includes from {_directoryCapabilities.Source}.";

    /// <summary>
    /// The directory's own options, plus the NDH IG's when asked for. Only the IG's when <c>/metadata</c> failed.
    /// </summary>
    private void ApplyCapabilities()
    {
        _capabilities = _directoryCapabilities == null
            ? _igCapabilities
            : _directoryCapabilities.MergedWith(_showIgOptions ? _igCapabilities : new DirectoryCapabilities());

        // Drop checked includes the pickers no longer offer, so the query matches what is shown.
        Prune(_fhirSearch.Includes, _capabilities.IncludesFor(_fhirSearch.ResourceName));
        Prune(_fhirSearch.RevIncludes, _capabilities.RevIncludesFor(_fhirSearch.ResourceName));

        static void Prune(Dictionary<string, bool> map, IReadOnlyList<string> offered)
        {
            foreach (var key in map.Keys.Where(k => !k.EndsWith('*') && !offered.Contains(k)).ToList())
            {
                map.Remove(key);
            }
        }
    }

    private void ShowIgOptionsChanged(bool show)
    {
        _showIgOptions = show;
        ApplyCapabilities();
        BuildSearch();
    }

    private const string IgLabel = UdapEdConstants.NationalDirectory.IgLabel;
    private const string IgOnlyTitle = "In the " + IgLabel + " IG; this directory's CapabilityStatement does not list it";

    protected override async T.Task OnInitializedAsync()
    {
        await CapabilityLookup.Build();
        _igCapabilities = DirectoryCapabilities.From(CapabilityLookup);
        _capabilities = _igCapabilities;
        BuildSearch();
        await LoadDirectoryCapabilities();
        await base.OnInitializedAsync();
    }

    protected override void OnParametersSet()
    {
        _errorBoundary?.Recover();
    }

    /// <summary>
    /// The field binds on every keystroke, so a search always uses what is in the box. Reading <c>/metadata</c>
    /// waits until the URL has stopped changing (a paste is one change), so typing does not fetch each prefix.
    /// </summary>
    private async T.Task BaseUrlChanged()
    {
        BuildSearch();
        _metadataDebounce?.Cancel();
        var debounce = new CancellationTokenSource();
        _metadataDebounce = debounce;

        try
        {
            await T.Task.Delay(MetadataDebounce, debounce.Token);
        }
        catch (TaskCanceledException)
        {
            return;
        }

        await LoadDirectoryCapabilities();
        BuildSearch();
    }

    /// <summary>Reads <c>/metadata</c> again for the same base URL.</summary>
    private async T.Task ReloadMetadata()
    {
        _capabilitiesLoadedFor = null;
        await LoadDirectoryCapabilities();
        BuildSearch();
    }

    private static Color MetadataChipColor(DirectoryMetadataCheck check) => check.State switch
    {
        DirectoryMetadataState.Loaded when check.HasJsonIssues => Color.Warning,
        DirectoryMetadataState.Loaded => Color.Success,
        _ => Color.Error
    };

    private static string MetadataChipIcon(DirectoryMetadataCheck check) => check.State switch
    {
        DirectoryMetadataState.Loaded when check.HasJsonIssues => Icons.Material.Filled.Warning,
        DirectoryMetadataState.Loaded => Icons.Material.Filled.CheckCircle,
        _ => Icons.Material.Filled.Error
    };

    private async T.Task ShowMetadata()
    {
        if (_metadataCheck is not { State: not DirectoryMetadataState.Loading } check)
        {
            return;
        }

        var parameters = new DialogParameters<DirectoryMetadataDialog> { { d => d.Check, check } };
        await DialogService.ShowAsync<DirectoryMetadataDialog>(null, parameters, new DialogOptions
        {
            MaxWidth = MaxWidth.Large, FullWidth = true, CloseButton = true, CloseOnEscapeKey = true
        });
    }

    /// <summary>
    /// Reads the directory's CapabilityStatement so the page offers the parameters and includes that directory
    /// supports. Falls back to the NDH IG's when <c>/metadata</c> cannot be read.
    /// </summary>
    private async T.Task LoadDirectoryCapabilities()
    {
        var baseUrl = _fhirSearch.BaseUrl?.Trim().TrimEnd('/');

        if (string.Equals(baseUrl, _capabilitiesLoadedFor, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _capabilitiesLoadedFor = baseUrl;
        _directoryCapabilities = null;
        _metadataCheck = null;
        ApplyCapabilities();

        if (!IsHttpAddress(baseUrl))
        {
            StateHasChanged();
            return;
        }

        var metadataUrl = $"{baseUrl}/metadata";
        var check = DirectoryMetadataCheck.Started(metadataUrl, DateTimeOffset.Now);
        _metadataCheck = check;
        StateHasChanged();

        try
        {
            var result = await FhirService.Get(metadataUrl);
            check = check.Completed(result);

            if (result.Result is CapabilityStatement capabilityStatement
                && string.Equals(baseUrl, _capabilitiesLoadedFor, StringComparison.OrdinalIgnoreCase))
            {
                _directoryCapabilities = DirectoryCapabilities.From(capabilityStatement, metadataUrl);
                ApplyCapabilities();
            }
        }
        catch (Exception ex)
        {
            // Keep the NDH IG capabilities; the indicator shows why /metadata could not be read.
            check = check.Failed(ex);
        }

        // A newer base URL may have started its own read meanwhile; only the latest one owns the indicator.
        if (string.Equals(baseUrl, _capabilitiesLoadedFor, StringComparison.OrdinalIgnoreCase))
        {
            _metadataCheck = check;
        }

        if (!Resources.Contains(_fhirSearch.ResourceName))
        {
            _fhirSearch.ResourceName = Resources.FirstOrDefault() ?? string.Empty;
            _fhirSearch.ResetParameters();
        }

        StateHasChanged();
    }

    private void ResourceChanged()
    {
        _fhirSearch.ResetParameters();
        BuildSearch();
    }

    /// <summary>
    /// The resource's own parameters, then, once something is typed, chained ones such as practitioner.family
    /// on PractitionerRole. Chains stay out of the unfiltered list, which they would make several times longer.
    /// </summary>
    private T.Task<IEnumerable<string>> SearchParamNames(string? text, CancellationToken token)
    {
        var resource = _fhirSearch.ResourceName;
        var names = string.IsNullOrWhiteSpace(text)
            ? Ordered(_capabilities.SearchParamsFor(resource))
            : Ordered(_capabilities.SearchParamsFor(resource).Where(Matches))
                .Concat(Ordered(_capabilities.ChainedParamsFor(resource).Where(Matches)));

        return T.Task.FromResult(names);

        bool Matches(string code) => code.Contains(text!, StringComparison.OrdinalIgnoreCase);

        IEnumerable<string> Ordered(IEnumerable<string> codes) => codes
            .OrderByDescending(code => _capabilities.IsAdvertised("param", resource, code))
            .ThenBy(code => code, StringComparer.Ordinal);
    }

    private void AddSearchParam()
    {
        // A new row starts blank, except for the first row of a resource with an obvious first parameter.
        // Guessing the directory's first listed parameter picked unhelpful ones (PractitionerRole: practitioner, date).
        var used = _fhirSearch.SearchParams.Select(p => p.Name).ToHashSet();
        var name = DefaultParam(_fhirSearch.ResourceName) is { } preferred && !used.Contains(preferred.Name)
            ? preferred
            : (string.Empty, null);

        _fhirSearch.SearchParams.Add(new FhirSearchParam(name.Name, string.Empty, null, name.Value ?? string.Empty)
        {
            Id = _fhirSearch.SearchParams.Count == 0 ? 0 : _fhirSearch.SearchParams.Max(sp => sp.Id) + 1
        });

        BuildSearch();
    }

    /// <summary>The first parameter worth offering per resource.</summary>
    private static (string Name, string? Value)? DefaultParam(string resource) => resource switch
    {
        "Organization" or "Practitioner" or "Location" or "HealthcareService" or "InsurancePlan" => ("name", null),
        // NDH STU2 dropped the dynamic-registration-trust-profile search parameter. UDAP support is found by
        // probing each endpoint's .well-known/udap, so start from the FHIR endpoints.
        "Endpoint" => ("connection-type", "hl7-fhir-rest"),
        _ => null
    };

    private void DeleteParam(FhirSearchParam fhirSearchParam)
    {
        _fhirSearch.SearchParams.Remove(fhirSearchParam);
        BuildSearch();
    }

    private static bool IncludeChecked(Dictionary<string, bool> map, string key) => map.GetValueOrDefault(key);

    /// <summary>
    /// Wildcards (<c>Resource:*</c>, <c>*</c>) and what the directory advertises read plainly; options known only
    /// from the NDH IG are greyed and tagged, since the directory may ignore them.
    /// </summary>
    private RenderFragment IncludeLabel(string kind, string value) => builder =>
    {
        var plain = value.EndsWith('*') || _capabilities.IsAdvertised(kind, _fhirSearch.ResourceName, value);
        builder.OpenElement(0, "span");
        if (!plain)
        {
            builder.AddAttribute(1, "class", "mud-text-secondary");
            builder.AddAttribute(2, "title", IgOnlyTitle);
        }
        builder.AddContent(3, plain ? value : $"{value} ({IgLabel})");
        builder.CloseElement();
    };

    private void SetInclude(Dictionary<string, bool> map, string key, bool value)
    {
        map[key] = value;
        BuildSearch();
    }

    private void BuildSearch()
    {
        var parameters = _fhirSearch.SearchParams
            .Select(p => (Name: p.Name ?? string.Empty,
                Modifier: SearchModifierValueSet.SearchModifiers.Find(sm => sm.Name == p.ModifierName)?.Value,
                p.Value))
            .ToList();
        var includes = _fhirSearch.Includes.Where(i => i.Value).Select(i => i.Key).ToList();
        var revIncludes = _fhirSearch.RevIncludes.Where(i => i.Value).Select(i => i.Key).ToList();

        _searchString = DirectoryQuery.Build(parameters, includes, revIncludes, _fhirSearch.ResultCountPerPage);

        // The POST form carries raw values: the server form-encodes them.
        _postSearchParams = parameters
            .Where(p => !string.IsNullOrWhiteSpace(p.Name))
            .Select(p => $"{(string.IsNullOrEmpty(p.Modifier) ? p.Name : $"{p.Name}:{p.Modifier}")}={p.Value}")
            .Concat(includes.Select(i => $"_include={i}"))
            .Concat(revIncludes.Select(i => $"_revinclude={i}"))
            .Concat(_fhirSearch.ResultCountPerPage > 0 ? [$"_count={_fhirSearch.ResultCountPerPage}"] : [])
            .ToList();
        _postSearchString = string.Join("\n", _postSearchParams);
    }

    /// <summary>
    /// Reads the GET box back into the controls (directory, resource, parameter table, include pickers and page
    /// size) so a typed or pasted query shows up in them. The box keeps the text as typed.
    /// </summary>
    private async T.Task QueryEdited()
    {
        var text = _searchString;
        var parsed = DirectoryQuery.Parse(text);

        if (parsed.BaseUrl != null && IsHttpAddress(parsed.BaseUrl)
            && !string.Equals(parsed.BaseUrl, _fhirSearch.BaseUrl?.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            _fhirSearch.BaseUrl = parsed.BaseUrl;
            await LoadDirectoryCapabilities();
        }

        if (parsed.ResourceName != null)
        {
            _fhirSearch.ResourceName = parsed.ResourceName;
        }

        var parts = DirectoryQuery.Decompose(parsed.Query,
            suffix => SearchModifierValueSet.SearchModifiers.Any(m => m.Value == suffix));

        _fhirSearch.SearchParams = parts.Parameters
            .Select((p, i) => new FhirSearchParam(p.Name,
                SearchModifierValueSet.SearchModifiers.Find(m => m.Value == p.Modifier)?.Name ?? string.Empty,
                p.Modifier, p.Value) { Id = i })
            .ToList();
        _fhirSearch.Includes = parts.Includes.Distinct().ToDictionary(i => i, _ => true);
        _fhirSearch.RevIncludes = parts.RevIncludes.Distinct().ToDictionary(i => i, _ => true);

        if (parts.Count is > 0)
        {
            _fhirSearch.ResultCountPerPage = parts.Count.Value;
        }

        // Rebuild the POST form from the controls, then put back the GET text as typed.
        BuildSearch();
        _searchString = text;
    }

    private void PageSizeChanged(int size)
    {
        _fhirSearch.ResultCountPerPage = size;
        BuildSearch();
    }

    private void BuildManualPostSearch(string text)
    {
        _postSearchParams = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    /// <summary>
    /// The GET box takes a query, <c>Resource?query</c> or a full URL pasted from a directory's documentation.
    /// A pasted base URL or resource replaces the page's.
    /// </summary>
    private async T.Task<string?> ResolveGetUrl()
    {
        var parsed = DirectoryQuery.Parse(_searchString);

        if (parsed.BaseUrl != null
            && !string.Equals(parsed.BaseUrl, _fhirSearch.BaseUrl?.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            _fhirSearch.BaseUrl = parsed.BaseUrl;
            await LoadDirectoryCapabilities();
        }

        if (parsed.ResourceName != null && parsed.ResourceName != _fhirSearch.ResourceName)
        {
            // The parameter table described the old resource; the pasted query is what runs.
            _fhirSearch.ResourceName = parsed.ResourceName;
            _fhirSearch.ResetParameters();
        }

        _searchString = parsed.Query;

        if (string.IsNullOrWhiteSpace(_fhirSearch.BaseUrl) || string.IsNullOrWhiteSpace(_fhirSearch.ResourceName))
        {
            _outComeMessage = "Pick a directory base URL and a resource, or paste a full search URL.";
            return null;
        }

        return DirectoryQuery.Url(_fhirSearch.BaseUrl, _fhirSearch.ResourceName, parsed.Query);
    }

    private async T.Task SearchGet()
    {
        var url = await ResolveGetUrl();

        if (url != null)
        {
            await RunSearch($"GET {url}", () => FhirService.SearchGet(url));
        }
    }

    private T.Task SearchPost() =>
        RunSearch($"POST {_fhirSearch.BaseUrl}/{_fhirSearch.ResourceName}/_search", () => FhirService.SearchPost(new SearchForm
        {
            Url = _fhirSearch.BaseUrl,
            Resource = _fhirSearch.ResourceName,
            FormUrlEncoded = _postSearchParams ?? []
        }));

    /// <summary>What the READ tab will request, from what was typed and the page's base URL and Resource.</summary>
    private string? ReadUrl
    {
        get
        {
            if (DirectoryRead.Parse(_readInput) is not { } target)
            {
                return null;
            }

            var baseUrl = target.BaseUrl ?? _fhirSearch.BaseUrl;
            var resource = target.ResourceName ?? _fhirSearch.ResourceName;

            return string.IsNullOrWhiteSpace(baseUrl) || string.IsNullOrWhiteSpace(resource)
                ? null
                : DirectoryRead.Url(baseUrl, resource, target.Id, ReadVersion,
                    _readIncludes.Intersect(_capabilities.IncludesFor(resource)),
                    _readRevIncludes.Intersect(_capabilities.RevIncludesFor(resource)));
        }
    }

    /// <summary>The resource type the READ tab names: from what was typed, else the page's Resource.</summary>
    private string? ReadResourceName => DirectoryRead.Parse(_readInput)?.ResourceName ?? _fhirSearch.ResourceName;

    /// <summary>The version to read: from what was typed (…/_history/2), else the Version box.</summary>
    private string? ReadVersion =>
        DirectoryRead.Parse(_readInput)?.VersionId ?? (string.IsNullOrWhiteSpace(_readVersion) ? null : _readVersion.Trim());

    private string ReadPreview =>
        ReadUrl is { } url ? $"GET {url}" : $"GET {_fhirSearch.BaseUrl}/{_fhirSearch.ResourceName}/{{id}}";

    private async T.Task ReadById()
    {
        if (ReadUrl is not { } url)
        {
            _outComeSeverity = Severity.Warning;
            _outComeMessage = "Enter an id, Type/id, or a full resource URL to read.";
            return;
        }

        if (DirectoryRead.IsSearchById(url))
        {
            await RunSearch($"GET {url}", () => FhirService.SearchGet(url), ReadResourceName);
            return;
        }

        await RunRead(url);
    }

    /// <summary>A Read button on a result row: fill the READ tab with that resource and read it from the directory.</summary>
    private async T.Task ReadFromResults(string reference)
    {
        _readInput = reference;
        _readVersion = null;
        _readIncludes = [];
        _readRevIncludes = [];
        _requestTab = ReadTabIndex;
        await ReadById();
    }

    private async T.Task RunRead(string url)
    {
        // Keep the search this read replaced, so the results card can go back to it.
        if (_fhirResults.Bundle != null)
        {
            _searchSnapshot = new SearchSnapshot(_fhirResults, _lastRequest, _outComeMessage, _outComeSeverity);
        }

        _isSearching = true;
        _lastRequest = $"GET {url}";
        _fhirResults = new FhirResults();
        _outComeMessage = null;
        _outComeSeverity = Severity.Error;
        StateHasChanged();

        try
        {
            var result = await FhirService.Get(url);

            _fhirResults.CompressedSize = result.FhirCompressedSize;
            _fhirResults.DecompressedSize = result.FhirDecompressedSize;
            _fhirResults.ElapsedMs = result.FhirElapsedMs;
            _fhirResults.OutgoingRequest = result.OutgoingRequestInfo;
            _fhirResults.Response = result.ResponseInfo;
            _fhirResults.JsonIssues = result.FhirJsonIssues;
            _fhirResults.HttpStatus = result.ResponseInfo is { } response
                ? $"{response.StatusCode} {response.ReasonPhrase}".TrimEnd()
                : result.HttpStatusCode is { } status ? $"{(int)status} {status}" : null;

            if (result.UnAuthorized)
            {
                _outComeMessage = $"{HttpStatusCode.Unauthorized}. This directory needs an access token: get one on the B2B page first.";
            }
            else if (result.Result is { } resource and not OperationOutcome)
            {
                _fhirResults.ReadResource = resource;
                _fhirResults.VersionCheck = DirectoryRead.CheckVersion(result.ResponseInfo, resource);
                _fhirResults.RawFhir = await new FhirJsonSerializer(new SerializerSettings { Pretty = true })
                    .SerializeToStringAsync(resource);
            }
            else if ((result.Result as OperationOutcome ?? result.OperationOutcome) is { } outcome)
            {
                _outComeMessage = string.Concat(outcome.Issue.Select(issue =>
                    $"{issue.Severity}: {HtmlSanitizer.Sanitize(issue.Diagnostics ?? issue.Details?.Text)} ({issue.Code})<br/>"));
            }
        }
        catch (Exception ex)
        {
            _outComeMessage = HtmlSanitizer.Sanitize(ex.Message);
        }
        finally
        {
            _isSearching = false;
        }

        StateHasChanged();
    }

    private void BackToSearch()
    {
        if (_searchSnapshot is not { } snapshot)
        {
            return;
        }

        _fhirResults = snapshot.Results;
        _lastRequest = snapshot.Request;
        _outComeMessage = snapshot.OutcomeMessage;
        _outComeSeverity = snapshot.OutcomeSeverity;
        _searchSnapshot = null;
        _requestTab = 0;
    }

    private async T.Task OpenReadResource()
    {
        if (_fhirResults.ReadResource is not { } resource)
        {
            return;
        }

        var parameters = new DialogParameters<FhirResourceDialog>
        {
            { d => d.Resource, resource },
            { d => d.Resolve, ResolveReference },
            { d => d.DisplayName, r => new DirectoryBundle(new Bundle(), null).DisplayName(r) },
            { d => d.Capabilities, _capabilities },
            { d => d.Search, SearchFromDialog }
        };

        await DialogService.ShowAsync<FhirResourceDialog>(null, parameters, new DialogOptions
        {
            MaxWidth = MaxWidth.Large, FullWidth = true, CloseButton = true, CloseOnEscapeKey = true
        });
    }

    /// <summary>
    /// Runs a search the resource viewer offers, such as the plans that use a network, against this directory.
    /// </summary>
    private async T.Task<DiscoveryResult> SearchFromDialog(string query)
    {
        var url = $"{_fhirSearch.BaseUrl.Trim().TrimEnd('/')}/{query}";

        try
        {
            // The search path, not the generic GET: the GET re-encodes the query, and the CMS NPD refuses
            // organization%3Amissing where it accepts organization:missing.
            var result = await FhirService.SearchGet(url);

            if (result.Result is { } bundle)
            {
                return new DiscoveryResult(bundle, null);
            }

            var outcome = result.OperationOutcome;
            var diagnostics = outcome?.Issue.Select(i => i.Diagnostics ?? i.Details?.Text).FirstOrDefault(d => d != null);

            return new DiscoveryResult(null,
                $"The directory answered {(int?)result.HttpStatusCode}" + (diagnostics == null ? "." : $": {diagnostics}"));
        }
        catch (Exception ex)
        {
            return new DiscoveryResult(null, ex.Message);
        }
    }

    private static Color VersionCheckColor(VersionCheck check) => check.State switch
    {
        VersionCheckState.Matches => Color.Success,
        VersionCheckState.Unversioned => Color.Default,
        _ => Color.Warning
    };

    /// <summary>Follows a Bundle paging link (next, previous, first) exactly as the server gave it.</summary>
    private T.Task GoToPage(string url) => RunSearch($"GET {url}", () => FhirService.SearchGet(url));

    /// <param name="request">The request line shown above the results.</param>
    /// <param name="search">Runs the search.</param>
    /// <param name="resourceName">
    /// The type searched, when it isn't the page's Resource: the READ tab's search by _id reads whatever type was typed.
    /// </param>
    private async T.Task RunSearch(string request, Func<T.Task<FhirResultModel<Bundle>>> search, string? resourceName = null)
    {
        _searchSnapshot = null;
        _isSearching = true;
        _lastRequest = request;
        _fhirResults = new FhirResults { ResourceName = resourceName ?? _fhirSearch.ResourceName };
        _outComeMessage = null;
        _outComeSeverity = Severity.Error;
        StateHasChanged();

        try
        {
            await SearchHandler(await search());
        }
        catch (Exception ex)
        {
            _outComeMessage = HtmlSanitizer.Sanitize(ex.Message);
        }
        finally
        {
            _isSearching = false;
        }

        StateHasChanged();
        await T.Task.WhenAll(ResolveNetworkNames(), AugmentHandler());
    }

    private async T.Task SearchHandler(FhirResultModel<Bundle> result)
    {
        // What went over the wire, kept for errors as well as results.
        _fhirResults.CompressedSize = result.FhirCompressedSize;
        _fhirResults.DecompressedSize = result.FhirDecompressedSize;
        _fhirResults.ElapsedMs = result.FhirElapsedMs;
        _fhirResults.OutgoingRequest = result.OutgoingRequestInfo;
        _fhirResults.Response = result.ResponseInfo;

        if (result.HttpStatusCode != null)
        {
            _fhirResults.HttpStatus = $"{(int)result.HttpStatusCode} {result.HttpStatusCode}";
        }

        if (result.UnAuthorized)
        {
            _outComeMessage = $"{HttpStatusCode.Unauthorized}. This directory needs an access token: get one on the B2B page first.";
            return;
        }

        if (result.HttpStatusCode == HttpStatusCode.PreconditionFailed)
        {
            _outComeMessage = "PreconditionFailed";
            return;
        }

        if (result.OperationOutcome != null)
        {
            // A directory that ignores a parameter answers 200 with a warning, with or without matches. The CMS NPD
            // ignores an unsupported _include (Practitioner:*) and still returns what the rest of the search found.
            _outComeSeverity = result.OperationOutcome.Issue.All(i =>
                i.Severity is OperationOutcome.IssueSeverity.Warning or OperationOutcome.IssueSeverity.Information)
                ? Severity.Warning
                : Severity.Error;
            _outComeMessage = string.Concat(result.OperationOutcome.Issue.Select(issue =>
                $"{issue.Severity}: {HtmlSanitizer.Sanitize(issue.Diagnostics ?? issue.Details?.Text)} ({issue.Code})<br/>"));

            if (result.OperationOutcome.Issue.Any(i => i.Diagnostics?.Contains("_include", StringComparison.Ordinal) == true))
            {
                _outComeMessage += "An _include or _revinclude names a resource and a search parameter, "
                                   + "e.g. PractitionerRole:practitioner, or every reference with PractitionerRole:*.";
            }
            else if (result.OperationOutcome.Issue.Any(i => i.Diagnostics?.Contains("SearchParameter * ", StringComparison.Ordinal) == true))
            {
                _outComeMessage += "This directory doesn't accept the * wildcard in _include or _revinclude: "
                                   + "name each one, e.g. PractitionerRole:organization. The directory's "
                                   + "CapabilityStatement lists the ones it supports.";
            }

            // Show the warning above the matches rather than in place of them.
            if (result.Result is not { } partial
                || new DirectoryBundle(partial, _fhirSearch.ResourceName).Matches.Count == 0)
            {
                return;
            }
        }

        if (result.Result == null)
        {
            return;
        }

        _fhirResults.RawFhir = await new FhirJsonSerializer(new SerializerSettings { Pretty = true })
            .SerializeToStringAsync(result.Result);
        var bundle = new DirectoryBundle(result.Result, _fhirResults.ResourceName ?? _fhirSearch.ResourceName);
        _fhirResults.Bundle = bundle;

        foreach (var match in bundle.Matches)
        {
            _fhirResults.TreeViewStore.Add(match is Endpoint endpoint
                ? await EndpointNode(endpoint, bundle)
                : await ResourceNode(match, bundle));
        }
    }

    /// <summary>A matched resource with its endpoints and the related resources the search included.</summary>
    private async T.Task<TreeItemData<FhirHierarchyEntry>> ResourceNode(Resource match, DirectoryBundle bundle)
    {
        var node = new TreeItemData(match.Id, bundle.DisplayName(match), DirectoryBundle.Reference(match),
            type: ResourceType, isLoading: false, detail: NpiDetail(match));
        var children = new List<TreeItemData<FhirHierarchyEntry>>();
        var (endpoints, unresolved) = bundle.EndpointsOf(match);

        foreach (var endpoint in endpoints)
        {
            children.Add(await EndpointNode(endpoint, bundle));
        }

        foreach (var reference in unresolved)
        {
            children.Add(new TreeItemData(reference, reference, reference, type: UnresolvedType, isLoading: false));
        }

        foreach (var (relation, related) in bundle.RelatedTo(match))
        {
            children.Add(new TreeItemData(related.Id, bundle.DisplayName(related), DirectoryBundle.Reference(related),
                type: RelatedType, isLoading: false, detail: relation));
        }

        // Networks the directory left out of the Bundle: shown by reference now, named by ResolveNetworkNames.
        var networkOnly = match is PractitionerRole role && DirectoryGuide.IsNetworkOnlyRole(role);

        foreach (var (relation, reference) in bundle.NetworksNotIncluded(match))
        {
            var item = new TreeItemData(reference, reference, reference, type: RelatedType, isLoading: true, detail: relation);
            children.Add(item);

            if (networkOnly && relation == DirectoryBundle.NetworkLabel)
            {
                _fhirResults.NetworkOnlyRoles.Add((node.Value!, reference));
            }
        }

        if (children.Count > 0)
        {
            node.Children = children;
        }

        return node;
    }

    /// <summary>The most networks read by name after one search; a page of roles usually names only a few.</summary>
    private const int MaxNetworkNames = 20;

    /// <summary>
    /// Names the network rows: the CMS NPD ignores _include=PractitionerRole:network, so each network the page
    /// names is read once. A role that records only network membership is then titled with its network.
    /// </summary>
    private async T.Task ResolveNetworkNames()
    {
        var results = _fhirResults;
        var rows = Flatten(results.TreeViewStore)
            .Select(item => item.Value)
            .OfType<FhirHierarchyEntry>()
            .Where(entry => entry is { Type: RelatedType, IsLoading: true })
            .GroupBy(entry => entry.ResourceReference)
            .ToList();

        if (rows.Count == 0)
        {
            return;
        }

        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        using var throttle = new SemaphoreSlim(MaxConcurrentProbes);

        await T.Task.WhenAll(rows.Take(MaxNetworkNames).Select(async group =>
        {
            await throttle.WaitAsync();
            try
            {
                if (await ResolveReference(group.Key) is Organization { Name: { Length: > 0 } name })
                {
                    names[group.Key] = name;
                }
            }
            catch
            {
                // A network that can't be read keeps its reference as its name.
            }
            finally
            {
                throttle.Release();
            }
        }));

        if (!ReferenceEquals(results, _fhirResults))
        {
            return;
        }

        foreach (var group in rows)
        {
            foreach (var entry in group)
            {
                entry.Name = names.GetValueOrDefault(group.Key, group.Key);
                entry.IsLoading = false;
            }
        }

        foreach (var (role, network) in results.NetworkOnlyRoles)
        {
            if (names.TryGetValue(network, out var name))
            {
                role.Name = $"{role.Name} · in network {name}";
            }
        }

        StateHasChanged();
    }

    /// <summary>Opens a result in the resource viewer, which follows further references the same way.</summary>
    private async T.Task OpenResource(string reference)
    {
        var resource = await ResolveReference(reference);

        if (resource == null)
        {
            _outComeSeverity = Severity.Warning;
            _outComeMessage = $"Could not read {HtmlSanitizer.Sanitize(reference)}.";
            return;
        }

        var parameters = new DialogParameters<FhirResourceDialog>
        {
            { d => d.Resource, resource },
            { d => d.Resolve, ResolveReference },
            { d => d.DisplayName, r => _fhirResults.Bundle?.DisplayName(r) ?? new DirectoryBundle(new Bundle(), null).DisplayName(r) },
            { d => d.Capabilities, _capabilities },
            { d => d.Search, SearchFromDialog }
        };

        await DialogService.ShowAsync<FhirResourceDialog>(null, parameters, new DialogOptions
        {
            MaxWidth = MaxWidth.Large, FullWidth = true, CloseButton = true, CloseOnEscapeKey = true
        });
    }

    /// <summary>
    /// A reference from the results: taken from the search Bundle when it is there, otherwise read from the
    /// directory (relative references resolve against the Base Url).
    /// </summary>
    private async T.Task<Resource?> ResolveReference(string reference)
    {
        if (_fhirResults.Bundle?.Resolve(reference) is { } inBundle)
        {
            return inBundle;
        }

        if (reference.StartsWith('#'))
        {
            return null;
        }

        var url = Uri.TryCreate(reference, UriKind.Absolute, out _)
            ? reference
            : $"{_fhirSearch.BaseUrl.Trim().TrimEnd('/')}/{reference.TrimStart('/')}";
        var result = await FhirService.Get(url);

        return result.Result is OperationOutcome ? null : result.Result;
    }

    private static string? NpiDetail(Resource resource)
    {
        var npis = DirectoryBundle.Npis(resource).ToList();
        return npis.Count == 0 ? null : $"NPI {string.Join(", ", npis)}";
    }

    /// <summary>
    /// An Endpoint with what can be learned about its security: every http(s) address gets a UDAP node and a SMART
    /// node that <see cref="AugmentHandler"/> resolves by probing <c>{address}/.well-known/udap</c> and
    /// <c>{address}/.well-known/smart-configuration</c>. NDH STU2 removed the extensions that used to say so; the
    /// STU1 mTLS certificate is still read for directories that carry it.
    /// </summary>
    private async T.Task<TreeItemData<FhirHierarchyEntry>> EndpointNode(Endpoint endpoint, DirectoryBundle bundle)
    {
        var detail = string.Join(" · ", new[]
        {
            endpoint.ConnectionType?.Code,
            endpoint.Status is { } status && status != Endpoint.EndpointStatus.Active ? status.ToString().ToLowerInvariant() : null,
            endpoint.Name != null ? endpoint.Address : null
        }.Where(s => !string.IsNullOrEmpty(s)));

        var node = new TreeItemData(endpoint.Id, bundle.DisplayName(endpoint), DirectoryBundle.Reference(endpoint),
            link: endpoint.Address, type: EndpointType, isLoading: false, detail: detail);
        var children = new List<TreeItemData<FhirHierarchyEntry>>();

        if (IsHttpAddress(endpoint.Address))
        {
            children.Add(new TreeItemData(
                id: endpoint.Id,
                name: endpoint.Name ?? endpoint.Address,
                resourceReference: DirectoryBundle.Reference(endpoint),
                icon: Icons.Material.TwoTone.DynamicForm,
                iconColor: Color.Default,
                link: AppendUdapWellKnown(endpoint.Address),
                type: UdapType));
            children.Add(new TreeItemData(
                id: endpoint.Id,
                name: endpoint.Name ?? endpoint.Address,
                resourceReference: DirectoryBundle.Reference(endpoint),
                icon: Icons.Material.TwoTone.SmartDisplay,
                iconColor: Color.Default,
                link: endpoint.Address.EnsureTrailingSlash() + SmartWellKnown,
                type: SmartType));
        }

        await AddLegacyExtensionNodes(endpoint, children);

        if (children.Count > 0)
        {
            node.Children = children;
        }

        return node;
    }

    /// <summary>
    /// The NDH STU1 mTLS certificate extension. (STU1's base-ext-dynamicRegistration "smart" flag is no longer read:
    /// every endpoint's smart-configuration is probed.)
    /// </summary>
    private async T.Task AddLegacyExtensionNodes(Endpoint endpoint, List<TreeItemData<FhirHierarchyEntry>> children)
    {
        var typed = endpoint.ToTypedElement();
        var mTlsEndpointTypes = typed.Select(
            "extension.where($this.url = 'http://hl7.org/fhir/us/ndh/StructureDefinition/base-ext-secureExchangeArtifacts').select($this.where($this.descendants().coding.code in 'x509-mtls-certificate'))");

        foreach (var mTlsEndpointType in mTlsEndpointTypes)
        {
            var certificate = GetMtlsServerCertificate(mTlsEndpointType);
            var notifications = certificate == null ? null : await MtlsService.VerifyMtlsTrust(certificate);

            children.Add(new TreeItemData(endpoint.Id, endpoint.Name ?? endpoint.Address, DirectoryBundle.Reference(endpoint),
                Icons.Material.TwoTone.DynamicForm,
                notifications != null && notifications.Any() ? Color.Error : Color.Success,
                endpoint.Address,
                mTlsEndpointType.Select("extension.descendants().coding.code").First().Value?.ToString(),
                null,
                notifications,
                null,
                null,
                certificate,
                isLoading: false));
        }
    }

    /// <summary>
    /// Probes .well-known/udap and .well-known/smart-configuration for every UDAP and SMART node still loading, at
    /// any depth of the tree. Nodes that share an address (an endpoint shared by two organizations) are probed once.
    /// The tree re-renders as each probe finishes.
    /// </summary>
    private async T.Task AugmentHandler()
    {
        var probes = Flatten(_fhirResults.TreeViewStore)
            .Select(item => item.Value)
            .OfType<FhirHierarchyEntry>()
            .Where(entry => entry is { IsLoading: true, Type: UdapType or SmartType, Link: not null })
            .GroupBy(entry => (entry.Type, Link: entry.Link!.ToLowerInvariant()))
            .ToList();

        if (probes.Count == 0)
        {
            return;
        }

        using var throttle = new SemaphoreSlim(MaxConcurrentProbes);

        await T.Task.WhenAll(probes.Select(async group =>
        {
            await throttle.WaitAsync();
            try
            {
                var link = group.First().Link!;

                if (group.Key.Type == SmartType)
                {
                    var smart = await ProbeSmart(link);
                    foreach (var entry in group)
                    {
                        ApplySmartProbeResult(entry, smart);
                    }
                }
                else
                {
                    var udap = await ProbeUdap(link);
                    foreach (var entry in group)
                    {
                        ApplyProbeResult(entry, udap);
                    }
                }
            }
            finally
            {
                throttle.Release();
            }

            await InvokeAsync(StateHasChanged);
        }));
    }

    private async T.Task<SmartMetadata?> ProbeSmart(string link)
    {
        using var timeout = new CancellationTokenSource(ProbeTimeout);
        try
        {
            return await MetadataService.GetSmartMetadata(link, timeout.Token);
        }
        catch (Exception)
        {
            // Not found, not JSON, refused or timed out: no SMART configuration to show.
            return null;
        }
    }

    private static void ApplySmartProbeResult(FhirHierarchyEntry entry, SmartMetadata? result)
    {
        entry.IsLoading = false;

        if (!SmartProbe.Publishes(result))
        {
            entry.Type = SmartAbsentType;
            return;
        }

        entry.SmartMetadata = result;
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

    private static string AppendUdapWellKnown(string endpointResourceAddress) =>
        endpointResourceAddress.Contains(UdapConstants.Discovery.DiscoveryEndpoint)
            ? endpointResourceAddress
            : endpointResourceAddress.EnsureTrailingSlash() + UdapConstants.Discovery.DiscoveryEndpoint;

    private static string? GetMtlsServerCertificate(ITypedElement mTlsEndpointType)
    {
        try
        {
            return mTlsEndpointType.Select("extension.where(url = 'certificate').value").FirstOrDefault()?.Value?.ToString();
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
            bool isLoading = true,
            string? detail = null) : base(new FhirHierarchyEntry())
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
            Value.Detail = detail;
            Expanded = true;
        }
    }

    public record FhirHierarchyEntry
    {
        public string Id = string.Empty;
        public string Name = string.Empty;
        public string ResourceReference = string.Empty;
        public string? Type;
        public string? Link;
        public string? Detail;
        public bool IsLoading { get; set; } = true;

        public string? Icon { get; set; }
        public Color IconColor { get; set; } = Color.Warning;

        public List<string>? Untrusted { get; set; }
        public List<string>? TokenErrors { get; set; }
        public List<string>? Problems { get; set; }
        public MetadataVerificationModel? UdapMetadata { get; set; }
        public SmartMetadata? SmartMetadata { get; set; }
        public string? MtlsServerCertificate { get; set; }
    }

    private sealed class FhirResults
    {
        public string? HttpStatus { get; set; }
        public int? CompressedSize { get; set; }
        public int? DecompressedSize { get; set; }
        public long? ElapsedMs { get; set; }
        public OutgoingRequestInfo? OutgoingRequest { get; set; }
        /// <summary>The directory's status line and headers for the search or read.</summary>
        public IncomingResponseInfo? Response { get; set; }
        /// <summary>The resource a read returned; null for a search.</summary>
        public Resource? ReadResource { get; set; }
        /// <summary>The read's ETag against the resource's meta.versionId.</summary>
        public VersionCheck? VersionCheck { get; set; }
        /// <summary>The type these results are for; a search by _id from the READ tab may differ from the page's Resource.</summary>
        public string? ResourceName { get; set; }
        /// <summary>Roles that record only network membership, with their network: titled with its name once read.</summary>
        public List<(FhirHierarchyEntry Role, string Network)> NetworkOnlyRoles { get; } = [];
        /// <summary>What a strict FHIR JSON parse found wrong with the read's body.</summary>
        public List<string>? JsonIssues { get; set; }
        public string? RawFhir { get; set; }
        public DirectoryBundle? Bundle { get; set; }
        public List<TreeItemData<FhirHierarchyEntry>> TreeViewStore { get; } = [];

        public string Summary
        {
            get
            {
                if (Bundle == null)
                {
                    return string.Empty;
                }

                var count = Bundle.Matches.Count;
                var total = Bundle.Total is { } t ? $" of {t}" : string.Empty;
                var more = Bundle.NextUrl != null ? ", more on the next page" : string.Empty;
                return $"{count}{total} matches on this page{more}";
            }
        }
    }
}
