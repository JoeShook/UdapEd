#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Duende.IdentityModel.Client;
using Microsoft.AspNetCore.Components;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Shared.Components;

public partial class CertificateViewer : ComponentBase
{
    private CancellationTokenSource _cts = new();

    [Parameter] public bool EndCertificate { get; set; }
    [Parameter ]public bool EnableAddToClaim { get; set; }
    [Parameter] public string? CertContext { get; set; }

    [CascadingParameter] public CascadingAppState? AppState { get; set; }

    /// <summary>
    /// TEFCA servers (basic-app-certification required) need the issuing intermediate in x5c; UdapEd includes it
    /// automatically for them. Other servers get it only when the user asks.
    /// </summary>
    private bool IssuerRequiredInX5c =>
        AppState?.MetadataVerificationModel?.UdapServerMetaData?.UdapCertificationsRequired
            ?.Contains("https://rce.sequoiaproject.org/udap/profiles/basic-app-certification") == true;

    private string? _includeIssuerMessage;

    /// <summary>How many certificates follow the signing certificate in the x5c header.</summary>
    private int X5cIntermediateCount
    {
        get
        {
            if (string.IsNullOrEmpty(JwtHeader))
            {
                return 0;
            }

            try
            {
                return System.Text.Json.Nodes.JsonNode.Parse(JwtHeader)?["x5c"] is System.Text.Json.Nodes.JsonArray x5c && x5c.Count > 1
                    ? x5c.Count - 1
                    : 0;
            }
            catch (System.Text.Json.JsonException)
            {
                return 0;
            }
        }
    }


    [Parameter] public string Class { get; set; }

    [Parameter] public string? Title { get; set; }

    /// <summary>
    /// The public X509 Certificate to decompose,  It is in a JWT Header part as a json string
    /// </summary>
    [Parameter] public string? JwtHeader { get; set; }

    /// <summary>
    /// The public X509 Certificate to decompose.  It is in Base64 format
    /// </summary>
    [Parameter]
    public CertificateViewModel? EncodeCertificate
    {
        get => _certificateView;
        set => _certificateView = value;
    }

    private string? _previousJwtHeader;

    [Inject] private IDiscoveryService MetadataService { get; set; } = null!;
    [Inject] private IInfrastructure Infrastructure { get; set; } = null!;
    private Dictionary<string, string> _certificateMetadata = new Dictionary<string, string>();
    private CertificateViewModel? _certificateView;
    private List<string>? _thumbPrints;
    private List<string>? _aiaPaths;

    [Parameter]
    public EventCallback<CertificateViewModel?> IntermediateResolvedEvent { get; set; }

    [Parameter]
    public EventCallback<CrlDescription?> CrlResolvedEvent { get; set; }

    [Parameter]
    public EventCallback<CrlFileCacheSettings?> CrlCachedEvent { get; set; }

    /// <summary>
    /// Fired when an intermediate certificate is added to the x5c session store.
    /// The string parameter is the base64-encoded certificate to append to the x5c array.
    /// </summary>
    [Parameter]
    public EventCallback<string?> IntermediateAddedToX5cEvent { get; set; }

    /// <summary>The intermediates were taken out of x5c; the page should rebuild or trim the header it shows.</summary>
    [Parameter]
    public EventCallback IntermediatesRemovedFromX5cEvent { get; set; }

    public List<X509CacheSettings>? StoreCache { get; set; }
    public List<CrlFileCacheSettings>? FileCache { get; set; }

    protected override async Task OnInitializedAsync()
    {
        await FindX509StoreCache();
    }

    private async Task FindX509StoreCache()
    {
        _thumbPrints = _certificateView?.TableDisplay
            .SelectMany(list => list)
            .Where(x => x.Key == "Thumbprint SHA1")
            .Select(x => x.Value)
            .ToList();

        _aiaPaths = _certificateView?.TableDisplay
            .SelectMany(list => list)
            .Where(x => x.Key.Contains("Authority Information Access"))
            .Select(x => x.Value)
            .ToList();

        if (_thumbPrints != null)
        {
            StoreCache = new List<X509CacheSettings>();
            foreach (var thumbPrint in _thumbPrints)
            {
                var cache = await Infrastructure.GetX509StoreCache(thumbPrint);
                if (cache != null)
                {
                    StoreCache.Add(cache);
                }
            }
        }

        if (_aiaPaths != null)
        {
            FileCache = new List<CrlFileCacheSettings>();
            foreach (var aiaPath in _aiaPaths)
            {
                var cache = await Infrastructure.GetCryptNetUrlCache(aiaPath);
                if (cache != null)
                {
                    FileCache.Add(cache);
                }
            }
        }
    }

    /// <summary>
    /// Method invoked when the component has received parameters from its parent in
    /// the render tree, and the incoming values have been assigned to properties.
    /// </summary>
    /// <returns>A <see cref="T:System.Threading.Tasks.Task" /> representing any asynchronous operation.</returns>
    protected override async Task OnParametersSetAsync()
    {
        if (string.IsNullOrEmpty(JwtHeader) && EncodeCertificate == null)
        {
            _certificateView = default;
            return;
        }

        if (!string.IsNullOrEmpty(JwtHeader) && !JwtHeader.Equals("Loading ..."))
        {
            if (_previousJwtHeader != null && JwtHeader != _previousJwtHeader)
            {
                _certificateView = default;
                StateHasChanged();
                await Task.Delay(200);
            }
            if (JwtHeader != _previousJwtHeader)
            {
                _shownIndex = 0;
            }

            _previousJwtHeader = JwtHeader;

            var document = JsonDocument.Parse(JwtHeader);
            var root = document.RootElement;
            var certificates = root.TryGetStringArray("x5c").ToList();
            _certificateView = await MetadataService.GetCertificateData(certificates, _cts.Token);
        }
    }

    /// <summary>Performs application-defined tasks associated with freeing, 
    /// releasing, or resetting unmanaged resources.</summary>
    public void Dispose()
    {
    }

    // Which of the header's certificates is on screen: the signing certificate unless another is picked.
    private int _shownIndex;

    private Dictionary<string, string>? Shown =>
        _certificateView is { TableDisplay.Count: > 0 } view ? view.TableDisplay[Math.Min(_shownIndex, view.TableDisplay.Count - 1)] : null;

    private void Show(int index) => _shownIndex = index;

    /// <summary>"1. Signing certificate", then each certificate after it by the name it carries.</summary>
    private string X5cLabel(int index)
    {
        if (index == 0)
        {
            return "1. Signing certificate";
        }

        var subject = _certificateView!.TableDisplay[index].GetValueOrDefault("Subject") ?? string.Empty;
        var name = subject.Split(',').Select(part => part.Trim()).FirstOrDefault(part => part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))?[3..] ?? subject;

        return $"{index + 1}. {name}";
    }

    private async Task ResolveIntermediate(string url)
    {
        var viewModel = await Infrastructure.GetX509ViewModel(url);
        await IntermediateResolvedEvent.InvokeAsync(viewModel);
    }

    private async Task AddIntermediateToX5c(string url)
    {
        var certBase64 = await Infrastructure.GetIntermediateX509(url, CertContext);
        await IntermediateAddedToX5cEvent.InvokeAsync(certBase64);
    }

    private async Task RemoveIntermediatesFromX5c()
    {
        _includeIssuerMessage = null;
        await Infrastructure.RemoveIntermediatesFromX5c(CertContext);
        await IntermediatesRemovedFromX5cEvent.InvokeAsync();
    }

    private async Task IncludeIssuerInX5c()
    {
        _includeIssuerMessage = null;
        var added = await Infrastructure.IncludeIssuerInX5c(CertContext);

        if (added.Count == 0)
        {
            _includeIssuerMessage = "No issuing intermediate was found. Load a PKCS#12 file that includes it, load the " +
                                    "intermediate as the anchor, or use \"Include in header x5c claim\" on the certificate's AIA entry.";
            return;
        }

        foreach (var certBase64 in added)
        {
            await IntermediateAddedToX5cEvent.InvokeAsync(certBase64);
        }
    }

    /// <param name="url">Where the certificate says its issuer's revocation list is.</param>
    /// <param name="serialNumber">The certificate's own serial number, so the list can say whether it is on it.</param>
    private async Task ResolveCrl(string url, string? serialNumber)
    {
        await Infrastructure.ClearCrlCache(url);
        var crl = await Infrastructure.GetCrldata(url);

        if (crl != null)
        {
            crl.CheckedSerialNumber = serialNumber;
        }

        var crlFileCache = await Infrastructure.GetCryptNetUrlCache(url);
        await CrlResolvedEvent.InvokeAsync(crl);
        await CrlCachedEvent.InvokeAsync(crlFileCache);
    }

    private async Task ClearAiaCache(string url)
    {
        await Infrastructure.ClearAiaCache(url);
    }

    private async Task ClearCrlCache(string url)
    {
        await Infrastructure.ClearCrlCache(url);
    }

    private async Task RemoveFromStore()
    {
        if (_thumbPrints != null && StoreCache != null)
        {
            foreach (var thumbPrint in _thumbPrints)
            {
                var cache = StoreCache.FirstOrDefault(c => c.Thumbprint == thumbPrint);
                if (cache != null)
                {
                    await Infrastructure.RemoveFromX509Store(cache);
                }
            }
            await FindX509StoreCache();
        }
    }

    private async Task RemoveFromFileCache()
    {
        if (_aiaPaths != null && FileCache != null)
        {
            foreach (var aiaPath in _aiaPaths)
            {
                var cache = FileCache.FirstOrDefault(c => c.UrlPath == aiaPath);
                if (cache != null)
                {
                    await Infrastructure.RemoveFromFileCache(cache);
                }
            }
            FileCache = null;
        }
    }


    public string? JwtHeaderSizeFormatted => _certificateView?.Size.ToString("N0");
}