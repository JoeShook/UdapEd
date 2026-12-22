using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.JSInterop;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;
using Color = MudBlazor.Color;

namespace UdapEd.Shared.Components;

public partial class UdapAnchorCertificate: ComponentBase, IDisposable
{
    private static UdapAnchorCertificate? _instance;
    [CascadingParameter] private CascadingAppState AppState { get; set; } = null!;
    private readonly PeriodicTimer _periodicTimer = new PeriodicTimer(TimeSpan.FromMinutes(5));
    [Inject] private IJSRuntime JSRuntime { get; set; } = null!;
    [Inject] private IDiscoveryService DiscoveryService { get; set; } = null!;
    private bool _checkServerSession = true;
    public Color AnchorLoadedColor;
    public Color PrePackagedAnchorLoadedColor;

    private readonly IReadOnlyList<AnchorEntry> _prePackagedAnchors = PrePackagedAnchors.Entries;

    protected override async Task OnInitializedAsync()
    {
        _instance = this;
        var userSuppliedCertificate = AppState.UdapAnchorCertificateInfo?.UserSuppliedCertificate;

        var anchorCertificateLoadStatus = await DiscoveryService.AnchorCertificateLoadStatus();

        if (anchorCertificateLoadStatus != null)
        {
            anchorCertificateLoadStatus.UserSuppliedCertificate = userSuppliedCertificate ?? false;

            // Read after the call: the saved app state is usually restored from local storage by now.
            KeepPrePackagedName(AppState.UdapAnchorCertificateInfo, anchorCertificateLoadStatus);
        }

        await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), anchorCertificateLoadStatus);

        if (anchorCertificateLoadStatus is { UserSuppliedCertificate: true })
        {
            SetCertLoadedColor(anchorCertificateLoadStatus.CertLoaded, ref AnchorLoadedColor);
        }
        else
        {
            SetCertLoadedColor(anchorCertificateLoadStatus?.CertLoaded, ref PrePackagedAnchorLoadedColor);
        }

        await JSRuntime.InvokeVoidAsync("pageEventHandlers.registerHandlers");
        RunTimer();
    }

    private string? _shownThumbprint;

    /// <summary>
    /// Another component can load an anchor (the Discovery page's community scenarios do); when the anchor in the
    /// app state changes, the buttons follow it.
    /// </summary>
    protected override void OnParametersSet()
    {
        var info = AppState.UdapAnchorCertificateInfo;
        if (info == null || info.Thumbprint == _shownThumbprint)
        {
            return;
        }

        _shownThumbprint = info.Thumbprint;
        if (info.UserSuppliedCertificate)
        {
            SetCertLoadedColor(info.CertLoaded, ref AnchorLoadedColor);
        }
        else
        {
            SetCertLoadedColor(info.CertLoaded, ref PrePackagedAnchorLoadedColor);
        }
    }

    [JSInvokable("OnPageFocus")]
    public static async Task OnPageFocus()
    {
        if (_instance != null)
        {
            await _instance.OnPageFocusInstance();
        }
    }

    [JSInvokable("OnPageBlur")]
    public static void OnPageBlur()
    {
        _instance?.OnPageBlurInstance();
    }

    private async Task OnPageFocusInstance()
    {
        var anchorCertificateLoadStatus = await DiscoveryService.AnchorCertificateLoadStatus();
        KeepPrePackagedName(AppState.UdapAnchorCertificateInfo, anchorCertificateLoadStatus);
        await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), anchorCertificateLoadStatus);

        if (anchorCertificateLoadStatus is { UserSuppliedCertificate: true })
        {
            SetCertLoadedColor(anchorCertificateLoadStatus.CertLoaded, ref AnchorLoadedColor);
        }
        else
        {
            SetCertLoadedColor(anchorCertificateLoadStatus?.CertLoaded, ref PrePackagedAnchorLoadedColor);
        }

        _checkServerSession = true;
    }

    private void OnPageBlurInstance()
    {
        _checkServerSession = false;
    }

    private async Task LoadPrePackagedAnchor(AnchorEntry anchor)
    {
        var certViewModel = await DiscoveryService.LoadAnchor(anchor.Url);
        if (certViewModel != null)
        {
            certViewModel.PrePackagedName = anchor.Name;
        }

        SetCertLoadedColor(certViewModel?.CertLoaded, ref PrePackagedAnchorLoadedColor);
        await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), certViewModel);
    }

    private async Task RemoveAnchor()
    {
        var certViewModel = await DiscoveryService.RemoveAnchorCertificate();
        _shownThumbprint = certViewModel?.Thumbprint;
        await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), certViewModel);

        // The buttons show what they show when the page opens with no anchor.
        SetCertLoadedColor(certViewModel?.CertLoaded, ref PrePackagedAnchorLoadedColor);
    }

    /// <summary>
    /// The server reports only the certificate, so the pre-packaged name survives a status refresh while the anchor
    /// is unchanged.
    /// </summary>
    private static void KeepPrePackagedName(CertificateStatusViewModel? previous, CertificateStatusViewModel? current)
    {
        if (current != null && previous?.PrePackagedName != null &&
            !string.IsNullOrEmpty(current.Thumbprint) &&
            string.Equals(previous.Thumbprint, current.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            current.PrePackagedName = previous.PrePackagedName;
        }
    }

    private void SetCertLoadedColor(CertLoadedEnum? isCertLoaded, ref Color anchorColor)
    {
        AnchorLoadedColor = Color.Default;
        PrePackagedAnchorLoadedColor = Color.Default;

        switch (isCertLoaded)
        {
            case CertLoadedEnum.Negative:
                anchorColor = Color.Error;
                AppState.SetProperty(this, nameof(AppState.AnchorLoaded), false);
                break;
            case CertLoadedEnum.Positive:
                anchorColor = Color.Success;
                AppState.SetProperty(this, nameof(AppState.AnchorLoaded), true);
                break;
            case CertLoadedEnum.InvalidPassword:
                anchorColor = Color.Warning;
                AppState.SetProperty(this, nameof(AppState.AnchorLoaded), false);
                break;
            default:
                anchorColor = Color.Error;
                AppState.SetProperty(this, nameof(AppState.AnchorLoaded), false);
                break;
        }

        this.StateHasChanged();
    }

    private async void RunTimer()
    {
        while (await _periodicTimer.WaitForNextTickAsync())
        {
            // A check that fails, such as a request that times out after the computer slept,
            // must not escape: an exception out of an async void method stops the whole app.
            try
            {
                if (_checkServerSession)
                {
                    var certViewModel = await DiscoveryService.AnchorCertificateLoadStatus();
                    await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), certViewModel);

                    if (certViewModel is { UserSuppliedCertificate: true })
                    {
                        SetCertLoadedColor(certViewModel.CertLoaded, ref AnchorLoadedColor);
                    }
                    else
                    {
                        SetCertLoadedColor(certViewModel?.CertLoaded, ref PrePackagedAnchorLoadedColor);
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Certificate status check failed; trying again at the next tick. {ex.Message}");
            }
        }
    }

    private async Task UploadFilesAsync(InputFileChangeEventArgs e)
    {
        long maxFileSize = 1024 * 10;

        var uploadStream = await new StreamContent(e.File.OpenReadStream(maxFileSize)).ReadAsStreamAsync();
        var ms = new MemoryStream();
        await uploadStream.CopyToAsync(ms);
        var certBytes = ms.ToArray();

        var certViewModel = await DiscoveryService.UploadAnchorCertificate(Convert.ToBase64String(certBytes));
        await AppState.SetPropertyAsync(this, nameof(AppState.UdapAnchorCertificateInfo), certViewModel);
        SetCertLoadedColor(certViewModel?.CertLoaded, ref AnchorLoadedColor);
    }

    public void Dispose()
    {
        _periodicTimer.Dispose();
        JSRuntime.InvokeVoidAsync("pageEventHandlers.unregisterHandlers");
    }
}
