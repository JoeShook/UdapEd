using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.JSInterop;
using MudBlazor;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;
using Color = MudBlazor.Color;

namespace UdapEd.Shared.Components;

public partial class ClientCertLoader: ComponentBase, IDisposable
{
    private static ClientCertLoader? _instance;
    [Inject] private IRegisterService RegisterService { get; set; } = null!;
    [CascadingParameter] private CascadingAppState AppState { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private IJSRuntime JSRuntime { get; set; } = null!;
    private readonly PeriodicTimer _periodicTimer = new PeriodicTimer(TimeSpan.FromMinutes(5));
    private bool _checkServerSession = true;

    public Color CertLoadedColor = Color.Default;
    public Color PrePackagedCertLoadedColor = Color.Default;

    private readonly IReadOnlyList<ClientCertEntry> _prePackagedCerts = PrePackagedClientCerts.Entries;

    protected override async Task OnInitializedAsync()
    {
        _instance = this;
        var userSuppliedCertificate = AppState.UdapClientCertificateInfo?.UserSuppliedCertificate;
        var clientCertificateLoadStatus = await RegisterService.ClientCertificateLoadStatus();

        if (clientCertificateLoadStatus != null)
        {
            clientCertificateLoadStatus.UserSuppliedCertificate = userSuppliedCertificate ?? false;
        }

        await AppState.SetPropertyAsync(this, nameof(AppState.UdapClientCertificateInfo), clientCertificateLoadStatus,
            saveChanges: !SameStatus(AppState.UdapClientCertificateInfo, clientCertificateLoadStatus));

        if (clientCertificateLoadStatus is { UserSuppliedCertificate: true })
        {
            SetCertLoadedColor(clientCertificateLoadStatus.CertLoaded, ref CertLoadedColor);
        }
        else
        {
            SetCertLoadedColor(clientCertificateLoadStatus?.CertLoaded, ref PrePackagedCertLoadedColor);
        }

        await JSRuntime.InvokeVoidAsync("pageEventHandlers.registerHandlers");
        RunTimer();
    }

    [JSInvokable("ClientCertLoader_OnPageFocus")]
    public static async Task OnPageFocus()
    {
        if (_instance != null)
        {
            await _instance.OnPageFocusInstance();
        }
    }

    [JSInvokable("ClientCertLoader_OnPageBlur")]
    public static void OnPageBlur()
    {
        _instance?.OnPageBlurInstance();
    }

    private async Task OnPageFocusInstance()
    {
        var userSuppliedCertificate = AppState.UdapClientCertificateInfo?.UserSuppliedCertificate;
        var clientCertificateLoadStatus = await RegisterService.ClientCertificateLoadStatus();

        if (clientCertificateLoadStatus != null)
        {
            clientCertificateLoadStatus.UserSuppliedCertificate = userSuppliedCertificate ?? false;
        }

        await AppState.SetPropertyAsync(this, nameof(AppState.UdapClientCertificateInfo), clientCertificateLoadStatus,
            saveChanges: !SameStatus(AppState.UdapClientCertificateInfo, clientCertificateLoadStatus));

        if (clientCertificateLoadStatus is { UserSuppliedCertificate: true })
        {
            SetCertLoadedColor(clientCertificateLoadStatus.CertLoaded, ref CertLoadedColor);
        }
        else
        {
            SetCertLoadedColor(clientCertificateLoadStatus?.CertLoaded, ref PrePackagedCertLoadedColor);
        }

        _checkServerSession = true;
    }

    private void OnPageBlurInstance()
    {
        _checkServerSession = false;
    }

    private async Task LoadPrePackagedCert(ClientCertEntry cert)
    {
        var certViewModel = await RegisterService.LoadTestCertificate(cert.CertificateName);
        SetCertLoadedColor(certViewModel?.CertLoaded, ref PrePackagedCertLoadedColor, commit: false);
        await ApplyLoadedCertificate(certViewModel);
    }

    /// <summary>
    /// Records a newly loaded certificate in the app state. Every property is set without saving or re-rendering,
    /// then the state is saved to local storage and the page re-rendered once: each save serializes the whole
    /// app state, so one save per property made loading a certificate slow.
    /// </summary>
    private async Task ApplyLoadedCertificate(CertificateStatusViewModel? certViewModel)
    {
        await AppState.SetPropertyAsync(this, nameof(AppState.UdapClientCertificateInfo), certViewModel, false, false);
        if (AppState.ClientRegistrations == null)
        {
            // Nothing to re-select, so this is the single save and render.
            await AppState.SetPropertyAsync(this, nameof(AppState.ClientMode), ClientSecureMode.UDAP);
        }
        else
        {
            await AppState.SetPropertyAsync(this, nameof(AppState.ClientMode), ClientSecureMode.UDAP, false, false);
            await UpdateSelectedRegistrationForCurrentCert(); // saves and renders once
        }

        await OnCertificateLoaded.InvokeAsync();
    }

    /// <summary>
    /// True when the server reports the certificate already in app state. The status is re-read on every page that
    /// shows this loader; saving an identical copy each time re-serialized the whole app state on every navigation.
    /// </summary>
    private static bool SameStatus(CertificateStatusViewModel? a, CertificateStatusViewModel? b) =>
        a is null ? b is null :
        b is not null &&
        a.CertLoaded == b.CertLoaded &&
        a.Thumbprint == b.Thumbprint &&
        a.DistinguishedName == b.DistinguishedName &&
        a.UserSuppliedCertificate == b.UserSuppliedCertificate &&
        a.PublicKeyAlgorithm == b.PublicKeyAlgorithm &&
        a.Issuer == b.Issuer &&
        a.SubjectAltNames.SequenceEqual(b.SubjectAltNames);

    private void SetCertLoadedColor(CertLoadedEnum? isCertLoaded, ref Color certColor, bool commit = true)
    {
        CertLoadedColor = Color.Default;
        PrePackagedCertLoadedColor = Color.Default;

        switch (isCertLoaded)
        {
            case CertLoadedEnum.Negative:
                certColor = Color.Default;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), false, commit, commit);
                break;
            case CertLoadedEnum.Positive:
                certColor = Color.Success;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), true, commit, commit);
                break;
            case CertLoadedEnum.InvalidPassword:
                certColor = Color.Warning;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), false, commit, commit);
                break;
            case CertLoadedEnum.Expired:
                certColor = Color.Error;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), false, commit, commit);
                break;
            default:
                certColor = Color.Error;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), false, commit, commit);
                break;
        }

        this.StateHasChanged();
    }

    private async Task UploadFilesAsync(InputFileChangeEventArgs e)
    {
        long maxFileSize = 1024 * 10;

        var uploadStream = await new StreamContent(e.File.OpenReadStream(maxFileSize)).ReadAsStreamAsync();
        var ms = new MemoryStream();
        await uploadStream.CopyToAsync(ms);
        var certBytes = ms.ToArray();

        await RegisterService.UploadClientCertificate(Convert.ToBase64String(certBytes));

        //dialog
        var options = new DialogOptions { CloseOnEscapeKey = true };
        var dialog = await DialogService.ShowAsync<Password_Dialog>("Certificate Password", options);
        var result = await dialog.Result;
        var certViewModel = await RegisterService.ValidateCertificate(result.Data?.ToString() ?? "");
        SetCertLoadedColor(certViewModel?.CertLoaded, ref CertLoadedColor, commit: false);
        await ApplyLoadedCertificate(certViewModel);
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
                    var userSuppliedCertificate = AppState.UdapClientCertificateInfo?.UserSuppliedCertificate;
                    var clientCertificateLoadStatus = await RegisterService.ClientCertificateLoadStatus();

                    if (clientCertificateLoadStatus != null)
                    {
                        clientCertificateLoadStatus.UserSuppliedCertificate = userSuppliedCertificate ?? false;
                    }

                    await AppState.SetPropertyAsync(this, nameof(AppState.UdapClientCertificateInfo),
                        clientCertificateLoadStatus);

                    if (clientCertificateLoadStatus is { UserSuppliedCertificate: true })
                    {
                        SetCertLoadedColor(clientCertificateLoadStatus.CertLoaded, ref CertLoadedColor);
                    }
                    else
                    {
                        SetCertLoadedColor(clientCertificateLoadStatus?.CertLoaded, ref PrePackagedCertLoadedColor);
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Certificate status check failed; trying again at the next tick. {ex.Message}");
            }
        }
    }

    private async Task UpdateSelectedRegistrationForCurrentCert()
    {
        if (AppState.ClientRegistrations == null)
        {
            return;
        }

        var filtered = AppState.ClientRegistrations.FilterRegistrations(AppState);
        var firstMatch = filtered.Values.FirstOrDefault();

        AppState.ClientRegistrations.SelectedRegistration = firstMatch;
        await AppState.SetPropertyAsync(this, nameof(AppState.ClientRegistrations), AppState.ClientRegistrations);
    }

    [Parameter] public EventCallback OnCertificateLoaded { get; set; }

    public void Dispose()
    {
        _periodicTimer.Dispose();
        JSRuntime.InvokeVoidAsync("pageEventHandlers.unregisterHandlers");
    }
}
