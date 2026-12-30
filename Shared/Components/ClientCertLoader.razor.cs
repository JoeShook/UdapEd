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
    [Inject] private IAccountService Accounts { get; set; } = null!;
    [Inject] private IMyCertificateService MyCertificates { get; set; } = null!;
    [Inject] private ISnackbar Snackbar { get; set; } = null!;
    private readonly PeriodicTimer _periodicTimer = new PeriodicTimer(TimeSpan.FromMinutes(5));
    private bool _checkServerSession = true;

    public Color CertLoadedColor = Color.Default;
    public Color PrePackagedCertLoadedColor = Color.Default;

    private readonly IReadOnlyList<ClientCertEntry> _prePackagedCerts = PrePackagedClientCerts.Entries;

    /// <summary>The signed-in person's own certificates: the good ones first, then the expired and revoked. Empty for a visitor.</summary>
    private List<MyCertificate> _myCertificates = [];

    /// <summary>True once it is known what the person has, a visitor included: until then nothing is said about having none.</summary>
    private bool _myCertificatesRead;

    /// <summary>The same certificates as the list shows them: by trust domain, the person's own orders apart from each set.</summary>
    private List<Community> _communities = [];
    private MyCertificate? _myCertificate;

    /// <summary>True while the session's certificate is one of the person's own.</summary>
    private bool _myCertificateActive;

    // The server reports one of the person's own certificates like a packaged one: not a file they uploaded.
    // So the colour worked out for the packaged menu belongs on whichever of the two the certificate came from.
    private Color MyCertificateColor => _myCertificateActive ? PrePackagedCertLoadedColor : Color.Default;

    private Color PrePackagedColor => _myCertificateActive ? Color.Default : PrePackagedCertLoadedColor;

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

        await LoadMyCertificates();
        _myCertificatesRead = true;

        await JSRuntime.InvokeVoidAsync("pageEventHandlers.registerHandlers");
        RunTimer();
    }

    /// <summary>Asks for the person's own certificates, only when someone is signed in. A failure leaves the loader as it always was.</summary>
    private async Task LoadMyCertificates()
    {
        try
        {
            if (!(await Accounts.GetAccountAsync()).SignedIn)
            {
                return;
            }

            // Certificates asked for on their own come first, then each set's together. The sort keeps the
            // server's order, newest first, within each kind.
            var mine = await MyCertificates.ListAsync();
            _communities = Communities(mine);
            _myCertificates = [.. _communities.SelectMany(community => community.All)];
            AppState.RevokedOwnCertificates = mine
                .Where(certificate => certificate.State == MyCertificate.Revoked && certificate.Thumbprint.Length > 0)
                .GroupBy(certificate => certificate.Thumbprint, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(same => same.Key, same => same.First().RevokedAt, StringComparer.OrdinalIgnoreCase);
            // Nothing that fails is chosen for the person: the one in use, else the newest good one, else none.
            _myCertificate = _myCertificates.FirstOrDefault(certificate => certificate.Active)
                             ?? _myCertificates.FirstOrDefault(certificate => !certificate.Failing);
            _myCertificateActive = _myCertificate is { Active: true };
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Could not read the account's certificates: {ex.Message}");
        }
    }

    private static int Rank(MyCertificate certificate) => certificate.State switch
    {
        MyCertificate.Issued when certificate.ExpectedToWork => 0,
        // Good but for what was made wrong with it on purpose.
        MyCertificate.Issued => 1,
        MyCertificate.Expired => 2,
        _ => 3
    };

    /// <summary>A trust domain's certificates: the ones the person ordered, then each set made from a recipe.</summary>
    private sealed record Community(string TrustDomain, List<MyCertificate> Own, List<Suite> Suites)
    {
        public IEnumerable<MyCertificate> All => Own.Concat(Suites.SelectMany(suite => suite.Working.Concat(suite.Failing)));
    }

    /// <summary>A set made from a recipe: the certificates meant to work, and the ones made to be refused.</summary>
    private sealed record Suite(Guid Id, string Title, List<MyCertificate> Working, List<MyCertificate> Failing)
    {
        public string Summary => Failing.Count == 0 ? $"{Working.Count} meant to work" : $"{Working.Count} meant to work · {Failing.Count} made to fail";
    }

    /// <summary>
    /// Certificates by trust domain, in the order the server first names each; within one, the person's own
    /// orders by <see cref="Rank"/>, then each set. A set is called by its recipe, with the person's name for
    /// the set added only when two sets of a trust domain share a recipe.
    /// </summary>
    private static List<Community> Communities(IReadOnlyList<MyCertificate> mine) =>
    [
        .. mine.GroupBy(certificate => certificate.TrustDomain).Select(domain =>
        {
            var sets = domain.Where(certificate => certificate.SetId != null).GroupBy(certificate => certificate.SetId!.Value).ToList();
            var shared = sets.GroupBy(set => RecipeOf(set.First())).Where(same => same.Count() > 1).Select(same => same.Key).ToHashSet();

            return new Community(
                domain.Key,
                [.. domain.Where(certificate => certificate.SetId == null).OrderBy(Rank)],
                [.. sets.Select(set => new Suite(
                    set.Key,
                    shared.Contains(RecipeOf(set.First())) ? $"{RecipeOf(set.First())} · {set.First().SetName}" : RecipeOf(set.First()),
                    // One meant to work stays with the others when it expires or is revoked; its chip says so.
                    [.. set.Where(certificate => certificate.ExpectedToWork).OrderBy(Rank)],
                    [.. set.Where(certificate => !certificate.ExpectedToWork).OrderBy(Rank)]))]);
        })
    ];

    private static string RecipeOf(MyCertificate certificate) =>
        certificate.SetRecipe is { Length: > 0 } recipe ? recipe : certificate.SetName ?? string.Empty;

    /// <summary>How a certificate a server should refuse fails, in a word or two; null for one that works.</summary>
    private static string? FailureLabel(MyCertificate certificate) => certificate switch
    {
        { State: MyCertificate.Expired } => "Expired",
        { State: MyCertificate.Revoked } => "Revoked",
        { ExpectedToWork: true } => null,
        { FaultCode: MyCertificate.UntrustedFault } => "Untrusted issuer",
        { FaultCode: "wrongName" } => "Wrong name",
        _ => "Made to fail"
    };

    private static string KeyAndDates(MyCertificate certificate) =>
        $"{certificate.KeyAlgorithm} · {(certificate.NotAfter < DateTimeOffset.UtcNow ? "ended" : "until")} {certificate.NotAfter.ToLocalTime():d}";

    /// <summary>The first name a certificate carries, and how many more it has.</summary>
    private static string NamesText(MyCertificate certificate) => certificate.SubjectAltNames.Count > 1
        ? $"{certificate.SubjectAltName}  +{certificate.SubjectAltNames.Count - 1} {(certificate.SubjectAltNames.Count == 2 ? "name" : "names")}"
        : certificate.SubjectAltName;

    /// <summary>Under the closed dropdown: where the chosen certificate is from and what it is, since no heading shows there.</summary>
    private static string? Picked(MyCertificate? certificate) => certificate == null
        ? null
        : $"{certificate.TrustDomain} · {(certificate.SetId == null ? "ordered by you" : RecipeOf(certificate))} · {KeyAndDates(certificate)}";

    /// <summary>
    /// What the closed dropdown puts before the name of a certificate a server should refuse. It comes first
    /// because a long name is cut off at the end.
    /// </summary>
    private static string Failing(MyCertificate certificate) => certificate.State switch
    {
        MyCertificate.Expired => "Expired: ",
        MyCertificate.Revoked => "Revoked: ",
        _ when !certificate.ExpectedToWork => "Made to fail: ",
        _ => string.Empty
    };

    private async Task UseMyCertificate()
    {
        if (_myCertificate == null)
        {
            return;
        }

        CertificateStatusViewModel certViewModel;

        try
        {
            certViewModel = await MyCertificates.UseAsync(_myCertificate.Id);
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException)
        {
            Snackbar.Add(ex.Message, Severity.Error);
            return;
        }

        _myCertificateActive = true;
        SetCertLoadedColor(certViewModel.CertLoaded, ref PrePackagedCertLoadedColor, commit: false);
        await ApplyLoadedCertificate(certViewModel);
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
        _myCertificateActive = false;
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
        a.SigningAlgorithm == b.SigningAlgorithm &&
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
                // Shown as wrong, and still loaded: registering with it is how a server is seen to refuse it.
                certColor = Color.Error;
                AppState.SetProperty(this, nameof(AppState.CertificateLoaded), true, commit, commit);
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
        // A wrong password leaves the session's certificate as it was.
        _myCertificateActive = _myCertificateActive && certViewModel?.CertLoaded == CertLoadedEnum.InvalidPassword;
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
