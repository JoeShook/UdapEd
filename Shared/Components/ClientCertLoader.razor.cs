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

    private readonly IReadOnlyList<ClientCertEntry> _prePackagedCerts = PrePackagedClientCerts.Entries;

    /// <summary>The signed-in person's own certificates: the good ones first, then the expired and revoked. Empty for a visitor.</summary>
    private List<MyCertificate> _myCertificates = [];

    /// <summary>True once it is known what the person has, a visitor included: until then nothing is said about having none.</summary>
    private bool _myCertificatesRead;

    /// <summary>True when someone is signed in: only then can an uploaded certificate be kept.</summary>
    private bool _signedIn;

    /// <summary>The same certificates as the list shows them: by trust domain, the person's own orders apart from each set.</summary>
    private List<Community> _communities = [];

    /// <summary>The one of the person's own that the list names: the one in use, or the one being loaded. Never one that is neither.</summary>
    private MyCertificate? _myCertificate;

    /// <summary>True while the session's certificate is one of the person's own.</summary>
    private bool _myCertificateActive;

    /// <summary>True from a choice in the list until the server has loaded it or refused.</summary>
    private bool _loadingMine;

    /// <summary>Marks the list while it names the certificate in use: one a server should refuse is not shown as good.</summary>
    private string? LoadedClass => !_myCertificateActive || _myCertificate == null
        ? null
        : _myCertificate.Failing ? "udaped-cert-loaded-failing" : "udaped-cert-loaded";

    /// <summary>
    /// Where the certificate in use came from, when the list does not already say so. The server reports one of
    /// the person's own like a packaged one, not a file they uploaded, so their own is told apart here.
    /// </summary>
    private string? Source => _myCertificateActive
        ? null
        : AppState.UdapClientCertificateInfo is { UserSuppliedCertificate: true } ? "From an uploaded file" : "Pre-packaged";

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

        SetLoaded(clientCertificateLoadStatus?.CertLoaded);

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

            _signedIn = true;

            // Certificates asked for on their own come first, then each set's together. The sort keeps the
            // server's order, newest first, within each kind.
            var mine = await MyCertificates.ListAsync();
            _communities = Communities(mine);
            _myCertificates = [.. _communities.SelectMany(community => community.All)];
            AppState.RevokedOwnCertificates = mine
                .Where(certificate => certificate.State == MyCertificate.Revoked && certificate.Thumbprint.Length > 0)
                .GroupBy(certificate => certificate.Thumbprint, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(same => same.Key, same => same.First().RevokedAt, StringComparer.OrdinalIgnoreCase);
            // The list names only the certificate in use: a choice loads at once, so a name there means loaded.
            _myCertificate = _myCertificates.FirstOrDefault(certificate => certificate.Active);
            _myCertificateActive = _myCertificate != null;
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
    private sealed record Community(string TrustDomain, List<MyCertificate> Own, List<MyCertificate> Uploaded, List<Suite> Suites)
    {
        /// <summary>The heading. An uploaded certificate from an issuer none of the person's others share has no trust domain.</summary>
        public string Title => TrustDomain.Length > 0 ? TrustDomain : NoTrustDomain;

        public IEnumerable<MyCertificate> All => Own.Concat(Uploaded).Concat(Suites.SelectMany(suite => suite.Working.Concat(suite.Failing)));
    }

    private const string NoTrustDomain = "Other";

    /// <summary>A set made from a recipe: the certificates meant to work, and the ones made to be refused.</summary>
    private sealed record Suite(Guid Id, string Title, List<MyCertificate> Working, List<MyCertificate> Failing)
    {
        public string Summary => Failing.Count == 0 ? $"{Working.Count} meant to work" : $"{Working.Count} meant to work · {Failing.Count} made to fail";
    }

    /// <summary>
    /// Certificates by trust domain, in the order the server first names each, those without one last; within
    /// one, the person's own orders by <see cref="Rank"/>, then their uploads, then each set. A set is called by its recipe, with the person's name for
    /// the set added only when two sets of a trust domain share a recipe.
    /// </summary>
    private static List<Community> Communities(IReadOnlyList<MyCertificate> mine) =>
    [
        .. mine.GroupBy(certificate => certificate.TrustDomain).OrderBy(domain => domain.Key.Length == 0).Select(domain =>
        {
            var sets = domain.Where(certificate => certificate.SetId != null).GroupBy(certificate => certificate.SetId!.Value).ToList();
            var shared = sets.GroupBy(set => RecipeOf(set.First())).Where(same => same.Count() > 1).Select(same => same.Key).ToHashSet();

            return new Community(
                domain.Key,
                [.. domain.Where(certificate => certificate.SetId == null && !certificate.Uploaded).OrderBy(Rank)],
                [.. domain.Where(certificate => certificate.SetId == null && certificate.Uploaded).OrderBy(Rank)],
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

    /// <summary>
    /// Under the closed dropdown: that the chosen certificate is the one in use, where it is from and what it is,
    /// since no heading shows there.
    /// </summary>
    private string? Picked(MyCertificate? certificate) => certificate == null
        ? null
        : $"{(_loadingMine ? "Loading" : "Loaded")} · {(certificate.TrustDomain.Length > 0 ? certificate.TrustDomain : NoTrustDomain)} · {Kind(certificate)} · {KeyAndDates(certificate)}";

    private static string Kind(MyCertificate certificate) =>
        certificate.SetId != null ? RecipeOf(certificate) : certificate.Uploaded ? "uploaded by you" : "ordered by you";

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

    /// <summary>
    /// Loads the certificate chosen in the list as the session's. The list names the choice while it loads; one
    /// the server refuses gives way to what the list named before, so the list never names what is not in use.
    /// </summary>
    private async Task PickMyCertificate(MyCertificate? picked)
    {
        if (picked == null || _loadingMine || (_myCertificateActive && picked.Id == _myCertificate?.Id))
        {
            return;
        }

        var before = _myCertificate;
        _myCertificate = picked;
        _loadingMine = true;
        StateHasChanged();

        CertificateStatusViewModel certViewModel;

        try
        {
            certViewModel = await MyCertificates.UseAsync(picked.Id);
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException)
        {
            _myCertificate = before;
            Snackbar.Add(ex.Message, Severity.Error);
            return;
        }
        finally
        {
            _loadingMine = false;
        }

        _myCertificateActive = true;
        SetLoaded(certViewModel.CertLoaded, commit: false);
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

        SetLoaded(clientCertificateLoadStatus?.CertLoaded);

        _checkServerSession = true;
    }

    private void OnPageBlurInstance()
    {
        _checkServerSession = false;
    }

    private async Task LoadPrePackagedCert(ClientCertEntry cert)
    {
        var certViewModel = await RegisterService.LoadTestCertificate(cert.CertificateName);
        NoLongerMine();
        SetLoaded(certViewModel?.CertLoaded, commit: false);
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

    /// <summary>The session's certificate is no longer one of the person's own, so the list names none.</summary>
    private void NoLongerMine()
    {
        _myCertificateActive = false;
        _myCertificate = null;
    }

    /// <summary>
    /// Tells the app whether a certificate is loaded. An expired one counts: registering with it is how a server
    /// is seen to refuse it.
    /// </summary>
    private void SetLoaded(CertLoadedEnum? status, bool commit = true)
    {
        AppState.SetProperty(this, nameof(AppState.CertificateLoaded),
            status is CertLoadedEnum.Positive or CertLoadedEnum.Expired, commit, commit);
        StateHasChanged();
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
        // Only someone signed in has anywhere to keep it.
        var keep = _signedIn ? new KeepChoice() : null;
        var dialog = await DialogService.ShowAsync<Password_Dialog>(
            "Certificate Password", new DialogParameters<Password_Dialog> { { asked => asked.Keep, keep } }, options);
        var result = await dialog.Result;
        var password = result?.Data?.ToString() ?? "";
        var certViewModel = await RegisterService.ValidateCertificate(password);
        // A wrong password leaves the session's certificate as it was.
        if (certViewModel?.CertLoaded == CertLoadedEnum.InvalidPassword)
        {
            Snackbar.Add("That password did not open the file.", Severity.Warning);
        }
        else
        {
            NoLongerMine();
        }

        SetLoaded(certViewModel?.CertLoaded, commit: false);
        await ApplyLoadedCertificate(certViewModel);

        if (keep is { Keep: true } && result is { Canceled: false } && certViewModel?.CertLoaded is CertLoadedEnum.Positive or CertLoadedEnum.Expired)
        {
            await KeepUploaded(password);
        }
    }

    /// <summary>
    /// Keeps the file just loaded among the person's own; the list then names it as the one in use. When it
    /// cannot be kept it stays loaded for the session, and the person is told why it was not kept.
    /// </summary>
    private async Task KeepUploaded(string password)
    {
        try
        {
            await MyCertificates.KeepUploadedAsync(password);
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or NotSupportedException)
        {
            Snackbar.Add($"The certificate is loaded for this session and was not kept. {ex.Message}", Severity.Warning);
            return;
        }

        await LoadMyCertificates();
        Snackbar.Add("Kept in My certificates.", Severity.Success);
        StateHasChanged();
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

                    SetLoaded(clientCertificateLoadStatus?.CertLoaded);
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
