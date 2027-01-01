#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;
using UdapEd.Shared.Services.x509;

namespace UdapEd.Shared.Pages;

public partial class Certificates
{
    [Inject] IInfrastructure Infrastructure { get; set; } = null!;
    [Inject] IFileSaveService FileSaveService { get; set; } = null!;
    [Inject] MudBlazor.ISnackbar Snackbar { get; set; } = null!;
    [Inject] IAccountService Accounts { get; set; } = null!;
    [Inject] NavigationManager Nav { get; set; } = null!;
    [Inject] ServerActivity Activity { get; set; } = null!;
    [Inject] IMyCertificateService MyCertificates { get; set; } = null!;

    /// <summary>Null until the server has said who is signed in.</summary>
    private AccountInfo? _account;

    /// <summary>
    /// Where UdapEd signs people in, certificates are for people who are signed in: the cards and every page
    /// under them. Where it does not (the desktop app, a server without the settings) nothing is asked.
    /// </summary>
    private bool NeedsSignIn => _account is { SignInAvailable: true, SignedIn: false };

    /// <summary>How the page is laid out for a signed-in person on this UdapEd.</summary>
    private CertificateCards _layout = new();

    protected override async Task OnInitializedAsync()
    {
        var account = await Accounts.GetAccountAsync();

        if (account.SignedIn)
        {
            _layout = await MyCertificates.GetCardsAsync();
        }

        // Last: the cards are drawn once it is known which of them there are.
        _account = account;
    }

    // Full page loads: these addresses are the server's. Signing in comes back to the page that was asked for.
    private void SignIn() => Nav.LeaveTo(Activity, $"account/sign-in?returnUrl={ThisPage}", "Opening sign-in.");

    private void CreateAccount() => Nav.LeaveTo(Activity, $"account/sign-up?returnUrl={ThisPage}", "Opening account sign-up.");

    /// <summary>This page's address within UdapEd, to come back to.</summary>
    private string ThisPage => Uri.EscapeDataString("/" + Nav.ToBaseRelativePath(Nav.Uri));

    /// <summary>Which kind of certificate is open; none shows the cards.</summary>
    [Parameter] public string? Kind { get; set; }

    /// <summary>One card on the page: a kind of test certificate this tool hands out, or will.</summary>
    private sealed record CertificateKind(
        string Key, string Profile, string Title, string Summary, string Community, string[] Algorithms, bool Available = true,
        string? Anchor = null)
    {
        /// <summary>The anchor's file name, as the link to it reads.</summary>
        public string? AnchorName => Anchor?[(Anchor.LastIndexOf('/') + 1)..];
    }

    private static readonly CertificateKind[] Kinds =
    [
        new("ssraa", "SSRAA", "SSRAA: FhirLabs community",
            "Client certificates of your own for the standard test community, with the subject alternative names you choose.",
            "udap://fhirlabs.net/", ["RSA", "ECDSA"]),
        new("tefca", "TEFCA mock", "TEFCA: Mock TEFCA community",
            "Build a server certificate for your FHIR endpoint, or a client certificate that carries every exchange purpose code.",
            "tefca://test-community", ["RSA"]),
        new("ready-made", "SSRAA", "SSRAA: FhirLabs test suite",
            "Client certificates for success and failure cases: expired, revoked, mismatched names.",
            "udap://fhirlabs.net/", ["RSA", "ECDSA"]),
        new("ssraa-pqc", "SSRAA · post-quantum", "FhirLabs post-quantum community",
            "Client certificates signed with ML-DSA under a post-quantum certificate authority.",
            "udap://pqc.fhirlabs", ["ML-DSA-87"], Available: false,
            Anchor: "https://storage.googleapis.com/crl.fhircerts.net/certs/SureFhir-PQC-CA.cer"),
        new("tefca-pqc", "TEFCA mock · post-quantum", "Mock TEFCA post-quantum community",
            "The mock TEFCA server and client certificates, signed with ML-DSA under a post-quantum certificate authority.",
            "Community name to come", ["ML-DSA-87"], Available: false)
    ];

    /// <summary>Whether the card hands out certificates here: by a generator of its own, or by ordering them from the certificate service.</summary>
    private bool Offered(CertificateKind kind) => kind.Available || _layout.TrustDomainsOf(kind.Key).Count > 0;

    private const string MineKey = "mine";
    private const string ReadyMadeKey = "ready-made";
    private const string PortalKey = "own-access";

    /// <summary>A person's own certificates, kept for their account: a card of its own, for people who are signed in.</summary>
    private static readonly CertificateKind Mine = new(MineKey, "Your account", "My certificates",
        "Every client certificate issued for your account: your ready-made test certificates and any others. Use, download, renew, revoke or delete them here.",
        string.Empty, []);

    /// <summary>Where to ask for access of one's own to the certificate service. Shown only where this UdapEd names that place.</summary>
    private static readonly CertificateKind Portal = new(PortalKey, "Your own tooling", "Order through the Sigyll API",
        "For your own client or test automation: ask for access to the certificate service UdapEd itself orders from, and order certificates under names of your own.",
        string.Empty, []);

    private CertificateKind[]? _cards;

    /// <summary>
    /// The cards this person sees. Signed in, their own certificates come first; the ready-made card is left
    /// out where the ready-made certificates are among their own; and the pointer to the certificate service
    /// comes last where this UdapEd names it.
    /// </summary>
    private CertificateKind[] Cards => _cards ??= _account is not { SignedIn: true }
        ? Kinds
        :
        [
            Mine,
            .. Kinds.Where(kind => !_layout.ReadyMade || kind.Key != ReadyMadeKey),
            .. _layout.PortalAddress == null ? Array.Empty<CertificateKind>() : [Portal]
        ];

    /// <summary>The card that is open. An old link to the ready-made card opens the person's own certificates, where those now are.</summary>
    private CertificateKind? Selected => Cards.FirstOrDefault(k => string.Equals(k.Key, Kind, StringComparison.OrdinalIgnoreCase))
        ?? (_layout.ReadyMade && string.Equals(Kind, ReadyMadeKey, StringComparison.OrdinalIgnoreCase) ? Cards.FirstOrDefault(k => k == Mine) : null);

    /// <summary>The certificate service's trust domains the open card orders from; none where it orders nothing there.</summary>
    private IReadOnlyCollection<string>? OrdersFrom => Selected == null ? null : _layout.TrustDomainsOf(Selected.Key);

    private string subjectAltName = "";
    private List<string> SubjectAltNames { get; set; } = new List<string>();

    private void AddSubjectAltName()
    {
        if (!SubjectAltNames.Contains(subjectAltName) && SubjectAltNames.Count < 10)
        {
            if (Uri.TryCreate(subjectAltName, UriKind.Absolute, out var uri))
            {
                SubjectAltNames.Add(uri.AbsoluteUri);
                subjectAltName = "";
                StateHasChanged();
            }
        }
    }

    private void RemoveSubjectAltName(string item)
    {
        SubjectAltNames.Remove(item);
        StateHasChanged();
    }

    private int _validityDays = CertificateValidity.DefaultDays;
    private int _tefcaValidityDays = CertificateValidity.DefaultDays;

    private async Task BuildMyTestCertificatePackage()
    {
        byte[] zipFile = await Infrastructure.BuildMyTestCertificatePackage(SubjectAltNames, _validityDays);
        if (NothingBuilt(zipFile))
        {
            return;
        }

        // Delegate saving to a platform-specific service
        await FileSaveService.SaveAsync("UdapEdCertificatePack.zip", zipFile, "application/zip");
    }

    // TEFCA certificate generation
    private string _tefcaCertType = "client";
    private string _tefcaServerSan = "";
    private List<string> TefcaServerSans { get; set; } = new();
    private string _tefcaSanPrefix = "urn:oid:2.999";

    // XP codes from the Exchange Purposes SOP (via the SDK, so the list can't drift),
    // plus one invalid entry for negative testing
    private static readonly List<string> TefcaXpCodes =
        Udap.Tefca.Model.TefcaConstants.ExchangePurposeCodes.All
            .Append("INVALID")
            .ToList();

    private List<string> TefcaClientSans => TefcaXpCodes
        .Select(xp => $"{_tefcaSanPrefix}#{xp}")
        .ToList();

    private void AddTefcaServerSan()
    {
        if (!TefcaServerSans.Contains(_tefcaServerSan) && TefcaServerSans.Count < 10)
        {
            if (Uri.TryCreate(_tefcaServerSan, UriKind.Absolute, out var uri))
            {
                TefcaServerSans.Add(uri.AbsoluteUri);
                _tefcaServerSan = "";
                StateHasChanged();
            }
        }
    }

    private void RemoveTefcaServerSan(string item)
    {
        TefcaServerSans.Remove(item);
        StateHasChanged();
    }

    private bool TefcaCanGenerate => _tefcaCertType == "client"
        ? Uri.TryCreate($"{_tefcaSanPrefix}#T-TREAT", UriKind.Absolute, out _)
        : TefcaServerSans.Any();

    private async Task BuildTefcaTestCertificatePackage()
    {
        var sans = _tefcaCertType == "client"
            ? TefcaClientSans
            : TefcaServerSans;

        byte[] zipFile = await Infrastructure.BuildTefcaTestCertificatePackage(sans, _tefcaValidityDays);
        if (NothingBuilt(zipFile))
        {
            return;
        }
        var filename = _tefcaCertType == "client"
            ? "TefcaMockClientCertificatePack.zip"
            : "TefcaMockServerCertificatePack.zip";
        await FileSaveService.SaveAsync(filename, zipFile, "application/zip");
    }

    /// <summary>The server answers a failed build with nothing; say so, and do not save an empty file.</summary>
    private bool NothingBuilt(byte[] zipFile)
    {
        if (zipFile.Length > 0)
        {
            return false;
        }

        Snackbar.Add("The certificates could not be built. Nothing was downloaded.", MudBlazor.Severity.Error);
        return true;
    }
}
