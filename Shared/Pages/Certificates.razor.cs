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

    /// <summary>Null until the server has said who is signed in.</summary>
    private AccountInfo? _account;

    /// <summary>
    /// Where UdapEd signs people in, certificates are for people who are signed in: the cards and every page
    /// under them. Where it does not (the desktop app, a server without the settings) nothing is asked.
    /// </summary>
    private bool NeedsSignIn => _account is { SignInAvailable: true, SignedIn: false };

    protected override async Task OnInitializedAsync()
    {
        _account = await Accounts.GetAccountAsync();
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
        string Key, string Profile, string Title, string Summary, string Community, string[] Algorithms, bool Available = true);

    private static readonly CertificateKind[] Kinds =
    [
        new("ssraa", "SSRAA", "FhirLabs community",
            "Build your own client certificates for the standard test community: one RSA and one ECDSA, with the subject alternative names you choose.",
            "udap://fhirlabs.net/", ["RSA", "ECDSA"]),
        new("tefca", "TEFCA mock", "Mock TEFCA community",
            "Build a server certificate for your FHIR endpoint, or a client certificate that carries every exchange purpose code.",
            "tefca://test-community", ["RSA"]),
        new("ready-made", "SSRAA", "Ready-made test certificates",
            "Download fixed client certificates for success and failure cases: expired, revoked, untrusted, mismatched names.",
            "udap://fhirlabs.net/", ["RSA", "ECDSA"]),
        new("ssraa-pqc", "SSRAA · post-quantum", "FhirLabs post-quantum community",
            "Client certificates signed with ML-DSA under a post-quantum certificate authority.",
            "udap://pqc.fhirlabs", ["ML-DSA-87"], Available: false),
        new("tefca-pqc", "TEFCA mock · post-quantum", "Mock TEFCA post-quantum community",
            "The mock TEFCA server and client certificates, signed with ML-DSA under a post-quantum certificate authority.",
            "Community name to come", ["ML-DSA-87"], Available: false)
    ];

    private const string MineKey = "mine";

    /// <summary>A person's own certificates, kept for their account: a card of its own, for people who are signed in.</summary>
    private static readonly CertificateKind Mine = new(MineKey, "Your account", "My certificates",
        "Client certificates of your own, issued for your account: one at a time, or a set with one that works and others made to fail in a known way.",
        string.Empty, []);

    private static readonly CertificateKind[] KindsWithMine = [Mine, .. Kinds];

    /// <summary>The cards this person sees: their own certificates first when they are signed in.</summary>
    private CertificateKind[] Cards => _account is { SignedIn: true } ? KindsWithMine : Kinds;

    private CertificateKind? Selected => Cards.FirstOrDefault(k => string.Equals(k.Key, Kind, StringComparison.OrdinalIgnoreCase));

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
