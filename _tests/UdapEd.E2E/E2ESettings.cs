#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

// One test at a time: each test opens UdapEd in a fresh browser, and several first loads at once (each fetches
// well over 100 _framework files) overrun the single Cloud Run instance, which answers the overflow with 429.
[assembly: Xunit.CollectionBehavior(DisableTestParallelization = true)]

namespace UdapEd.E2E;

/// <summary>
/// End-to-end settings, read from environment variables so the same tests run against a local or deployed UdapEd.
/// </summary>
public static class E2ESettings
{
    /// <summary>The deployed UdapEd.</summary>
    public const string DeployedUdapEdUrl = "https://fhirlabs-udaped-v46zp6zteq-uw.a.run.app";

    /// <summary>
    /// UdapEd under test, e.g. https://udaped.dev.localhost:7041 or the deployed UdapEd.
    /// The tests are skipped when it is not set.
    /// </summary>
    public static string? UdapEdUrl => Environment.GetEnvironmentVariable("UDAPED_URL")?.TrimEnd('/');

    /// <summary>FHIR server whose UDAP metadata starts every flow.</summary>
    public static string FhirBaseUrl => Get("UDAPED_FHIR_BASE_URL", "https://fhirlabs.net/fhir/r4");

    /// <summary>
    /// UDAP community to discover. The E2E certificate is issued by the SureFhirLabs CA, which anchors
    /// udap://fhirlabs.net/; fhirlabs.net's default community is a different one (udap://stage.healthtogo.me/).
    /// </summary>
    public static string Community => Get("UDAPED_COMMUNITY", "udap://fhirlabs.net/");

    /// <summary>UdapEd's pre-packaged trust anchor for the community: the SureFhirLabs CA anchors udap://fhirlabs.net/.</summary>
    public static string Anchor => Get("UDAPED_ANCHOR", "FhirLabs Test CA");

    /// <summary>Subject alt name the client_credentials registration uses.</summary>
    public static string ClientCredentialsSan => Get("UDAPED_CC_SAN", "https://fhirlabs.net/udaped-e2e/client-credentials");

    /// <summary>Subject alt name the authorization_code registration uses.</summary>
    public static string AuthorizationCodeSan => Get("UDAPED_CODE_SAN", "https://fhirlabs.net/udaped-e2e/authorization-code");

    /// <summary>Subject alt name the Tiered OAuth registration uses.</summary>
    public static string TieredOAuthSan => Get("UDAPED_TIERED_SAN", "https://fhirlabs.net/udaped-e2e/tiered-oauth");

    /// <summary>OpenID Connect IdP the Tiered OAuth test names in its authorize request.</summary>
    public static string TieredIdP => Get("UDAPED_TIERED_IDP", "https://kappi.securedcontrols.net");

    /// <summary>
    /// The data holder's authorization server trusts the identity provider UdapEd signs in at, and signs the user
    /// in from the identity token in a pushed authorization request. UDAPED_DATA_HOLDER_SIGNS_IN=0 for a server that
    /// does not: the test that requires it then has nothing to check.
    /// </summary>
    public static bool DataHolderSignsInFromIdentityToken => Environment.GetEnvironmentVariable("UDAPED_DATA_HOLDER_SIGNS_IN") != "0";

    /// <summary>
    /// The test account to sign in with at the identity provider, by the name on its button (UDAPED_IDP_ACCOUNT).
    /// Unset: the first one.
    /// </summary>
    public static string? IdentityProviderAccount => Environment.GetEnvironmentVariable("UDAPED_IDP_ACCOUNT");

    /// <summary>
    /// A test account at the identity provider whose assurance level the data holder does not accept
    /// (UDAPED_IDP_REFUSED_ACCOUNT, for example Bob). Unset: the test that expects the refusal has nothing to check.
    /// </summary>
    public static string? RefusedIdentityProviderAccount => Environment.GetEnvironmentVariable("UDAPED_IDP_REFUSED_ACCOUNT");

    /// <summary>The E2E client certificate's SANs, one per flow, so no flow overwrites another's registration.</summary>
    public static IReadOnlyList<string> CertificateSans => [ClientCredentialsSan, AuthorizationCodeSan, TieredOAuthSan];

    /// <summary>
    /// The E2E client certificate (PKCS#12). Kept outside the repository; issued on first use.
    /// </summary>
    public static string CertificatePath => Get("UDAPED_E2E_CERT",
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UdapEd.E2E", "udaped-e2e-client.p12"));

    /// <summary>Password of UdapEd-issued FhirLabs certificates.</summary>
    public static string CertificatePassword => Get("UDAPED_E2E_CERT_PASSWORD", "udap-test");

    /// <summary>
    /// UdapEd that issues the E2E certificate. Issuing needs the SureFhirLabs CA in GCP, which the deployed UdapEd can read.
    /// </summary>
    public static string CertificateIssuerUrl => Get("UDAPED_CERT_ISSUER_URL", DeployedUdapEdUrl).TrimEnd('/');

    /// <summary>
    /// Where the accounts server's emails can be read: the Mailpit inbox it sends to (UDAPED_MAILPIT_URL, locally
    /// http://localhost:8025). Null when there is none: the test that follows the links in those emails is skipped.
    /// </summary>
    public static IAccountMailbox? AccountMailbox =>
        Optional("UDAPED_MAILPIT_URL") is { } mailpit ? new MailpitMailbox(mailpit.TrimEnd('/')) : null;

    /// <summary>
    /// An account at the accounts server that is not an administrator of UdapEd and has no second step
    /// (UDAPED_ACCOUNT_EMAIL, UDAPED_ACCOUNT_PASSWORD). Unset: the test that signs in with it is skipped.
    /// </summary>
    public static string? AccountEmail => Optional("UDAPED_ACCOUNT_EMAIL");

    /// <summary>The password of <see cref="AccountEmail"/>.</summary>
    public static string? AccountPassword => Optional("UDAPED_ACCOUNT_PASSWORD");

    /// <summary>
    /// The account to sign in with at <see cref="CertificateIssuerUrl"/> when it hands certificates only to people
    /// who are signed in (UDAPED_CERT_ISSUER_EMAIL, UDAPED_CERT_ISSUER_PASSWORD). Unset: <see cref="AccountEmail"/>.
    /// </summary>
    public static string? CertificateIssuerEmail => Optional("UDAPED_CERT_ISSUER_EMAIL") ?? AccountEmail;

    /// <summary>The password of <see cref="CertificateIssuerEmail"/>.</summary>
    public static string? CertificateIssuerPassword => Optional("UDAPED_CERT_ISSUER_PASSWORD") ?? AccountPassword;

    /// <summary>
    /// Ask the UdapEd under test for a certificate of the signed-in person's own (UDAPED_E2E_ORDER_CERTIFICATE=true).
    /// That issues a real certificate at whatever certificate service that UdapEd is connected to, so it is never
    /// done unless asked for.
    /// </summary>
    public static bool OrderCertificate => IsTrue("UDAPED_E2E_ORDER_CERTIFICATE");

    /// <summary>
    /// The kind of certificate to ask for, by the text the page shows for it, or a part of that text
    /// (UDAPED_E2E_CERTIFICATE_KIND). Unset: the first kind offered.
    /// </summary>
    public static string? CertificateKind => Optional("UDAPED_E2E_CERTIFICATE_KIND");

    /// <summary>
    /// The authority the issued certificate's chain must end at, by its subject or a part of it
    /// (UDAPED_E2E_CERTIFICATE_ROOT). Unset: the top of the chain is written out and not checked.
    /// </summary>
    public static string? CertificateRoot => Optional("UDAPED_E2E_CERTIFICATE_ROOT");

    /// <summary>
    /// Register a client with the person's own certificate and get an access token with it
    /// (UDAPED_E2E_CERTIFICATE_REGISTER=true). The authorization server of <see cref="FhirBaseUrl"/> must trust the
    /// authority that issued the certificate, in <see cref="Community"/>.
    /// </summary>
    public static bool RegisterWithOwnCertificate => IsTrue("UDAPED_E2E_CERTIFICATE_REGISTER");

    /// <summary>
    /// A request header that names the signed-in person, as <c>Name: value</c> (UDAPED_E2E_SIGN_IN_HEADER), for a
    /// UdapEd started by its own test host, which takes the person from that header instead of an accounts server.
    /// Set, the tests send it to the UdapEd under test and do not fill in a sign-in form there.
    /// </summary>
    public static KeyValuePair<string, string>? SignInHeader =>
        Optional("UDAPED_E2E_SIGN_IN_HEADER")?.Split(':', 2, StringSplitOptions.TrimEntries) is [{ Length: > 0 } name, { Length: > 0 } value]
            ? new KeyValuePair<string, string>(name, value)
            : null;

    /// <summary>
    /// Use only data-testid hooks, never the visible-label fallbacks (UDAPED_STRICT_HOOKS=1). Proves a UdapEd build
    /// carries every hook the tests use.
    /// </summary>
    public static bool StrictHooks => Environment.GetEnvironmentVariable("UDAPED_STRICT_HOOKS") == "1";

    /// <summary>Show the browser instead of running headless (UDAPED_HEADED=1).</summary>
    public static bool Headed => Environment.GetEnvironmentVariable("UDAPED_HEADED") == "1";

    /// <summary>Zoom of the headed browser window (UDAPED_ZOOM, e.g. 0.67 for 67%).</summary>
    public static double Zoom =>
        double.TryParse(Environment.GetEnvironmentVariable("UDAPED_ZOOM"), System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out var zoom) && zoom > 0 ? zoom : 0.67;

    /// <summary>Milliseconds to pause between browser actions when watching a run.</summary>
    public static float SlowMo => float.TryParse(Environment.GetEnvironmentVariable("UDAPED_SLOWMO"), out var ms) ? ms : 0;

    private static bool IsTrue(string name) =>
        string.Equals(Environment.GetEnvironmentVariable(name), "true", StringComparison.OrdinalIgnoreCase);

    private static string? Optional(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;

    private static string Get(string name, string defaultValue) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : defaultValue;
}

/// <summary>
/// A test that drives UdapEd against live servers. Skipped unless UDAPED_URL is set.
/// </summary>
public sealed class E2EFactAttribute : FactAttribute
{
    public E2EFactAttribute()
    {
        if (E2ESettings.UdapEdUrl == null)
        {
            Skip = "Set UDAPED_URL to the UdapEd under test to run end-to-end tests.";
        }
    }
}
