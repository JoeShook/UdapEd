#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model.Discovery;

/// <summary>What a discovery query against a community should end in.</summary>
public enum DiscoveryOutcome
{
    /// <summary>The signed metadata validates against the loaded anchor.</summary>
    Trusted,

    /// <summary>The server's certificate does not chain to the loaded anchor, or the chain is expired or revoked.</summary>
    Untrusted,

    /// <summary>The certificate may be fine, but the signed metadata JWT fails validation (for example iss).</summary>
    TokenError
}

/// <summary>
/// One community a server publishes, and what querying it teaches: the anchor it needs and the outcome to expect.
/// </summary>
/// <param name="Community">
/// The community URI sent as the <c>community</c> query parameter; empty for the server's default community.
/// </param>
/// <param name="Title">A few words, e.g. "Expired certificate".</param>
/// <param name="Description">What the server does for this community.</param>
/// <param name="Expected">The outcome a correct client reports; null when it isn't known.</param>
/// <param name="Anchor">
/// The <see cref="PrePackagedAnchors"/> entry name to load first; null when the anchor is not pre-packaged.
/// </param>
/// <param name="AnchorHint">Shown when <paramref name="Anchor"/> is null, e.g. which local CA to upload.</param>
public sealed record CommunityScenario(
    string Community,
    string Title,
    string Description,
    DiscoveryOutcome? Expected = null,
    string? Anchor = null,
    string? AnchorHint = null)
{
    public AnchorEntry? AnchorEntry =>
        Anchor == null ? null : PrePackagedAnchors.Entries.FirstOrDefault(a => a.Name == Anchor);

    /// <summary>The server's default community: the query sends no community parameter.</summary>
    public bool IsDefault => Community.Length == 0;
}

/// <summary>
/// A server whose communities are known, matched by its exact FHIR base URL (ignoring case and a trailing slash).
/// </summary>
public sealed record CommunityScenarioHost(string Name, string BaseUrl, IReadOnlyList<CommunityScenario> Scenarios)
{
    public bool Matches(string? baseUrl) =>
        baseUrl != null &&
        string.Equals(baseUrl.Trim().TrimEnd('/'), BaseUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// The test communities UdapEd knows about, for the servers it has notes on. Such a server can publish communities
/// that are not listed here (its <c>.well-known/udap/communities</c> list); <see cref="For"/> merges those in
/// without a description. Other servers get no list.
/// </summary>
public static class CommunityScenarios
{
    private const string FhirLabsCa = "FhirLabs Test CA";
    private const string EmrDirectCa = "EMR Direct Test CA";
    private const string FhirLabsPqcCa = "FhirLabs PQC CA";

    public static readonly IReadOnlyList<CommunityScenarioHost> Hosts = new List<CommunityScenarioHost>
    {
        new("FhirLabs", "https://fhirlabs.net/fhir/r4", new List<CommunityScenario>
        {
            new("", "Default community",
                "No community parameter. FhirLabs answers with its default community, signed under EMR Direct as in the UDAP.org test environment.",
                DiscoveryOutcome.Trusted, EmrDirectCa),
            new("udap://fhirlabs.net/", "FhirLabs community",
                "The everyday community: metadata signed by a valid certificate issued under the FhirLabs Test CA.",
                DiscoveryOutcome.Trusted, FhirLabsCa),
            new("udap://stage.healthtogo.me/", "EMR Direct community",
                "Metadata signed by a certificate EMR Direct issued, as in the UDAP.org test environment.",
                DiscoveryOutcome.Trusted, EmrDirectCa),
            new("udap://ECDSA/", "ECDSA signing",
                "Metadata signed with an ECDSA key instead of RSA; the server advertises ES256 and ES384.",
                DiscoveryOutcome.Trusted, FhirLabsCa),
            new("urn:oid:2.16.840.1.113883.3.7204.1.5", "TEFCA RCE",
                "The TEFCA community, identified by OID, with a certificate under the DirectTrust validation root.",
                DiscoveryOutcome.Trusted, "TEFCA RCE Val CA"),
            new("tefca://test-community", "TEFCA mock",
                "A mock TEFCA community for testing without RCE-issued certificates.",
                DiscoveryOutcome.Trusted, "TEFCA Mock CA"),
            new("udap://pqc.fhirlabs", "Post-quantum (ML-DSA)",
                "Metadata signed with an ML-DSA key, under a certificate authority whose whole chain is ML-DSA. This is ahead of the implementation guide, which asks for RS256.",
                DiscoveryOutcome.Trusted, FhirLabsPqcCa),
            new("udap://expired.fhirlabs.net/", "Expired certificate",
                "The signing certificate's validity period has ended. A client must refuse the metadata.",
                DiscoveryOutcome.Untrusted, FhirLabsCa),
            new("udap://revoked.fhirlabs.net/", "Revoked certificate",
                "The signing certificate is listed on the intermediate CA's CRL. A client must check revocation and refuse it.",
                DiscoveryOutcome.Untrusted, FhirLabsCa),
            new("udap://untrusted.fhirlabs.net/", "Untrusted issuer",
                "The signing certificate comes from a CA outside the FhirLabs trust community, so it does not chain to the anchor.",
                DiscoveryOutcome.Untrusted, FhirLabsCa),
            new("udap://Iss.Mismatch.To.SubjAltName/", "iss not in the certificate",
                "The certificate is trusted, but the JWT iss is not one of its subject alternative names.",
                DiscoveryOutcome.TokenError, FhirLabsCa),
            new("udap://Iss.Mismatch.To.BaseUrl/", "iss is not the base URL",
                "The certificate is trusted, but the JWT iss differs from the FHIR base URL the client queried.",
                DiscoveryOutcome.TokenError, FhirLabsCa),
        }),

        new("MEDITECH interop", "https://dev-mtx-interop.meditech.com/v2/uscore/STU6", new List<CommunityScenario>
        {
            new("urn:oid:4.5.6", "MEDITECH test community",
                "MEDITECH's interoperability test community, with a certificate issued under the FhirLabs Test CA.",
                DiscoveryOutcome.Trusted, FhirLabsCa),
        }),
    };

    public static CommunityScenarioHost? HostFor(string? baseUrl) => Hosts.FirstOrDefault(h => h.Matches(baseUrl));

    /// <summary>
    /// The scenarios to offer for <paramref name="baseUrl"/>: the catalog's, in catalog order, then any community the
    /// server publishes that the catalog does not describe. Empty for a server not in the catalog.
    /// </summary>
    public static List<CommunityScenario> For(string? baseUrl, IEnumerable<string>? serverCommunities = null)
    {
        var host = HostFor(baseUrl);
        if (host == null)
        {
            return new List<CommunityScenario>();
        }

        var scenarios = host.Scenarios.ToList();

        foreach (var community in serverCommunities ?? Enumerable.Empty<string>())
        {
            if (!string.IsNullOrWhiteSpace(community) &&
                scenarios.All(s => !string.Equals(s.Community, community, StringComparison.Ordinal)))
            {
                scenarios.Add(new CommunityScenario(community, community, "Published by the server; UdapEd has no notes on it."));
            }
        }

        return scenarios;
    }

    /// <summary>
    /// The scenario for a queried community, if UdapEd knows it. An empty community is the default community; null
    /// means nothing was queried.
    /// </summary>
    public static CommunityScenario? Find(string? baseUrl, string? community) =>
        community == null
            ? null
            : HostFor(baseUrl)?.Scenarios.FirstOrDefault(s => string.Equals(s.Community, community, StringComparison.Ordinal));

    /// <summary>
    /// The scenarios that go with a loaded pre-packaged anchor: those that name it, and those that name no anchor
    /// (UdapEd doesn't know which they need). With no pre-packaged anchor loaded, all of them.
    /// </summary>
    public static List<CommunityScenario> ForAnchor(IEnumerable<CommunityScenario> scenarios, string? anchorName) =>
        scenarios.Where(s => anchorName == null || s.Anchor == null || s.Anchor == anchorName).ToList();

    /// <summary>
    /// What a discovery result amounts to. Null when it can't be judged: no metadata came back, or no anchor was
    /// loaded (the metadata was fetched without validation).
    /// </summary>
    public static DiscoveryOutcome? Outcome(MetadataVerificationModel? model, bool anchorLoaded)
    {
        if (model?.UdapServerMetaData == null || !anchorLoaded)
        {
            return null;
        }

        if (model.TokenErrors.Count > 0)
        {
            return DiscoveryOutcome.TokenError;
        }

        return model.Untrusted.Count > 0 ? DiscoveryOutcome.Untrusted : DiscoveryOutcome.Trusted;
    }

    /// <summary>
    /// Where a udap-dotnet server lists its communities (a JSON array of strings). Not part of the UDAP specs, so
    /// other servers usually answer 404. Null for anything but an absolute http(s) URL.
    /// </summary>
    public static string? CommunitiesUrl(string? baseUrl) =>
        Uri.TryCreate(baseUrl?.Trim(), UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? uri.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/.well-known/udap/communities"
            : null;

    /// <summary>The community list from <see cref="CommunitiesUrl"/>; empty when the body isn't a JSON string array.</summary>
    public static List<string> ParseCommunities(string? json)
    {
        try
        {
            return string.IsNullOrWhiteSpace(json)
                ? new List<string>()
                : System.Text.Json.JsonSerializer.Deserialize<List<string>>(json)?
                      .Where(c => !string.IsNullOrWhiteSpace(c)).ToList() ?? new List<string>();
        }
        catch (System.Text.Json.JsonException)
        {
            return new List<string>();
        }
    }

    public static string Describe(DiscoveryOutcome outcome) => outcome switch
    {
        DiscoveryOutcome.Trusted => "trusted",
        DiscoveryOutcome.Untrusted => "untrusted",
        DiscoveryOutcome.TokenError => "token error",
        _ => outcome.ToString()
    };
}
