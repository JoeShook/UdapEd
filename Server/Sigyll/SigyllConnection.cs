#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Options;
using UdapEd.Server.Admin;
using UdapEd.Server.Services.Outbound;

namespace UdapEd.Server.Sigyll;

/// <summary>
/// Where Sigyll is and who UdapEd is there. Settings, section <c>SigyllApi</c> (the section that also names the
/// key vault secret). Neither value is a secret. Without both, UdapEd never calls Sigyll.
/// </summary>
public class SigyllConnectionOptions
{
    public const string Section = "SigyllApi";

    /// <summary>Sigyll's public address, for example <c>https://sigyll.securedcontrols.net</c>.</summary>
    public string? BaseAddress { get; set; }

    /// <summary>The client id the Sigyll portal gave UdapEd when it was registered there (it starts with <c>api-</c>).</summary>
    public string? ClientId { get; set; }

    /// <summary>
    /// The <c>aud</c> of the client assertion. Sigyll wants its own issuer address, which is
    /// <see cref="BaseAddress"/> ending in a slash; that is used when this is left empty.
    /// </summary>
    public string? Audience { get; set; }

    /// <summary>
    /// How long UdapEd waits for Sigyll to make a whole set of certificates, in seconds. Every other call is given
    /// <see cref="SigyllClient.CallTimeout"/>; this one makes several keys and certificates before it answers, and
    /// giving up on it early is the one case where UdapEd cannot know what was made.
    /// </summary>
    public int RecipeRunTimeoutSeconds { get; set; } = 120;

    public bool HasAddress =>
        Uri.TryCreate(BaseAddress?.Trim(), UriKind.Absolute, out var address) && address.Scheme is "https" or "http";

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ClientId) && HasAddress;
}

/// <summary>
/// The one thing the Sigyll connection needs from UdapEd's key store: the private key in use and its key id.
/// </summary>
public interface ISigyllSigningKey
{
    /// <summary>The key in use as PEM with its <c>kid</c>, or null when no key is in use.</summary>
    Task<(string KeyId, string Pem)?> CurrentAsync(CancellationToken token = default);
}

/// <summary>The key an administrator made and confirmed on the "Sigyll API client key" page.</summary>
public sealed class StoredSigyllSigningKey(ApiClientKeyService keys) : ISigyllSigningKey
{
    public Task<(string KeyId, string Pem)?> CurrentAsync(CancellationToken token = default) =>
        keys.CurrentPrivateKeyAsync(ApiClientKeyService.Sigyll, token);
}

/// <summary>Which part of talking to Sigyll went wrong.</summary>
public static class SigyllSteps
{
    /// <summary>Before anything was sent: settings or the client key are missing.</summary>
    public const string Setup = "setup";

    /// <summary>Asking the token endpoint for an access token.</summary>
    public const string Token = "token";

    /// <summary>Calling the API with the token.</summary>
    public const string Api = "api";
}

/// <summary>
/// Sigyll refused, could not be reached, or UdapEd is not ready to ask. The message is what Sigyll said, in its
/// words, or what is missing here; it never holds an assertion, a proof, a token or a key.
/// </summary>
public sealed class SigyllException(string step, string description, int? status = null, string? error = null, TimeSpan? retryAfter = null)
    : Exception(description)
{
    /// <summary>One of <see cref="SigyllSteps"/>.</summary>
    public string Step { get; } = step;

    /// <summary>The HTTP status Sigyll answered with; null when there was no answer.</summary>
    public int? Status { get; } = status;

    /// <summary>
    /// Sigyll's error code: an OAuth error from the token endpoint (<c>invalid_client</c>,
    /// <c>invalid_dpop_proof</c>) or a problem code from the API (<c>not-granted</c>, <c>rate-limited</c>).
    /// </summary>
    public string? Error { get; } = error;

    /// <summary>How long Sigyll asked UdapEd to wait before asking again.</summary>
    public TimeSpan? RetryAfter { get; } = retryAfter;

    /// <summary>
    /// The certificates a refusal names: those a run of a recipe made the first time, when the same run is asked
    /// for again and its files are gone (<c>p12-not-retained</c>). Empty otherwise.
    /// </summary>
    public IReadOnlyList<string> SerialNumbers { get; init; } = [];
}

public static class SigyllConnection
{
    /// <summary>
    /// Registers the client. It needs UdapEd's database, where the client key is recorded, so call it only
    /// when there is one. It is switched off until it has Sigyll's address and UdapEd's client id there: an
    /// administrator saves them on the page "Sigyll API client key", or the <c>SigyllApi</c> settings give them.
    /// </summary>
    public static void AddSigyllConnection(this WebApplicationBuilder builder)
    {
        builder.Services.Configure<SigyllConnectionOptions>(builder.Configuration.GetSection(SigyllConnectionOptions.Section));
        // No time limit of the client's own: SigyllClient gives every call its limit, and they are not all the same.
        builder.Services.AddHttpClient(SigyllClient.HttpClientName, http => http.Timeout = Timeout.InfiniteTimeSpan)
            .CallsOperatorChosenAddress();
        builder.Services.AddSingleton<ISigyllSigningKey, StoredSigyllSigningKey>();
        builder.Services.AddSingleton<StoredSigyllSettings>();
        builder.Services.AddSingleton<ISigyllSettings>(services => services.GetRequiredService<StoredSigyllSettings>());
        builder.Services.AddSingleton(services => new SigyllClient(
            services.GetRequiredService<IHttpClientFactory>(),
            services.GetRequiredService<ISigyllSettings>(),
            services.GetRequiredService<ISigyllSigningKey>(),
            services.GetRequiredService<ILogger<SigyllClient>>(),
            services.GetService<TimeProvider>())
        {
            RecipeRunTimeout = services.GetRequiredService<IOptions<SigyllConnectionOptions>>().Value.RecipeRunTimeoutSeconds is var seconds and > 0
                ? TimeSpan.FromSeconds(seconds)
                : SigyllClient.CallTimeout
        });
        builder.Services.AddSingleton<ISigyllRecipes>(services => services.GetRequiredService<SigyllClient>());
    }
}
