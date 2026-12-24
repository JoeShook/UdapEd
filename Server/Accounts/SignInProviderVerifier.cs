#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text.Json;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Accounts;

/// <summary>
/// Finds out whether the sign-in provider answers, and whether it accepts the keys UdapEd may sign with,
/// without signing anyone in.
///
/// <para>
/// For each key it sends the provider's token endpoint a signed request to redeem a code that never
/// existed. A provider judges who is asking before what is asked: when it knows the key it answers
/// <c>invalid_grant</c> (no such code), and when it does not it answers <c>invalid_client</c>. The
/// accounts server's own tests hold it to that. Any other answer is reported as it came, as neither.
/// </para>
/// </summary>
public sealed class SignInProviderVerifier(
    string address,
    string clientId,
    Func<CancellationToken, Task<IReadOnlyList<ClientSigningKey>>> keys,
    Func<CancellationToken, Task<ProviderEndpoints?>> provider,
    IHttpClientFactory clients,
    TimeProvider? clock = null)
{
    /// <summary>The name of the <see cref="HttpClient"/> the provider is asked with.</summary>
    public const string HttpClientName = nameof(SignInProviderVerifier);

    /// <summary>How long the provider is given for each answer.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    /// <summary>A code no provider ever gave out, and the PKCE verifier sent with it. Neither is a secret.</summary>
    private const string NoSuchCode = "udaped-verify-no-such-code";
    private const string Verifier = "udaped-verify-udaped-verify-udaped-verify-udaped";

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    /// <param name="redirectUri">This UdapEd's sign-in return address, as registered at the provider.</param>
    public async Task<SignInProviderCheck> VerifyAsync(string redirectUri, CancellationToken token = default)
    {
        var check = new SignInProviderCheck { Address = address };
        ProviderEndpoints? endpoints;

        try
        {
            using var patience = Bounded(token);
            endpoints = await provider(patience.Token);
        }
        catch (Exception exception) when (NotOurs(exception, token))
        {
            check.Problem = $"It did not describe itself at {address}: {exception.Message}";
            return check;
        }

        if (endpoints?.TokenEndpoint == null)
        {
            check.Problem = $"What {address} returned names no issuer or no token endpoint.";
            return check;
        }

        check.Answers = true;
        check.Issuer = endpoints.Issuer;

        foreach (var key in await keys(token))
        {
            check.Keys.Add(await AskAsync(endpoints, key, redirectUri, token));
        }

        return check;
    }

    private async Task<SignInProviderKeyCheck> AskAsync(ProviderEndpoints endpoints, ClientSigningKey key, string redirectUri, CancellationToken token)
    {
        var result = new SignInProviderKeyCheck { KeyId = key.KeyId };
        string assertion;

        try
        {
            assertion = ClientAssertion.Create(clientId, endpoints.Issuer, key.KeyId, key.PrivateKeyPem, _clock.GetUtcNow());
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException or InvalidOperationException)
        {
            // The reason names no key material.
            result.Detail = $"UdapEd could not sign with this key ({exception.GetType().Name}). Nothing was sent to the provider.";
            return result;
        }

        try
        {
            using var patience = Bounded(token);
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = NoSuchCode,
                ["code_verifier"] = Verifier,
                ["redirect_uri"] = redirectUri,
                ["client_id"] = clientId,
                ["client_assertion_type"] = ClientAssertion.AssertionType,
                ["client_assertion"] = assertion
            });
            using var response = await clients.CreateClient(HttpClientName).PostAsync(endpoints.TokenEndpoint, content, patience.Token);
            var (error, description) = await ErrorOf(response, patience.Token);

            switch (error)
            {
                case "invalid_grant":
                    result.Accepted = true;
                    break;
                case "invalid_client":
                    result.Accepted = false;
                    result.Detail = Said(response, error, description);
                    break;
                default:
                    result.Detail = Said(response, error, description);
                    break;
            }
        }
        catch (Exception exception) when (NotOurs(exception, token))
        {
            result.Detail = $"The provider's token endpoint did not answer: {exception.Message}";
        }

        return result;
    }

    private static CancellationTokenSource Bounded(CancellationToken token)
    {
        var patience = CancellationTokenSource.CreateLinkedTokenSource(token);
        patience.CancelAfter(Patience);
        return patience;
    }

    /// <summary>Something the other end did, or did not do in time; not the caller giving up.</summary>
    private static bool NotOurs(Exception exception, CancellationToken token) =>
        exception is HttpRequestException or IOException or InvalidOperationException
        || (exception is OperationCanceledException && !token.IsCancellationRequested);

    /// <summary>The OAuth error in the answer (RFC 6749, 5.2), when it has one.</summary>
    private static async Task<(string? Error, string? Description)> ErrorOf(HttpResponseMessage response, CancellationToken token)
    {
        try
        {
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(token));

            return body.RootElement.ValueKind == JsonValueKind.Object
                ? (Text(body.RootElement, "error"), Text(body.RootElement, "error_description"))
                : (null, null);
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private static string? Text(JsonElement body, string name) =>
        body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string Said(HttpResponseMessage response, string? error, string? description) =>
        error == null
            ? $"The provider answered {(int)response.StatusCode} with nothing that tells whether it knows the key."
            : string.IsNullOrWhiteSpace(description) ? $"The provider answered {error}." : $"The provider answered {error}: {description}";
}
