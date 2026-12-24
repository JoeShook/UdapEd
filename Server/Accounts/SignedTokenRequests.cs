#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace UdapEd.Server.Accounts;

/// <summary>A key UdapEd can sign with: its id at the provider and its private half.</summary>
public sealed record ClientSigningKey(string KeyId, string PrivateKeyPem);

/// <summary>The provider as its discovery document describes it.</summary>
/// <param name="Issuer">The audience of an assertion.</param>
/// <param name="Endpoints">The addresses where a client proves which app it is: the token endpoint, and the pushed authorization endpoint when there is one.</param>
public sealed record ProviderEndpoints(string Issuer, IReadOnlyCollection<string> Endpoints)
{
    /// <summary>The token endpoint, when the provider names one.</summary>
    public string? TokenEndpoint { get; init; }
}

/// <summary>
/// Sits between the sign-in handler and the provider. A request to the token endpoint is signed with UdapEd's
/// own key (<c>private_key_jwt</c>) when it has one; everything else passes through untouched.
///
/// <para>
/// With no key, the request goes out exactly as the sign-in handler made it: UdapEd is a public client with
/// PKCE, as it was before it had keys. That is also how an administrator signs in to make the first key.
/// </para>
///
/// <para>
/// With keys, each is tried in turn: a new key that is waiting to be confirmed first, then the key in use,
/// and last the request as it was, unsigned. The next one is tried only when the provider answers
/// <c>invalid_client</c>, which is its way of saying "I do not accept that proof from this app". So sign-in
/// keeps working at every step of moving UdapEd from a public client to its own key, and of replacing a key,
/// whichever side is changed first. The provider decides what it accepts; trying less proof after more gives
/// nobody anything the provider would not give anyway. The accounts server does not use the code up when it
/// refuses a request this way (its own tests say so).
/// </para>
/// </summary>
public sealed class SignedTokenRequests(
    Func<CancellationToken, Task<IReadOnlyList<ClientSigningKey>>> keys,
    Func<CancellationToken, Task<ProviderEndpoints?>> provider,
    ILogger logger,
    TimeProvider? clock = null) : DelegatingHandler
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Method != HttpMethod.Post || request.Content == null || request.RequestUri == null
            || request.Content.Headers.ContentType?.MediaType != "application/x-www-form-urlencoded")
        {
            return await base.SendAsync(request, cancellationToken);
        }

        var signingKeys = await keys(cancellationToken);

        if (signingKeys.Count == 0)
        {
            return await base.SendAsync(request, cancellationToken);
        }

        var endpoints = await provider(cancellationToken);

        if (endpoints == null || !endpoints.Endpoints.Contains(request.RequestUri.AbsoluteUri, StringComparer.Ordinal))
        {
            return await base.SendAsync(request, cancellationToken);
        }

        var body = await request.Content.ReadAsStringAsync(cancellationToken);
        var form = QueryHelpers.ParseQuery(body).ToDictionary(field => field.Key, field => field.Value.ToString(), StringComparer.Ordinal);

        // A request that already proves itself some other way, or names no app, is not ours to change.
        if (!form.TryGetValue("client_id", out var clientId) || string.IsNullOrEmpty(clientId) || form.ContainsKey("client_assertion"))
        {
            return await Resend(request, body, cancellationToken);
        }

        foreach (var key in signingKeys)
        {
            string assertion;

            try
            {
                assertion = ClientAssertion.Create(clientId, endpoints.Issuer, key.KeyId, key.PrivateKeyPem, _clock.GetUtcNow());
            }
            catch (Exception exception) when (exception is System.Security.Cryptography.CryptographicException or ArgumentException or InvalidOperationException)
            {
                // What the vault gave is not a key that can sign. The reason names no key material.
                logger.LogWarning("Key {KeyId} could not sign and is not used: {Reason}", key.KeyId, exception.GetType().Name);
                continue;
            }

            // Signed and nothing else: a provider refuses a request that proves itself in two ways.
            var signed = new Dictionary<string, string>(form, StringComparer.Ordinal)
            {
                ["client_assertion_type"] = ClientAssertion.AssertionType,
                ["client_assertion"] = assertion
            };
            signed.Remove("client_secret");

            using var content = new FormUrlEncodedContent(signed);
            var response = await Resend(request, await content.ReadAsStringAsync(cancellationToken), cancellationToken);

            if (!await RefusedTheClient(response, cancellationToken))
            {
                return response;
            }

            // The key id is public. Nothing else about the key is written anywhere.
            logger.LogInformation("The provider did not accept key {KeyId} from client {ClientId}; trying the next way to sign in", key.KeyId, clientId);
            response.Dispose();
        }

        return await Resend(request, body, cancellationToken);
    }

    /// <summary>Sends a copy of the request with this body. The original's content has been read and cannot be sent again.</summary>
    private Task<HttpResponseMessage> Resend(HttpRequestMessage original, string body, CancellationToken cancellationToken)
    {
        var copy = new HttpRequestMessage(original.Method, original.RequestUri)
        {
            Version = original.Version,
            VersionPolicy = original.VersionPolicy,
            Content = new StringContent(body, System.Text.Encoding.UTF8, "application/x-www-form-urlencoded")
        };

        foreach (var header in original.Headers)
        {
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        return base.SendAsync(copy, cancellationToken);
    }

    /// <summary>Whether the answer is the OAuth error <c>invalid_client</c> (RFC 6749, 5.2).</summary>
    private static async Task<bool> RefusedTheClient(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized))
        {
            return false;
        }

        // Read into memory, so the answer can still be read by the sign-in handler when it is the last one.
        await response.Content.LoadIntoBufferAsync(cancellationToken);

        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));

            return document.RootElement.ValueKind == JsonValueKind.Object
                   && document.RootElement.TryGetProperty("error", out var error)
                   && error.ValueKind == JsonValueKind.String && error.GetString() == "invalid_client";
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
