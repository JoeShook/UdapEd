#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace UdapEd.Server.Accounts;

/// <summary>
/// The signed statement UdapEd sends to the provider's token endpoint to prove which app it is
/// (<c>private_key_jwt</c>, RFC 7523 and OpenID Connect Core 9). No secret is shared with the provider: it
/// holds only the public half of the key.
/// </summary>
public static class ClientAssertion
{
    /// <summary>The value of <c>client_assertion_type</c> that goes with it.</summary>
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>
    /// The <c>typ</c> header. The accounts server (OpenIddict 7) refuses an assertion without it; it comes
    /// from the update to RFC 7523 (draft-ietf-oauth-rfc7523bis).
    /// </summary>
    public const string Type = "client-authentication+jwt";

    public const string Algorithm = "ES384";

    /// <summary>Long enough for the request to arrive and for clocks that disagree a little; short, because nothing stops it being used again until it runs out.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Makes an assertion.
    /// </summary>
    /// <param name="clientId">UdapEd's client id at the provider. It is both <c>iss</c> and <c>sub</c>.</param>
    /// <param name="issuer">
    /// The provider's issuer, exactly as its discovery document gives it. It is the one audience: the
    /// accounts server refuses the token endpoint's address here.
    /// </param>
    /// <param name="keyId">The key's id as registered at the provider (its RFC 7638 thumbprint).</param>
    /// <param name="privateKeyPem">The P-384 private key, PKCS#8 in PEM form. It is used and let go; nothing here keeps or logs it.</param>
    public static string Create(string clientId, string issuer, string keyId, string privateKeyPem, DateTimeOffset now)
    {
        var header = new Dictionary<string, object>
        {
            ["alg"] = Algorithm,
            ["kid"] = keyId,
            ["typ"] = Type
        };

        var payload = new Dictionary<string, object>
        {
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["aud"] = issuer,
            // A new one each time. The accounts server does not look at it; other providers refuse a repeat.
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.Add(Lifetime).ToUnixTimeSeconds()
        };

        var signed = $"{Encode(header)}.{Encode(payload)}";

        using var key = ECDsa.Create();
        key.ImportFromPem(privateKeyPem);

        if (key.KeySize != 384)
        {
            throw new InvalidOperationException("The key for signing in to the accounts server is not a P-384 key.");
        }

        // The JWS form of an ECDSA signature: r and s side by side, 48 bytes each.
        var signature = key.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return $"{signed}.{WebEncoders.Base64UrlEncode(signature)}";
    }

    private static string Encode(Dictionary<string, object> value) => WebEncoders.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(value));
}
