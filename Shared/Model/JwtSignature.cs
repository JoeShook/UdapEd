#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using UdapEd.Shared.Model.Discovery;

namespace UdapEd.Shared.Model;

/// <summary>Whether a JWT's signature was checked against its signing key, and how it went.</summary>
public enum SignatureCheck
{
    NotChecked,
    Verified,
    Failed
}

/// <summary>A signature check result and what to say about it.</summary>
public sealed record SignatureStatus(SignatureCheck Check, string Message);

/// <summary>
/// What can be read from a compact JWS's signature without the key: the algorithm, the length, and whether the
/// length fits the algorithm. JWS ECDSA signatures are the raw R‖S pair (RFC 7518 §3.4); a DER-encoded signature is
/// a common interop mistake and has a recognizable length and first byte.
/// </summary>
public sealed record JwtSignature(string? Algorithm, string Signature, int Length, string Summary, string? Warning)
{
    /// <summary>Reads the signature of a compact JWS; null when the input isn't one.</summary>
    public static JwtSignature? Read(string? compactJwt)
    {
        var parts = compactJwt?.Trim().Split('.');
        if (parts is not { Length: 3 })
        {
            return null;
        }

        string? alg;
        byte[] bytes;
        try
        {
            using var header = JsonDocument.Parse(Base64UrlEncoder.Decode(parts[0]));
            alg = header.RootElement.TryGetProperty("alg", out var a) && a.ValueKind == JsonValueKind.String
                ? a.GetString()
                : null;
            bytes = Base64UrlEncoder.DecodeBytes(parts[2]);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException)
        {
            return null;
        }

        var (summary, warning) = Describe(alg, bytes);
        return new JwtSignature(alg, parts[2], bytes.Length, summary, warning);
    }

    private static (string Summary, string? Warning) Describe(string? alg, byte[] bytes)
    {
        var length = $"{bytes.Length} bytes";

        if (string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase))
        {
            return ("unsigned", bytes.Length == 0
                ? "alg is none: nothing proves who issued this token."
                : "alg is none, yet a signature is present.");
        }

        if (bytes.Length == 0)
        {
            return ("no signature", $"The header names {alg ?? "no alg"} but the signature part is empty.");
        }

        var expectedEc = alg switch
        {
            "ES256" => 64,
            "ES384" => 96,
            "ES512" => 132,
            _ => (int?)null
        };

        if (expectedEc is { } expected)
        {
            if (bytes.Length == expected)
            {
                return ($"{length}, R‖S {expected / 2} + {expected / 2}", null);
            }

            // A raw R‖S of another curve's size means the key's curve doesn't match the alg (ES256 is P-256 only).
            var curve = bytes.Length switch
            {
                64 => "P-256 (ES256)",
                96 => "P-384 (ES384)",
                132 => "P-521 (ES512)",
                _ => null
            };

            return (length, curve != null
                ? $"{alg} signatures are {expected} bytes; {bytes.Length} is the size of a {curve} signature. The signing key's curve doesn't match alg (RFC 7518 §3.4)."
                : bytes[0] == 0x30
                    ? $"{alg} signatures are {expected} bytes (raw R‖S); this one looks DER-encoded."
                    : $"{alg} signatures are {expected} bytes (raw R‖S).");
        }

        if (alg != null && (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal)))
        {
            var bits = bytes.Length * 8;
            return ($"{length}, a {bits}-bit RSA key", bits < 2048 ? $"A {bits}-bit RSA key is below the 2048-bit minimum." : null);
        }

        if (alg != null && alg.StartsWith("HS", StringComparison.Ordinal))
        {
            return ($"{length}, HMAC", "HMAC uses a shared secret, so only a holder of the secret can check it.");
        }

        return (length, null);
    }

    /// <summary>
    /// What discovery's validation says about the signed metadata's signature. UDAP checks the JWT (signature first,
    /// then lifetime and issuer) with the x5c[0] key before it checks that certificate's trust chain, so a token
    /// error that isn't about the signature means the signature passed. Null when there's no result to read.
    /// </summary>
    public static SignatureStatus? FromDiscovery(MetadataVerificationModel? model, bool anchorLoaded)
    {
        if (model?.UdapServerMetaData?.SignedMetadata == null)
        {
            return null;
        }

        if (!anchorLoaded)
        {
            return new SignatureStatus(SignatureCheck.NotChecked, "not checked: load an anchor and query again.");
        }

        var notChecked = model.TokenErrors.FirstOrDefault(e =>
            e.Contains("x5c header", StringComparison.OrdinalIgnoreCase) ||
            e.Contains("SignedMetadata is missing", StringComparison.OrdinalIgnoreCase));
        if (notChecked != null)
        {
            return new SignatureStatus(SignatureCheck.NotChecked, $"not checked: {Strip(notChecked)}");
        }

        var failed = model.TokenErrors.FirstOrDefault(IsSignatureError);
        if (failed != null)
        {
            return new SignatureStatus(SignatureCheck.Failed, $"failed: {Strip(failed)}");
        }

        return new SignatureStatus(SignatureCheck.Verified,
            "verified with the x5c[0] public key. Whether that certificate is trusted is a separate check.");
    }

    // Microsoft.IdentityModel signature and algorithm failures (IDX105xx, IDX10696).
    private static bool IsSignatureError(string error) =>
        error.Contains("signature", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("IDX105", StringComparison.Ordinal) ||
        error.Contains("IDX10696", StringComparison.Ordinal);

    private static string Strip(string error) =>
        error.StartsWith("TokenError: ", StringComparison.Ordinal) ? error["TokenError: ".Length..] : error;
}
