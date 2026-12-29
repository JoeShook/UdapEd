#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace UdapEd.Shared.Model;

/// <summary>A certificate revocation list as the page shows it, or why it could not be read.</summary>
public class CrlDescription
{
    /// <summary>Why the list could not be fetched or read. Nothing else is filled in when this is.</summary>
    public string? Problem { get; set; }

    public int Version { get; set; }

    public string Issuer { get; set; } = string.Empty;

    /// <summary>The list's own number, counting up with each one its issuer publishes; null when it carries none.</summary>
    public string? Number { get; set; }

    public DateTimeOffset ThisUpdate { get; set; }

    public DateTimeOffset? NextUpdate { get; set; }

    public string SignatureAlgorithm { get; set; } = string.Empty;

    public List<RevokedCertificate> Revoked { get; set; } = [];

    /// <summary>
    /// The serial number of the certificate the list was fetched for, hexadecimal as the list's entries are.
    /// Set by the page that asked, so the answer to "is this certificate on it" can be shown; null when the
    /// list was looked at on its own.
    /// </summary>
    public string? CheckedSerialNumber { get; set; }

    /// <summary>The entry of <see cref="CheckedSerialNumber"/>; null when that certificate is not on the list, or none was named.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public RevokedCertificate? CheckedEntry =>
        CheckedSerialNumber == null ? null : Revoked.FirstOrDefault(entry => string.Equals(entry.SerialNumber, CheckedSerialNumber, StringComparison.OrdinalIgnoreCase));

    public static CrlDescription Unreadable(string problem) => new() { Problem = problem };

    public static CrlDescription From(X509Crl crl) => new()
    {
        Version = crl.Version,
        Issuer = crl.IssuerDN.ToString(),
        Number = (Extension(crl, X509Extensions.CrlNumber) as DerInteger)?.Value.ToString(),
        ThisUpdate = Utc(crl.ThisUpdate),
        NextUpdate = crl.NextUpdate is { } next ? Utc(next) : null,
        SignatureAlgorithm = crl.SigAlgName,
        Revoked =
        [
            .. (crl.GetRevokedCertificates() ?? Enumerable.Empty<X509CrlEntry>()).Select(entry => new RevokedCertificate
            {
                SerialNumber = Hex(entry.SerialNumber),
                RevokedAt = Utc(entry.RevocationDate),
                Reason = Extension(entry, X509Extensions.ReasonCode) is DerEnumerated reason ? RevokedCertificate.ReasonName(reason.IntValueExact) : null
            })
        ]
    };

    private static Asn1Object? Extension(IX509Extension from, DerObjectIdentifier oid) =>
        from.GetExtensionValue(oid) is { } value ? X509ExtensionUtilities.FromExtensionValue(value) : null;

    /// <summary>Upper case with whole bytes, as a certificate's serial number is shown.</summary>
    private static string Hex(Org.BouncyCastle.Math.BigInteger serial)
    {
        var hex = serial.ToString(16).ToUpperInvariant();

        return hex.Length % 2 == 0 ? hex : "0" + hex;
    }

    private static DateTimeOffset Utc(DateTime time) => new(time.ToUniversalTime(), TimeSpan.Zero);
}

/// <summary>One entry of a revocation list.</summary>
public class RevokedCertificate
{
    /// <summary>Hexadecimal, upper case.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    public DateTimeOffset RevokedAt { get; set; }

    /// <summary>The reason the issuer gave, by its RFC 5280 name; null when it gave none.</summary>
    public string? Reason { get; set; }

    /// <summary>The names RFC 5280 section 5.3.1 gives the reason codes.</summary>
    public static string ReasonName(int code) => code switch
    {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => $"reason code {code}"
    };
}
