#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Services.x509;

/// <summary>
/// How long a test certificate issued by UdapEd lasts. They are short-lived on purpose: a test key that leaks
/// stops working on its own, with no revocation step.
/// </summary>
public static class CertificateValidity
{
    public static readonly IReadOnlyList<int> AllowedDays = [1, 7, 30];

    public const int DefaultDays = 7;

    public static bool IsAllowed(int days) => AllowedDays.Contains(days);

    public static string Label(int days) => days == 1 ? "1 day" : $"{days} days";

    /// <summary>The expiry for a certificate issued now. Throws for a length that is not offered.</summary>
    public static DateTimeOffset NotAfter(int days)
    {
        if (!IsAllowed(days))
        {
            throw new ArgumentOutOfRangeException(nameof(days), days,
                $"A test certificate is valid for {string.Join(", ", AllowedDays)} days.");
        }

        return DateTimeOffset.UtcNow.AddDays(days);
    }
}
