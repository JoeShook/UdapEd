#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>A few words on a group of certificates, for the head of the section that lists them.</summary>
public static class CertificateSummary
{
    /// <summary>For example "5 certificates · 2 work · 3 made to fail · 1 worth renewing". Empty for none.</summary>
    public static string Of(IEnumerable<MyCertificate> certificates)
    {
        int all = 0, working = 0, madeToFail = 0, renew = 0;

        foreach (var certificate in certificates)
        {
            all++;

            if (!certificate.ExpectedToWork)
            {
                madeToFail++;
            }
            else if (!certificate.Failing)
            {
                working++;
            }

            if (certificate.Renewal != null)
            {
                renew++;
            }
        }

        if (all == 0)
        {
            return string.Empty;
        }

        var parts = new List<string> { all == 1 ? "1 certificate" : $"{all} certificates" };

        if (madeToFail > 0)
        {
            parts.Add(working == 1 ? "1 works" : $"{working} work");
            parts.Add($"{madeToFail} made to fail");
        }
        else if (working < all)
        {
            parts.Add(working == 1 ? "1 works" : $"{working} work");
        }

        if (renew > 0)
        {
            parts.Add($"{renew} worth renewing");
        }

        return string.Join(" \u00b7 ", parts);
    }
}
