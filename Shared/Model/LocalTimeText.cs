#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;

namespace UdapEd.Shared.Model;

/// <summary>
/// A moment said the way the reader lives it: in their own time zone, and how far off it is. Certificates and
/// tokens state their times in UTC, which stays on the page as what the document says; this goes beside it.
/// </summary>
public static class LocalTimeText
{
    /// <summary>For example "Fri, Jan 1, 2027 3:42 PM your time (UTC-08:00)".</summary>
    public static string InZone(DateTimeOffset moment, TimeZoneInfo zone)
    {
        var local = TimeZoneInfo.ConvertTime(moment, zone);
        var offset = local.Offset;
        var sign = offset < TimeSpan.Zero ? "-" : "+";

        return string.Create(CultureInfo.InvariantCulture,
            $"{local:ddd, MMM d, yyyy h:mm tt} your time (UTC{sign}{offset:hh\\:mm})");
    }

    /// <summary>For example "in 12 months", "in 6 days", "3 hours ago", "just now".</summary>
    public static string FromNow(DateTimeOffset moment, DateTimeOffset now)
    {
        var span = moment - now;
        var away = span.Duration();

        if (away < TimeSpan.FromMinutes(1))
        {
            return "just now";
        }

        var (count, unit) = away.TotalDays >= 730 ? ((int)(away.TotalDays / 365), "year")
            : away.TotalDays >= 60 ? ((int)(away.TotalDays / 30), "month")
            : away.TotalDays >= 1 ? ((int)away.TotalDays, "day")
            : away.TotalHours >= 1 ? ((int)away.TotalHours, "hour")
            : ((int)away.TotalMinutes, "minute");

        var length = $"{count} {unit}{(count == 1 ? "" : "s")}";

        return span > TimeSpan.Zero ? $"in {length}" : $"{length} ago";
    }

    /// <summary>Both, for the reader's device: "Fri, Jan 1, 2027 3:42 PM your time (UTC-08:00), in 12 months".</summary>
    public static string ForReader(DateTimeOffset moment) =>
        $"{InZone(moment, TimeZoneInfo.Local)}, {FromNow(moment, DateTimeOffset.UtcNow)}";
}
