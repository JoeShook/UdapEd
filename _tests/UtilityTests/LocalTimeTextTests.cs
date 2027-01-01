#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Shared.Model;

namespace UtilityTests;

public class LocalTimeTextTests
{
    private static readonly DateTimeOffset Moment = new(2027, 1, 1, 23, 42, 0, TimeSpan.Zero);

    [Fact]
    public void AMomentIsSaidInTheReadersZoneWithItsOffset()
    {
        var behind = TimeZoneInfo.CreateCustomTimeZone("behind", TimeSpan.FromHours(-8), "behind", "behind");
        var ahead = TimeZoneInfo.CreateCustomTimeZone("ahead", new TimeSpan(5, 30, 0), "ahead", "ahead");

        LocalTimeText.InZone(Moment, behind).ShouldBe("Fri, Jan 1, 2027 3:42 PM your time (UTC-08:00)");
        LocalTimeText.InZone(Moment, ahead).ShouldBe("Sat, Jan 2, 2027 5:12 AM your time (UTC+05:30)");
        LocalTimeText.InZone(Moment, TimeZoneInfo.Utc).ShouldBe("Fri, Jan 1, 2027 11:42 PM your time (UTC+00:00)");
    }

    [Theory]
    [InlineData(0, "just now")]
    [InlineData(5, "in 5 minutes")]
    [InlineData(-90, "1 hour ago")]
    [InlineData(60 * 24 * 6, "in 6 days")]
    [InlineData(-60 * 24, "1 day ago")]
    [InlineData(60 * 24 * 365, "in 12 months")]
    [InlineData(60 * 24 * 365 * 3, "in 3 years")]
    public void HowFarOffAMomentIsSaidInItsLargestUnit(int minutesAway, string expected) =>
        LocalTimeText.FromNow(Moment.AddMinutes(minutesAway), Moment).ShouldBe(expected);
}
