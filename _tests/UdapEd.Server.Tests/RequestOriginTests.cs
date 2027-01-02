#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Http;
using Shouldly;
using UdapEd.Server.Tracking;

namespace UdapEd.Server.Tests;

public class RequestOriginTests
{
    [Theory]
    [InlineData("US", "US")]
    [InlineData("de", "DE")]
    [InlineData(" ca ", "CA")]
    [InlineData("", null)]
    [InlineData("USA", null)]
    [InlineData("U1", null)]
    [InlineData("<script>", null)]
    public void TheCountryIsTwoLettersOrNothing(string header, string? expected)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers[RequestOrigin.CountryHeader] = header;

        RequestOrigin.Country(context.Request).ShouldBe(expected);
    }

    [Fact]
    public void NoHeaderIsNoCountry() =>
        RequestOrigin.Country(new DefaultHttpContext().Request).ShouldBeNull();

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", "Chrome on Windows")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge on Windows")]
    [InlineData("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", "Safari on macOS")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", "Safari on iPhone")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.0.0 Mobile/15E148 Safari/604.1", "Chrome on iPhone")]
    [InlineData("Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36", "Chrome on Android")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36", "A program")]
    [InlineData("curl/8.10.1", "A program")]
    [InlineData("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "A program")]
    [InlineData("something nobody has heard of", "Unknown")]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void TheBrowserIsSaidAsAFamilyAndASystem(string? described, string? expected) =>
        RequestOrigin.Browser(described).ShouldBe(expected);
}
