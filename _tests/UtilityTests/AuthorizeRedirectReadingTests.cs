#region (c) 2026 Joseph Shook. All rights reserved.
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

public class AuthorizeRedirectReadingTests
{
    private const string Authorize = "https://as.example/connect/authorize";

    [Theory]
    [InlineData("https://as.example/UdapAccount/UserIdToken?returnUrl=%2Fconnect%2Fauthorize%2Fcallback", AuthorizeRedirectKind.IdentityTokenSignIn)]
    [InlineData("/UdapAccount/UserIdToken?returnUrl=x", AuthorizeRedirectKind.IdentityTokenSignIn)]
    [InlineData("https://as.example/Account/Login?ReturnUrl=x", AuthorizeRedirectKind.LoginPage)]
    [InlineData("https://as.example/consent?returnUrl=x", AuthorizeRedirectKind.ConsentPage)]
    [InlineData("https://as.example/home/error?errorId=1", AuthorizeRedirectKind.Error)]
    [InlineData("https://app.example/callback?error=invalid_request&state=1", AuthorizeRedirectKind.Error)]
    [InlineData("https://app.example/callback?code=abc&state=1", AuthorizeRedirectKind.BackToClient)]
    [InlineData("https://idp.example/connect/authorize?client_id=x", AuthorizeRedirectKind.AnotherSite)]
    [InlineData("https://as.example/somewhere", AuthorizeRedirectKind.Unknown)]
    public void Reads_WhatTheFirstRedirectMeans(string redirect, AuthorizeRedirectKind expected)
    {
        AuthorizeRedirectReading.Read(redirect, Authorize, identityTokenSent: true)!.Kind.ShouldBe(expected);
    }

    [Fact]
    public void LoginPage_AfterAnIdentityToken_SaysTheTokenDidNotSignTheUserIn()
    {
        var withToken = AuthorizeRedirectReading.Read("https://as.example/Account/Login", Authorize, identityTokenSent: true)!;
        var without = AuthorizeRedirectReading.Read("https://as.example/Account/Login", Authorize, identityTokenSent: false)!;

        withToken.Detail.ShouldContain("did not sign the user in from the identity token");
        without.Detail.ShouldNotContain("identity token");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NoRedirect_NoReading(string? redirect)
    {
        AuthorizeRedirectReading.Read(redirect, Authorize, identityTokenSent: false).ShouldBeNull();
    }
}
