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

public class ClientFlowsTests
{
    private const string BusinessToBusinessPage = "https://host/udapBusinessToBusiness";
    private const string ConsumerPage = "https://host/udapConsumer";
    private const string TieredOAuthPage = "https://host/udapTieredOAuth";

    private static ClientRegistration AuthorizationCodeClient(params string[]? redirectUris) =>
        new() { GrantType = "authorization_code", RedirectUri = redirectUris };

    [Fact]
    public void NoClient_IsUsableNowhere()
    {
        ((ClientRegistration?)null).UsableFlows().ShouldBe(ClientFlows.None);
    }

    [Fact]
    public void AClientCredentialsClient_IsUsableOnTheB2BPageOnly()
    {
        new ClientRegistration { GrantType = "client_credentials" }
            .UsableFlows().ShouldBe(ClientFlows.BusinessToBusiness);
    }

    [Fact]
    public void AClientCredentialsClient_IsUsableOnTheB2BPageOnly_EvenWithRedirectUris()
    {
        new ClientRegistration { GrantType = "client_credentials", RedirectUri = [ConsumerPage, TieredOAuthPage] }
            .UsableFlows().ShouldBe(ClientFlows.BusinessToBusiness);
    }

    [Theory]
    [InlineData(BusinessToBusinessPage, ClientFlows.BusinessToBusiness)]
    [InlineData(ConsumerPage, ClientFlows.Consumer)]
    [InlineData(TieredOAuthPage, ClientFlows.TieredOAuth)]
    public void AnAuthorizationCodeClient_IsUsableOnThePageItRegistered_AndNoOther(string redirectUri, ClientFlows expected)
    {
        AuthorizationCodeClient(redirectUri).UsableFlows().ShouldBe(expected);
    }

    [Fact]
    public void AnAuthorizationCodeClient_IsUsableOnEveryPageItRegistered()
    {
        AuthorizationCodeClient(BusinessToBusinessPage, ConsumerPage, TieredOAuthPage)
            .UsableFlows()
            .ShouldBe(ClientFlows.BusinessToBusiness | ClientFlows.Consumer | ClientFlows.TieredOAuth);
    }

    [Theory]
    [InlineData("https://host/udapconsumer")]
    [InlineData("https://host/UDAPCONSUMER")]
    public void ThePageName_IsMatchedWithoutRegardToCase(string redirectUri)
    {
        AuthorizationCodeClient(redirectUri).UsableFlows().ShouldBe(ClientFlows.Consumer);
    }

    [Theory]
    [InlineData(ConsumerPage + "/")]
    [InlineData(ConsumerPage + "?state=1")]
    [InlineData(ConsumerPage + "#top")]
    [InlineData(ConsumerPage + "/?next=https://host/udapTieredOAuth#top")]
    [InlineData(ConsumerPage + "#/udapTieredOAuth")]
    public void ATrailingSlash_AQueryString_AndAFragment_AreIgnored(string redirectUri)
    {
        AuthorizationCodeClient(redirectUri).UsableFlows().ShouldBe(ClientFlows.Consumer);
    }

    [Fact]
    public void APageUnderASubPath_IsRecognized()
    {
        AuthorizationCodeClient("https://host/app/udapTieredOAuth").UsableFlows().ShouldBe(ClientFlows.TieredOAuth);
    }

    [Theory]
    [InlineData("https://other.example/callback")]
    [InlineData("https://host/")]
    [InlineData("https://host/udapConsumerX")]
    [InlineData("https://host/XudapConsumer")]
    [InlineData("https://host/x/udapConsumer/extra")]
    [InlineData("https://host/callback?page=/udapConsumer")]
    public void ARedirectThatIsNotAPage_MakesNoPageUsable(string redirectUri)
    {
        AuthorizationCodeClient(redirectUri).UsableFlows().ShouldBe(ClientFlows.None);
    }

    [Fact]
    public void ARedirectThatIsNotAPage_DoesNotHideOneThatIs()
    {
        AuthorizationCodeClient("https://other.example/callback", ConsumerPage)
            .UsableFlows().ShouldBe(ClientFlows.Consumer);
    }

    [Fact]
    public void AnAuthorizationCodeClientWithoutRedirectUris_IsUsableNowhere()
    {
        AuthorizationCodeClient(null).UsableFlows().ShouldBe(ClientFlows.None);
        AuthorizationCodeClient([]).UsableFlows().ShouldBe(ClientFlows.None);
    }

    [Fact]
    public void AnEmptyRedirectUri_IsPassedOver()
    {
        AuthorizationCodeClient("").UsableFlows().ShouldBe(ClientFlows.None);
        AuthorizationCodeClient("", ConsumerPage).UsableFlows().ShouldBe(ClientFlows.Consumer);
    }
}
