#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Shouldly;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UtilityTests;

public class AuthorizeRedirectChainTests
{
    private const string Authorize = "https://as.example/connect/authorize";

    private sealed class Server(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(answer(request));
        }
    }

    private static HttpResponseMessage Redirect(string location, params string[] cookies)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);

        foreach (var cookie in cookies)
        {
            response.Headers.TryAddWithoutValidation("Set-Cookie", cookie);
        }

        return response;
    }

    [Fact]
    public async Task FollowsToTheConsentPage_CarryingTheSessionCookie()
    {
        var server = new Server(request => request.RequestUri!.AbsolutePath switch
        {
            "/UdapAccount/UserIdToken" => Redirect("/connect/authorize/callback?client_id=c", "idsrv=abc; path=/; secure; httponly", "idsrv.session=s1; path=/"),
            "/connect/authorize/callback" => Redirect("/consent?returnUrl=x"),
            _ => new HttpResponseMessage(HttpStatusCode.OK)
        });

        var hops = await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize + "?client_id=c"), "GET",
            Redirect("/UdapAccount/UserIdToken?returnUrl=x"));

        hops.Select(h => h.Status).ShouldBe([302, 302, 302, 200]);
        hops[1].Cookies.ShouldBe(["idsrv", "idsrv.session"]);
        hops[3].Url.ShouldBe("https://as.example/consent?returnUrl=x");

        server.Requests[0].Headers.Contains("Cookie").ShouldBeFalse();
        server.Requests[1].Headers.GetValues("Cookie").Single().ShouldBe("idsrv=abc; idsrv.session=s1");

        var kinds = hops.Select(h => AuthorizeHopReading.Read(h, Authorize, true).Kind).ToList();
        kinds.ShouldBe([AuthorizeHopKind.IdentityTokenSignIn, AuthorizeHopKind.BackToAuthorize, AuthorizeHopKind.ConsentPage, AuthorizeHopKind.ConsentPage]);
        AuthorizeHopReading.Read(hops[2], Authorize, true).Line.ShouldBe("GET /connect/authorize/callback → 302 /consent");
        AuthorizeHopReading.Read(hops[3], Authorize, true).Line.ShouldBe("GET /consent → 200");
    }

    [Fact]
    public async Task DoesNotFollowARedirectThatLeavesTheServer()
    {
        var server = new Server(_ => Redirect("https://app.example/callback?code=123&state=s"));

        var hops = await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize), "GET",
            Redirect("/Account/Silent"));

        hops.Count.ShouldBe(2);
        server.Requests.Count.ShouldBe(1);
        hops[1].NotFollowed.ShouldNotBeNull();
        AuthorizeHopReading.Read(hops[1], Authorize, false).Kind.ShouldBe(AuthorizeHopKind.BackToClient);
    }

    [Fact]
    public async Task ARedirectOnAnotherPortIsAnotherServer()
    {
        var server = new Server(_ => new HttpResponseMessage(HttpStatusCode.OK));

        var hops = await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize), "GET",
            Redirect("https://as.example:8443/login"));

        hops.Count.ShouldBe(1);
        server.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task StopsAfterTheMostRequests()
    {
        var server = new Server(_ => Redirect("/again"));

        var hops = await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize), "GET", Redirect("/again"));

        hops.Count.ShouldBe(AuthorizeRedirectChain.MaxHops);
        hops[^1].NotFollowed.ShouldNotBeNull();
    }

    [Fact]
    public async Task APageOnTheFirstAnswerIsTheWholeChain()
    {
        var server = new Server(_ => throw new InvalidOperationException("nothing to follow"));

        var hops = await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize), "POST",
            new HttpResponseMessage(HttpStatusCode.OK));

        hops.Count.ShouldBe(1);
        AuthorizeHopReading.Read(hops[0], Authorize, false).Line.ShouldBe("POST /connect/authorize → 200");
    }

    [Fact]
    public async Task ADeletedCookieIsNotSentAgain()
    {
        var server = new Server(request => request.RequestUri!.AbsolutePath == "/two"
            ? Redirect("/three", "a=; expires=Thu, 01 Jan 1970 00:00:00 GMT")
            : new HttpResponseMessage(HttpStatusCode.OK));

        await AuthorizeRedirectChain.FollowAsync(new HttpMessageInvoker(server), new Uri(Authorize), "GET", Redirect("/two", "a=1", "b=2"));

        server.Requests[1].Headers.GetValues("Cookie").Single().ShouldBe("b=2");
    }
}
