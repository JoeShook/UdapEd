#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using Shouldly;
using UdapEd.Client.Services;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>The app stays loaded longer than a sign-in lasts, so it has to notice when the sign-in ends.</summary>
public class AccountRefreshTests
{
    private static readonly AccountInfo SignedIn = new() { SignInAvailable = true, SignedIn = true, Name = "Someone", Email = "someone@example.org" };
    private static readonly AccountInfo Visitor = new() { SignInAvailable = true };

    [Fact]
    public async Task TheFirstAnswerIsRememberedUntilTheServerIsAskedAgain()
    {
        var server = new Answers(SignedIn, Visitor);
        var accounts = new AccountService(server.Client());

        (await accounts.GetAccountAsync()).SignedIn.ShouldBeTrue();
        (await accounts.GetAccountAsync()).SignedIn.ShouldBeTrue();

        server.Asked.ShouldBe(1);
    }

    [Fact]
    public async Task ASignInThatEndedIsNoticedAndSaidOnce()
    {
        var accounts = new AccountService(new Answers(SignedIn, Visitor, Visitor).Client());
        var changes = 0;
        accounts.Changed += () => changes++;

        await accounts.GetAccountAsync();
        (await accounts.RefreshAsync()).SignedIn.ShouldBeFalse();
        (await accounts.GetAccountAsync()).SignedIn.ShouldBeFalse();
        await accounts.RefreshAsync();

        changes.ShouldBe(1);
    }

    [Fact]
    public async Task TheSameAnswerAgainChangesNothing()
    {
        var accounts = new AccountService(new Answers(SignedIn, SignedIn).Client());
        var changes = 0;
        accounts.Changed += () => changes++;

        await accounts.GetAccountAsync();
        await accounts.RefreshAsync();

        changes.ShouldBe(0);
    }

    [Fact]
    public async Task AServerThatCannotBeReachedDoesNotSignAnyoneOut()
    {
        var accounts = new AccountService(new Answers(SignedIn, null).Client());
        var changes = 0;
        accounts.Changed += () => changes++;

        await accounts.GetAccountAsync();
        (await accounts.RefreshAsync()).SignedIn.ShouldBeTrue();

        changes.ShouldBe(0);
    }

    /// <summary>Answers "who is signed in" with each given answer in turn; null is a server that fails.</summary>
    private sealed class Answers(params AccountInfo?[] answers) : HttpMessageHandler
    {
        public int Asked { get; private set; }

        public HttpClient Client() => new(this) { BaseAddress = new Uri("https://udaped.example/") };

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var answer = answers[Math.Min(Asked++, answers.Length - 1)];

            return Task.FromResult(answer == null
                ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(answer) });
        }
    }
}
