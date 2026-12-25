#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Shouldly;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>
/// A person downloading one of their own certificates with its private key, as a PKCS #12 file under a
/// password they choose.
/// </summary>
public partial class AccountCertificateTests
{
    private const string FilePassword = "correct horse battery";

    private static Task<HttpResponseMessage> Download(HttpClient person, Guid id, string? password = FilePassword) =>
        person.PostAsJsonAsync($"{Mine}/{id}/download", new { password });

    [Fact]
    public async Task APersonDownloadsTheirCertificateWithItsKeyAndIssuersAsOftenAsTheyLike()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person, "My laptop");
        var read = _certificateKeys.Reads;

        var response = await Download(person, issued.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/x-pkcs12");
        response.Content.Headers.ContentDisposition!.DispositionType.ShouldBe("attachment");
        response.Content.Headers.ContentDisposition.FileName.ShouldBe("My-laptop.p12");
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();

        var file = await response.Content.ReadAsByteArrayAsync();
        Pkcs12Reading.Open(file, FilePassword).ShouldHoldItsKeyAndIssuers(issued.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        Pkcs12Reading.ShouldBeProtectedWithAes256AndSha256(file, FilePassword);
        Should.Throw<CryptographicException>(() => Pkcs12Reading.Open(file, "not the password"));

        // Again, under another password: each download reads the key from the vault anew and nothing is kept between them.
        var again = await Download(person, issued.Id, "another password");
        again.StatusCode.ShouldBe(HttpStatusCode.OK);
        Pkcs12Reading.Open(await again.Content.ReadAsByteArrayAsync(), "another password")
            .ShouldHoldItsKeyAndIssuers(issued.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root);
        _certificateKeys.Reads.ShouldBe(read + 2);

        // Downloading changes nothing about the certificate, and asks Sigyll nothing.
        (await List(person)).ShouldHaveSingleItem().State.ShouldBe(MyCertificate.Issued);
    }

    [Fact]
    public async Task AnRsaCertificateDownloadsTheSameWay()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        _sigyll.Grants.Add((Domain, "RSA only"));
        _sigyll.KeyAlgorithms[(Domain, "RSA only")] = ["RSA-2048"];
        var rsa = (await (await Ask(person, "RSA", "RSA only")).Content.ReadFromJsonAsync<MyCertificate>())!;

        var response = await Download(person, rsa.Id);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var file = await response.Content.ReadAsByteArrayAsync();
        Pkcs12Reading.Open(file, FilePassword).ShouldHoldItsKeyAndIssuers(rsa.CertificatePem, _sigyll.Authority.Intermediate, _sigyll.Authority.Root)
            .GetRSAPrivateKey().ShouldNotBeNull().Dispose();
        Pkcs12Reading.ShouldBeProtectedWithAes256AndSha256(file, FilePassword);
    }

    [Fact]
    public async Task SomeoneElsesCertificateIsNotThereToDownloadAndAVisitorIsToldToSignIn()
    {
        var server = await ConnectedServer();
        using var alice = server.SignedIn(Person());
        using var bob = server.SignedIn(Person());
        using var visitor = server.CreateClient();
        var issued = await Order(alice);
        var read = _certificateKeys.Reads;

        (await Download(bob, issued.Id)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(alice, Guid.NewGuid())).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Download(visitor, issued.Id)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // None of them got as far as the key.
        _certificateKeys.Reads.ShouldBe(read);
    }

    [Fact]
    public async Task ARevokedOrExpiredCertificateIsNotDownloadedAndThePersonIsToldWhy()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var revoked = await Order(person, "Revoked");
        var expiring = await Order(person, "Expiring");
        (await person.PostAsync($"{Mine}/{revoked.Id}/revoke", null)).StatusCode.ShouldBe(HttpStatusCode.OK);
        var read = _certificateKeys.Reads;

        var refused = await Download(person, revoked.Id);

        refused.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        refused.Content.Headers.ContentType!.MediaType.ShouldNotBe("application/x-pkcs12");
        (await refused.Content.ReadAsStringAsync()).ShouldContain("revoked");

        _sigyll.Clock.Now += TimeSpan.FromDays(366);
        var late = await Download(person, expiring.Id);

        late.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await late.Content.ReadAsStringAsync()).ShouldContain("expired");
        _certificateKeys.Reads.ShouldBe(read);
    }

    [Theory]
    [InlineData("{\"password\":\"short77\"}")]
    [InlineData("{\"password\":\"\"}")]
    [InlineData("{\"password\":null}")]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("")]
    public async Task WithoutAPasswordOfSomeLengthThereIsNoFile(string body)
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        var read = _certificateKeys.Reads;

        var response = await person.PostAsync($"{Mine}/{issued.Id}/download", new StringContent(body, Encoding.UTF8, "application/json"));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType?.MediaType.ShouldNotBe("application/x-pkcs12");
        _certificateKeys.Reads.ShouldBe(read);
    }

    [Fact]
    public async Task APasswordLongerThanAnyoneTypesIsRefused()
    {
        var server = await ConnectedServer();
        using var person = server.SignedIn(Person());
        var issued = await Order(person);

        (await Download(person, issued.Id, new string('x', MyCertificateDownload.MaxPasswordLength))).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Download(person, issued.Id, new string('x', MyCertificateDownload.MaxPasswordLength + 1))).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ThePasswordAndTheKeyGoNowhereButIntoTheFile()
    {
        var logged = new Logged();
        var server = (await ConnectedServer()).WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                // The server's own logging takes no added provider, so the whole factory is this one: everything
                // any part of the server logs, at every level, comes here.
                services.RemoveAll<ILoggerFactory>();
                services.AddSingleton<ILoggerFactory>(new LoggerFactory([logged], new LoggerFilterOptions { MinLevel = LogLevel.Trace }));
            }));
        _factories.Add(server);
        using var person = server.SignedIn(Person());
        var issued = await Order(person);
        const string password = "Tr0ub4dor-and-then-some";

        (await Download(person, issued.Id, password)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Download(person, issued.Id, "short")).StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        // What the page is told afterwards: the list, the details, and the mechanics recording of the next order.
        var next = await Ask(person, "Next", showMechanics: true);
        next.StatusCode.ShouldBe(HttpStatusCode.OK);
        var said = await next.Content.ReadAsStringAsync()
                   + await person.GetStringAsync(Mine)
                   + await person.GetStringAsync($"{Mine}/{issued.Id}/details");
        said.ShouldContain("mechanics");
        said.ShouldNotContain(password);
        ShouldHoldNothingToUseAgain(said);

        // What the server wrote down: its log, and the certificate's row.
        var log = logged.Text;
        log.ShouldContain(issued.SerialNumber);
        log.ShouldNotContain(password);
        log.ShouldNotContain("short");
        ShouldHoldNothingToUseAgain(log);

        await using var command = fixture.Database.Source.CreateCommand("SELECT string_agg(row_to_json(c)::text, ' ') FROM udaped.account_certificate c");
        var rows = (string)(await command.ExecuteScalarAsync())!;
        rows.ShouldNotContain(password);
        rows.ShouldNotContain("PRIVATE KEY", Case.Sensitive);
    }

    /// <summary>Everything the server logs, at every level, kept for a test to read.</summary>
    private sealed class Logged : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _lines = new();

        public string Text => string.Join('\n', _lines);

        public ILogger CreateLogger(string categoryName) => new Writer(_lines);

        public void Dispose()
        {
        }

        private sealed class Writer(ConcurrentQueue<string> lines) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                lines.Enqueue(formatter(state, exception) + exception);
        }
    }
}
