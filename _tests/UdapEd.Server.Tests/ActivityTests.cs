#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using UdapEd.Server.Tracking;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>What people do is stored, reported to administrators and removed when it is old.</summary>
[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class ActivityTests(DatabaseFixture fixture) : IAsyncLifetime
{
    private const string Url = "api/admin/activity";
    private const string Issuer = TestSignIn.Issuer;
    private readonly ActivityReportStore _reports = new(fixture.Database);
    private WebApplicationFactory<Program> _factory = null!;

    private sealed record Row(string? Issuer, string? Subject, string? Email, string? Visitor, string Kind, bool Succeeded, string? Target, string? Detail);

    public async Task InitializeAsync()
    {
        // Each test starts with no activity; the table is shared by the collection.
        await using var command = fixture.Database.Source.CreateCommand("DELETE FROM udaped.activity_event");
        await command.ExecuteNonQueryAsync();

        _factory = ServerFactory.Create(fixture.RuntimeConnectionString, accounts: true);
    }

    public async Task DisposeAsync() => await _factory.DisposeAsync();

    private ActivityLog Log => _factory.Services.GetRequiredService<ActivityLog>();

    private static ClaimsPrincipal Person(string subject, string? email = null) =>
        new(new ClaimsIdentity([new Claim("iss", Issuer), new Claim("sub", subject), new Claim("email", email ?? $"{subject}@example.org")], "test"));

    private async Task<List<Row>> RowsAsync()
    {
        await using var command = fixture.Database.Source.CreateCommand(
            "SELECT issuer, subject, email, visitor, kind, succeeded, target, detail FROM udaped.activity_event ORDER BY id");
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<Row>();

        string? Text(int column) => reader.IsDBNull(column) ? null : reader.GetString(column);

        while (await reader.ReadAsync())
        {
            rows.Add(new Row(Text(0), Text(1), Text(2), Text(3), reader.GetString(4), reader.GetBoolean(5), Text(6), Text(7)));
        }

        return rows;
    }

    /// <summary>The rows once the background writer has stored this many; what there is after ten seconds otherwise.</summary>
    private async Task<List<Row>> StoredAsync(int count)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        List<Row> rows;

        while ((rows = await RowsAsync()).Count < count && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        rows.Count.ShouldBe(count);
        return rows;
    }

    /// <summary>A row as it would be had the step been taken some time ago. Without a subject it is a visitor's.</summary>
    private async Task StepAsync(TimeSpan ago, string kind, bool succeeded, string? subject = null, string? visitor = null, string? email = null, string? target = null)
    {
        await using var command = fixture.Database.Source.CreateCommand(
            """
            INSERT INTO udaped.activity_event (occurred_at, issuer, subject, email, visitor, kind, succeeded, target)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """);

        foreach (var value in new object?[] { DateTimeOffset.UtcNow - ago, subject == null ? null : Issuer, subject, email, visitor, kind, succeeded, target })
        {
            command.Parameters.AddWithValue(value ?? DBNull.Value);
        }

        await command.ExecuteNonQueryAsync();
    }

    private static TimeSpan Minutes(int minutes) => TimeSpan.FromMinutes(minutes);

    [Fact]
    public async Task ASignedInPersonsStepIsStoredWithTheHostOfTheServerAndNothingMoreOfItsAddress()
    {
        Log.Record(Person("ann"), "session-of-ann", ActivityKinds.Discovery, true, "https://FHIR.example:8443/r4/Patient?name=Smith", new string('x', 500));

        var row = (await StoredAsync(1)).Single();

        row.Visitor.ShouldNotBeNullOrEmpty();
        row.Visitor!.ShouldNotContain("session", Case.Insensitive);
        row.ShouldBe(new Row(Issuer, "ann", "ann@example.org", row.Visitor, ActivityKinds.Discovery, true, "fhir.example", new string('x', 200)));
    }

    [Fact]
    public async Task AVisitorIsKeptAsAMarkOfTheSessionAndNotAsAPerson()
    {
        Log.Record(null, "session-one", ActivityKinds.Token, false, "not an address");
        Log.Record(new ClaimsPrincipal(new ClaimsIdentity()), "session-one", ActivityKinds.Token, true);
        Log.Record(null, "session-two", ActivityKinds.Token, true);
        Log.Record(null, null, ActivityKinds.Token, true);

        var rows = await StoredAsync(4);

        rows.ShouldAllBe(row => row.Issuer == null && row.Subject == null && row.Email == null && row.Target == null);
        rows[0].Visitor.ShouldNotBeNullOrEmpty();
        rows[0].Visitor!.ShouldNotContain("session", Case.Insensitive);
        rows[1].Visitor.ShouldBe(rows[0].Visitor);
        rows[2].Visitor.ShouldNotBe(rows[0].Visitor);
        rows[3].Visitor.ShouldBeNull();
    }

    [Fact]
    public async Task SigningInKeepsTheMarkOfTheBrowserSession()
    {
        Log.Record(null, "session-one", ActivityKinds.Discovery, true);
        Log.Record(Person("ann"), "session-one", ActivityKinds.SignIn, true);

        var rows = await StoredAsync(2);

        rows[1].Subject.ShouldBe("ann");
        rows[1].Visitor.ShouldNotBeNullOrEmpty();
        rows[1].Visitor.ShouldBe(rows[0].Visitor);
    }

    [Fact]
    public async Task TextTheDatabaseCannotHoldNeitherStopsTheWriterNorLosesOtherPeoplesSteps()
    {
        // The community is typed by a visitor. Cut at 200 characters, this one ends in half an emoji.
        Log.Record(null, "one", ActivityKinds.Discovery, true, detail: new string('x', 199) + "\U0001F600");
        Log.Record(null, "two", ActivityKinds.Discovery, true, detail: "udap://\0nul");
        Log.Record(null, "three", ActivityKinds.Discovery, true, detail: "udap://plain");
        await StoredAsync(3);

        Log.Record(null, "four", ActivityKinds.Discovery, true, detail: "afterwards");
        (await StoredAsync(4)).Select(row => row.Detail).ShouldContain("afterwards");
    }

    [Fact]
    public async Task AReadIsNotedAgainstTheServerItWentToAndOneVisitorStaysOneVisitor()
    {
        await using var fhir = await LoopbackServer.StartAsync(context =>
        {
            context.Response.ContentType = "application/fhir+json";
            return context.Response.WriteAsync("""{"resourceType":"Patient","id":"1"}""");
        });
        await using var factory = _factory.WithWebHostBuilder(builder => builder.UseSetting("Outbound:AllowPrivateAddresses", "true"));
        using var visitor = factory.Visitor();
        var address = $"http://127.0.0.1:{fhir.Port}/Patient/1";

        (await visitor.PostAsJsonAsync("Fhir/Get", address)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await visitor.PostAsJsonAsync("Fhir/Get", address)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var rows = await StoredAsync(2);

        rows.ShouldAllBe(row => row.Kind == ActivityKinds.Data && row.Succeeded && row.Target == "127.0.0.1" && row.Detail == "read");
        rows[0].Visitor.ShouldNotBeNullOrEmpty();
        rows[1].Visitor.ShouldBe(rows[0].Visitor);
    }

    [Fact]
    public async Task AStepThatEndsInAnExceptionIsNotedAsFailed()
    {
        // The address guard refuses the address with an exception, as a server that does not answer would end.
        var search = await _factory.SignedIn("ann").PostAsJsonAsync("Fhir/GetSearch", "http://127.0.0.1:9/Patient?name=Smith");
        search.IsSuccessStatusCode.ShouldBeFalse();

        var form = new SearchForm { Url = "http://127.0.0.1:9", Resource = "Patient", FormUrlEncoded = ["name=Smith"] };
        (await _factory.SignedIn("ann").PostAsJsonAsync("Fhir/PostSearch", form)).IsSuccessStatusCode.ShouldBeFalse();

        var registration = new RegistrationRequest
        {
            RegistrationEndpoint = "http://127.0.0.1:9/register",
            UdapRegisterRequest = new Udap.Model.Registration.UdapRegisterRequest("statement", "1")
        };
        (await _factory.SignedIn("ann").PostAsJsonAsync("Register/Register", registration)).IsSuccessStatusCode.ShouldBeFalse();

        var rows = await StoredAsync(3);

        rows.ShouldAllBe(row => !row.Succeeded && row.Subject == "ann" && row.Target == "127.0.0.1");
        rows.Select(row => row.Kind).ShouldBe([ActivityKinds.Data, ActivityKinds.Data, ActivityKinds.Registration]);
    }

    [Fact]
    public async Task TheReportCountsPeopleVisitorsAndHowFarTheyGot()
    {
        // Ann fails registration twice and never succeeds; Bob fails once and then succeeds.
        await StepAsync(Minutes(50), ActivityKinds.Discovery, true, "ann", email: "ann@old.example", target: "one.example");
        await StepAsync(Minutes(40), ActivityKinds.Registration, false, "ann", email: "ann@new.example", target: "one.example");
        await StepAsync(Minutes(30), ActivityKinds.Registration, false, "ann", target: "one.example");
        // Bob uses two browsers: he is one person still, and neither is a visitor.
        await StepAsync(Minutes(25), ActivityKinds.Registration, false, "bob", visitor: "DDDD", email: "bob@example.org", target: "one.example");
        await StepAsync(Minutes(20), ActivityKinds.Registration, true, "bob", visitor: "CCCC", email: "bob@example.org", target: "two.example");
        // Two visitors, one of them twice.
        await StepAsync(Minutes(15), ActivityKinds.Discovery, true, visitor: "AAAA", target: "one.example");
        await StepAsync(Minutes(10), ActivityKinds.Discovery, false, visitor: "AAAA", target: "two.example");
        await StepAsync(Minutes(5), ActivityKinds.Discovery, false, visitor: "BBBB");
        // Outside the period asked for.
        await StepAsync(TimeSpan.FromHours(30), ActivityKinds.Data, true, "old", target: "old.example");

        var report = await _reports.GetAsync(24);

        report.Available.ShouldBeTrue();
        report.Hours.ShouldBe(24);
        report.Steps.ShouldBe(8);
        report.Failed.ShouldBe(5);
        report.ActivePeople.ShouldBe(2);
        report.ActiveVisitors.ShouldBe(2);

        report.Journey.Select(step => step.Kind).ShouldBe(ActivityKinds.Journey);
        report.Journey.Select(step => (step.Reached, step.Stuck)).ShouldBe([(2, 1), (0, 0), (1, 1), (0, 0), (0, 0)]);

        report.Servers.Select(server => (server.Host, server.Succeeded, server.Failed, server.Callers))
            .ShouldBe([("one.example", 2, 3, 3), ("two.example", 1, 1, 2)]);

        report.People.Select(person => person.Subject).ShouldBe(["bob", "ann"]);
        var bob = report.People[0];
        bob.Reached.ShouldBe([ActivityKinds.Registration]);
        bob.Stuck.ShouldBeEmpty();
        var ann = report.People[1];
        ann.Issuer.ShouldBe(Issuer);
        ann.Email.ShouldBe("ann@new.example");
        ann.Steps.ShouldBe(3);
        ann.Failed.ShouldBe(2);
        ann.Reached.ShouldBe([ActivityKinds.Discovery]);
        ann.Stuck.ShouldBe([ActivityKinds.Registration]);
        (DateTimeOffset.UtcNow - ann.LastSeen).ShouldBeInRange(Minutes(29), Minutes(32));

        report.Recent.Count.ShouldBe(8);
        report.Recent.Select(step => step.OccurredAt).ShouldBeInOrder(SortDirection.Descending);
        report.Recent[0].SignedIn.ShouldBeFalse();
        report.Recent[^1].Email.ShouldBe("ann@old.example");
    }

    [Fact]
    public async Task EachVisitorsBrowserSessionIsARowOfItsOwn()
    {
        await StepAsync(Minutes(50), ActivityKinds.Discovery, true, visitor: "AAAA");
        await StepAsync(Minutes(40), ActivityKinds.Registration, false, visitor: "AAAA");
        await StepAsync(Minutes(30), ActivityKinds.Discovery, false, visitor: "AAAA");
        await StepAsync(Minutes(20), ActivityKinds.Token, true, visitor: "BBBB");
        // No session to tell it by, and a signed-in person: neither is a row.
        await StepAsync(Minutes(10), ActivityKinds.Discovery, true);
        await StepAsync(Minutes(5), ActivityKinds.Discovery, true, "ann", visitor: "CCCC");
        // Outside the period asked for.
        await StepAsync(TimeSpan.FromHours(30), ActivityKinds.Data, true, visitor: "AAAA");

        var report = await _reports.GetAsync(24);

        report.ActiveVisitors.ShouldBe(2);
        report.Visitors.Select(visitor => visitor.Visitor).ShouldBe(["BBBB", "AAAA"]);
        report.Visitors.ShouldAllBe(visitor => visitor.IsVisitor && visitor.Email == null);

        var one = report.Visitors[1];
        one.Name.ShouldBe("Visitor aaaa");
        (one.Steps, one.Failed).ShouldBe((3, 2));
        one.Reached.ShouldBe([ActivityKinds.Discovery]);
        one.Stuck.ShouldBe([ActivityKinds.Registration]);
        (DateTimeOffset.UtcNow - one.FirstSeen).ShouldBeInRange(Minutes(49), Minutes(52));
        (DateTimeOffset.UtcNow - one.LastSeen).ShouldBeInRange(Minutes(29), Minutes(32));

        var other = report.Visitors[0];
        (other.Steps, other.Failed).ShouldBe((1, 0));
        other.Reached.ShouldBe([ActivityKinds.Token]);
        other.Stuck.ShouldBeEmpty();
        other.FirstSeen.ShouldBe(other.LastSeen);

        report.People.Single().IsVisitor.ShouldBeFalse();
        report.Recent[0].Who.ShouldBe("Signed in");
        report.Recent[1].Who.ShouldBe("Visitor");
        report.Recent[2].Who.ShouldBe("Visitor bbbb");
    }

    [Fact]
    public async Task AVisitorWhoSignsInAfterwardsIsShownAsWhomAndOneWhoSignedOutBeforeIsNot()
    {
        // The first to sign in from that browser is taken, whoever comes after.
        await StepAsync(Minutes(50), ActivityKinds.Discovery, true, visitor: "AAAA");
        await StepAsync(Minutes(40), ActivityKinds.SignIn, true, "ann", visitor: "AAAA", email: "ann@example.org");
        await StepAsync(Minutes(35), ActivityKinds.SignIn, true, "zed", visitor: "AAAA", email: "zed@example.org");
        // Another browser, which nobody signed in from.
        await StepAsync(Minutes(30), ActivityKinds.Discovery, true, visitor: "BBBB");
        // Bob signed out and went on as a visitor.
        await StepAsync(Minutes(20), ActivityKinds.SignIn, true, "bob", visitor: "CCCC", email: "bob@example.org");
        await StepAsync(Minutes(10), ActivityKinds.Discovery, true, visitor: "CCCC");

        var report = await _reports.GetAsync(24);

        report.Visitors.Select(visitor => (visitor.Visitor, visitor.Email))
            .ShouldBe([("CCCC", null), ("BBBB", null), ("AAAA", "ann@example.org")]);
        report.ActivePeople.ShouldBe(3);
        report.ActiveVisitors.ShouldBe(3);
    }

    [Fact]
    public async Task OneVisitorsStepsAreThoseTakenWithoutSigningInTheLatestFirst()
    {
        await StepAsync(Minutes(30), ActivityKinds.Discovery, true, visitor: "AAAA");
        await StepAsync(Minutes(20), ActivityKinds.Registration, false, visitor: "AAAA");
        await StepAsync(Minutes(10), ActivityKinds.SignIn, true, "ann", visitor: "AAAA");
        await StepAsync(Minutes(5), ActivityKinds.Data, true, visitor: "BBBB");

        var steps = await _reports.GetVisitorAsync("AAAA");

        steps.Select(step => (step.Kind, step.Succeeded)).ShouldBe([(ActivityKinds.Registration, false), (ActivityKinds.Discovery, true)]);
        steps.ShouldAllBe(step => !step.SignedIn && step.Visitor == "AAAA");
        (await _reports.GetVisitorAsync("EEEE")).ShouldBeEmpty();
    }

    [Fact]
    public async Task TheTimelineHasAnEntryForEveryHourOrDayTheQuietOnesToo()
    {
        await StepAsync(Minutes(1), ActivityKinds.Discovery, true, visitor: "AAAA");
        await StepAsync(TimeSpan.FromHours(20), ActivityKinds.Discovery, false, visitor: "AAAA");
        await StepAsync(TimeSpan.FromDays(5), ActivityKinds.Discovery, true, visitor: "AAAA");

        var hourly = await _reports.GetAsync(24);
        hourly.Bucket.ShouldBe("hour");
        hourly.Timeline.Count.ShouldBe(25);
        hourly.Timeline.Zip(hourly.Timeline.Skip(1)).ShouldAllBe(pair => pair.Second.Start - pair.First.Start == TimeSpan.FromHours(1));
        hourly.Timeline.Sum(entry => entry.Succeeded).ShouldBe(1);
        hourly.Timeline.Sum(entry => entry.Failed).ShouldBe(1);

        (await _reports.GetAsync(48)).Bucket.ShouldBe("hour");

        var daily = await _reports.GetAsync(24 * 7);
        daily.Bucket.ShouldBe("day");
        daily.Timeline.Count.ShouldBe(8);
        daily.Timeline.ShouldAllBe(entry => entry.Start.UtcDateTime.TimeOfDay == TimeSpan.Zero);
        daily.Timeline.Sum(entry => entry.Succeeded + entry.Failed).ShouldBe(3);
    }

    [Fact]
    public async Task APeriodWithNothingInItIsAnEmptyReport()
    {
        var report = await _reports.GetAsync(0);

        report.Hours.ShouldBe(1);
        report.Steps.ShouldBe(0);
        report.People.ShouldBeEmpty();
        report.Servers.ShouldBeEmpty();
        report.Recent.ShouldBeEmpty();
        report.Journey.ShouldAllBe(step => step.Reached == 0 && step.Stuck == 0);

        (await _reports.GetAsync(int.MaxValue)).Hours.ShouldBe(ActivityReportStore.MaxHours);
    }

    [Fact]
    public async Task OnePersonsStepsAreTheirsAloneTheLatestFirst()
    {
        await StepAsync(Minutes(30), ActivityKinds.Discovery, true, "ann", target: "one.example");
        await StepAsync(Minutes(10), ActivityKinds.Registration, false, "ann", target: "one.example");
        await StepAsync(Minutes(5), ActivityKinds.Data, true, "bob");
        await StepAsync(Minutes(1), ActivityKinds.Data, true, visitor: "AAAA");

        (await _reports.GetPersonAsync(Issuer, "ann")).Select(step => (step.Kind, step.Succeeded))
            .ShouldBe([(ActivityKinds.Registration, false), (ActivityKinds.Discovery, true)]);
        (await _reports.GetPersonAsync("https://elsewhere.example/", "ann")).ShouldBeEmpty();
    }

    [Fact]
    public async Task RowsPastTheirRetentionAreRemoved()
    {
        await StepAsync(TimeSpan.FromDays(11), ActivityKinds.Discovery, true, "past");
        await StepAsync(TimeSpan.FromDays(9), ActivityKinds.Discovery, true, "kept");

        await using var factory = _factory.WithWebHostBuilder(builder => builder.UseSetting("Activity:RetentionDays", "10"));
        factory.Services.GetRequiredService<ActivityLog>().Record(Person("now"), null, ActivityKinds.Discovery, true);

        // The writer prunes after it stores its first step.
        var until = DateTime.UtcNow.AddSeconds(10);
        List<string?> people;

        do
        {
            await Task.Delay(50);
            people = (await RowsAsync()).Select(row => row.Subject).ToList();
        } while ((people.Contains("past") || !people.Contains("now")) && DateTime.UtcNow < until);

        people.ShouldBe(["kept", "now"]);
    }

    [Theory]
    [InlineData(Url)]
    [InlineData(Url + "/person?issuer=https%3A%2F%2Faccounts.example%2F&subject=ann")]
    [InlineData(Url + "/visitor?mark=AAAA")]
    public async Task OnlyAnAdministratorReadsTheActivity(string address)
    {
        await StepAsync(Minutes(5), ActivityKinds.Registration, false, "ann");

        (await _factory.Visitor().GetAsync(address)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _factory.SignedIn("someone").GetAsync(address)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _factory.SignedIn("someone", "reviewer").GetAsync(address)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        (await _factory.SignedIn("chief", "admin").GetAsync(address)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheReportReachesAnAdministratorWholeAndHasNothingToShowWithoutADatabase()
    {
        await StepAsync(Minutes(5), ActivityKinds.Registration, false, "ann", email: "ann@example.org");
        using var admin = _factory.SignedIn("chief", "admin");

        var report = (await admin.GetFromJsonAsync<ActivityReport>($"{Url}?hours=24"))!;
        report.Available.ShouldBeTrue();
        report.Bucket.ShouldBe("hour");
        report.People.Single().Stuck.ShouldBe([ActivityKinds.Registration]);

        var steps = (await admin.GetFromJsonAsync<List<ActivityStep>>($"{Url}/person?issuer={Uri.EscapeDataString(Issuer)}&subject=ann"))!;
        steps.Single().Email.ShouldBe("ann@example.org");

        await using var without = ServerFactory.Create(accounts: true);
        (await without.SignedIn("chief", "admin").GetAsync(Url)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
