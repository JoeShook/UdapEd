#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;
using UdapEd.Server.Data;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tracking;

/// <summary>Reads the activity rows back as the administrators' report. One round trip to the database per report.</summary>
public sealed class ActivityReportStore(UdapEdDataSource database)
{
    public const int MaxHours = 24 * 90;
    private const int HourlyUpTo = 48;
    private const int Rows = 100;

    // Someone who did something: a signed-in person, or a visitor's browser session.
    private const string Actor = "coalesce(issuer || ' ' || subject, 'visitor ' || visitor, 'visitor')";

    private const string StepColumns = "occurred_at, email, issuer IS NOT NULL, kind, succeeded, target, detail, visitor, country, browser";

    // The country and browser someone was last seen with.
    private const string LastOrigin =
        "(array_agg(country ORDER BY occurred_at DESC) FILTER (WHERE country IS NOT NULL))[1], (array_agg(browser ORDER BY occurred_at DESC) FILTER (WHERE browser IS NOT NULL))[1]";

    public async Task<ActivityReport> GetAsync(int hours, CancellationToken token = default)
    {
        hours = Math.Clamp(hours, 1, MaxHours);
        var report = new ActivityReport { Available = true, Hours = hours, Bucket = hours <= HourlyUpTo ? "hour" : "day" };

        await using var batch = database.Source.CreateBatch();

        Add(batch, hours,
            """
            SELECT count(*), count(*) FILTER (WHERE NOT succeeded),
                   count(DISTINCT (issuer, subject)) FILTER (WHERE issuer IS NOT NULL),
                   count(DISTINCT visitor) FILTER (WHERE issuer IS NULL)
            FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1)
            """);
        // Every hour or UTC day of the period, the quiet ones too, so the columns are a true time scale.
        Add(batch, hours,
            $"""
            SELECT start, count(id) FILTER (WHERE succeeded), count(id) FILTER (WHERE NOT succeeded)
            FROM generate_series(date_trunc('{report.Bucket}', now() - make_interval(hours => $1), 'UTC'), now(),
                                 interval '{(report.Bucket == "hour" ? 1 : 24)} hours') start
            LEFT JOIN udaped.activity_event
                   ON date_trunc('{report.Bucket}', occurred_at, 'UTC') = start AND occurred_at >= now() - make_interval(hours => $1)
            GROUP BY start ORDER BY start
            """);
        Add(batch, hours,
            $"""
            SELECT kind, count(*) FILTER (WHERE worked), count(*) FILTER (WHERE NOT worked)
            FROM (SELECT kind, {Actor} AS actor, bool_or(succeeded) AS worked
                  FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1)
                  GROUP BY 1, 2) attempts
            GROUP BY kind
            """);
        Add(batch, hours,
            $"""
            SELECT target, count(*) FILTER (WHERE succeeded), count(*) FILTER (WHERE NOT succeeded), count(DISTINCT {Actor})
            FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1) AND target IS NOT NULL
            GROUP BY target ORDER BY count(*) DESC LIMIT 12
            """);
        Add(batch, hours,
            $"""
            SELECT issuer, subject, (array_agg(email ORDER BY occurred_at DESC) FILTER (WHERE email IS NOT NULL))[1],
                   max(occurred_at), count(*), count(*) FILTER (WHERE NOT succeeded),
                   coalesce(array_agg(DISTINCT kind) FILTER (WHERE succeeded), '{"{}"}'),
                   coalesce(array_agg(DISTINCT kind) FILTER (WHERE NOT succeeded), '{"{}"}'),
                   {LastOrigin}
            FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1) AND issuer IS NOT NULL
            GROUP BY issuer, subject ORDER BY max(occurred_at) DESC LIMIT {Rows}
            """);
        // Visitors, one row per browser session, with the address the same browser first signed in with after its first
        // step here, if it did. One that signed out and went on as a visitor did not sign in afterwards.
        Add(batch, hours,
            $"""
            SELECT visitor,
                   (SELECT later.email FROM udaped.activity_event later
                    WHERE later.visitor = steps.visitor AND later.email IS NOT NULL AND later.occurred_at >= min(steps.occurred_at)
                    ORDER BY later.occurred_at LIMIT 1),
                   min(occurred_at), max(occurred_at), count(*), count(*) FILTER (WHERE NOT succeeded),
                   coalesce(array_agg(DISTINCT kind) FILTER (WHERE succeeded), '{"{}"}'),
                   coalesce(array_agg(DISTINCT kind) FILTER (WHERE NOT succeeded), '{"{}"}'),
                   {LastOrigin}
            FROM udaped.activity_event steps
            WHERE occurred_at >= now() - make_interval(hours => $1) AND issuer IS NULL AND visitor IS NOT NULL
            GROUP BY visitor ORDER BY max(occurred_at) DESC LIMIT {Rows}
            """);
        Add(batch, hours,
            $"""
            SELECT {StepColumns}
            FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1)
            ORDER BY occurred_at DESC, id DESC LIMIT {Rows}
            """);
        Add(batch, hours,
            $"""
            SELECT country, count(*), count(DISTINCT {Actor})
            FROM udaped.activity_event WHERE occurred_at >= now() - make_interval(hours => $1) AND country IS NOT NULL
            GROUP BY country ORDER BY count(DISTINCT {Actor}) DESC, count(*) DESC LIMIT 12
            """);

        await using var reader = await batch.ExecuteReaderAsync(token);

        if (await reader.ReadAsync(token))
        {
            report.Steps = (int)reader.GetInt64(0);
            report.Failed = (int)reader.GetInt64(1);
            report.ActivePeople = (int)reader.GetInt64(2);
            report.ActiveVisitors = (int)reader.GetInt64(3);
        }

        await reader.NextResultAsync(token);

        while (await reader.ReadAsync(token))
        {
            report.Timeline.Add(new ActivityBucket
            {
                Start = reader.GetFieldValue<DateTimeOffset>(0),
                Succeeded = (int)reader.GetInt64(1),
                Failed = (int)reader.GetInt64(2)
            });
        }

        await reader.NextResultAsync(token);
        var journey = new Dictionary<string, ActivityJourneyStep>();

        while (await reader.ReadAsync(token))
        {
            var kind = reader.GetString(0);
            journey[kind] = new ActivityJourneyStep { Kind = kind, Reached = (int)reader.GetInt64(1), Stuck = (int)reader.GetInt64(2) };
        }

        report.Journey = ActivityKinds.Journey
            .Select(kind => journey.GetValueOrDefault(kind) ?? new ActivityJourneyStep { Kind = kind })
            .ToList();

        await reader.NextResultAsync(token);

        while (await reader.ReadAsync(token))
        {
            report.Servers.Add(new ActivityServer
            {
                Host = reader.GetString(0),
                Succeeded = (int)reader.GetInt64(1),
                Failed = (int)reader.GetInt64(2),
                Callers = (int)reader.GetInt64(3)
            });
        }

        await reader.NextResultAsync(token);

        while (await reader.ReadAsync(token))
        {
            var reached = reader.GetFieldValue<string[]>(6);

            report.People.Add(new ActivityPerson
            {
                Country = reader.IsDBNull(8) ? null : reader.GetString(8),
                Browser = reader.IsDBNull(9) ? null : reader.GetString(9),
                Issuer = reader.GetString(0),
                Subject = reader.GetString(1),
                Email = reader.IsDBNull(2) ? null : reader.GetString(2),
                LastSeen = reader.GetFieldValue<DateTimeOffset>(3),
                Steps = (int)reader.GetInt64(4),
                Failed = (int)reader.GetInt64(5),
                Reached = reached.ToList(),
                Stuck = reader.GetFieldValue<string[]>(7).Except(reached).ToList()
            });
        }

        await reader.NextResultAsync(token);

        while (await reader.ReadAsync(token))
        {
            var reached = reader.GetFieldValue<string[]>(6);

            report.Visitors.Add(new ActivityPerson
            {
                Country = reader.IsDBNull(8) ? null : reader.GetString(8),
                Browser = reader.IsDBNull(9) ? null : reader.GetString(9),
                Visitor = reader.GetString(0),
                Email = reader.IsDBNull(1) ? null : reader.GetString(1),
                FirstSeen = reader.GetFieldValue<DateTimeOffset>(2),
                LastSeen = reader.GetFieldValue<DateTimeOffset>(3),
                Steps = (int)reader.GetInt64(4),
                Failed = (int)reader.GetInt64(5),
                Reached = reached.ToList(),
                Stuck = reader.GetFieldValue<string[]>(7).Except(reached).ToList()
            });
        }

        await reader.NextResultAsync(token);
        report.Recent = await ReadStepsAsync(reader, token);

        await reader.NextResultAsync(token);

        while (await reader.ReadAsync(token))
        {
            report.Countries.Add(new ActivityCountry { Code = reader.GetString(0), Steps = (int)reader.GetInt64(1), Callers = (int)reader.GetInt64(2) });
        }

        return report;
    }

    /// <summary>One person's latest steps, newest first.</summary>
    public async Task<List<ActivityStep>> GetPersonAsync(string issuer, string subject, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"""
            SELECT {StepColumns}
            FROM udaped.activity_event WHERE issuer = $1 AND subject = $2
            ORDER BY occurred_at DESC, id DESC LIMIT {Rows}
            """);
        command.Parameters.AddWithValue(issuer);
        command.Parameters.AddWithValue(subject);

        await using var reader = await command.ExecuteReaderAsync(token);

        return await ReadStepsAsync(reader, token);
    }

    /// <summary>The latest steps one browser session took without being signed in, newest first.</summary>
    public async Task<List<ActivityStep>> GetVisitorAsync(string visitor, CancellationToken token = default)
    {
        await using var command = database.Source.CreateCommand(
            $"""
            SELECT {StepColumns}
            FROM udaped.activity_event WHERE visitor = $1 AND issuer IS NULL
            ORDER BY occurred_at DESC, id DESC LIMIT {Rows}
            """);
        command.Parameters.AddWithValue(visitor);

        await using var reader = await command.ExecuteReaderAsync(token);

        return await ReadStepsAsync(reader, token);
    }

    private static void Add(NpgsqlBatch batch, int hours, string sql)
    {
        var command = new NpgsqlBatchCommand(sql);
        command.Parameters.AddWithValue(hours);
        batch.BatchCommands.Add(command);
    }

    private static async Task<List<ActivityStep>> ReadStepsAsync(NpgsqlDataReader reader, CancellationToken token)
    {
        var steps = new List<ActivityStep>();

        while (await reader.ReadAsync(token))
        {
            steps.Add(new ActivityStep
            {
                OccurredAt = reader.GetFieldValue<DateTimeOffset>(0),
                Email = reader.IsDBNull(1) ? null : reader.GetString(1),
                SignedIn = reader.GetBoolean(2),
                Kind = reader.GetString(3),
                Succeeded = reader.GetBoolean(4),
                Target = reader.IsDBNull(5) ? null : reader.GetString(5),
                Detail = reader.IsDBNull(6) ? null : reader.GetString(6),
                Visitor = reader.IsDBNull(7) ? null : reader.GetString(7),
                Country = reader.IsDBNull(8) ? null : reader.GetString(8),
                Browser = reader.IsDBNull(9) ? null : reader.GetString(9)
            });
        }

        return steps;
    }
}
