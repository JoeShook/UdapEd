#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Npgsql;
using NpgsqlTypes;
using UdapEd.Server.Data;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tracking;

/// <summary>The <c>Activity</c> configuration.</summary>
public class ActivityOptions
{
    public const string Section = "Activity";

    /// <summary>How many days a row is kept.</summary>
    public int RetentionDays { get; set; } = 90;
}

/// <summary>One step a person took, as it is written down.</summary>
public sealed record ActivityEvent(
    DateTimeOffset OccurredAt,
    string? Issuer,
    string? Subject,
    string? Email,
    string? Visitor,
    string Kind,
    bool Succeeded,
    string? Target,
    string? Detail,
    string? Country = null,
    string? Browser = null);

/// <summary>
/// Takes note of what people do, for the administrators' activity page. Noting a step never waits on the database
/// and never fails the request it belongs to: steps queue in memory and a background writer stores them. When the
/// queue is full the newest are dropped.
/// </summary>
public sealed class ActivityLog
{
    private const int DetailLength = 200;

    private readonly Channel<ActivityEvent> _queue = Channel.CreateBounded<ActivityEvent>(
        new BoundedChannelOptions(2000) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });

    internal ChannelReader<ActivityEvent> Queue => _queue.Reader;

    /// <summary>
    /// Notes a step. <paramref name="target"/> is the address of the server it went to: only its host name is kept.
    /// <paramref name="visitorSession"/> tells visitors apart when nobody is signed in, and is kept only as a hash.
    /// </summary>
    public void Record(ClaimsPrincipal? who, string? visitorSession, string kind, bool succeeded, string? target = null, string? detail = null,
        string? country = null, string? browser = null)
    {
        var issuer = who?.FindFirst("iss")?.Value;
        var subject = who?.FindFirst("sub")?.Value;
        var signedIn = who?.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(issuer) && !string.IsNullOrEmpty(subject);

        _queue.Writer.TryWrite(new ActivityEvent(
            DateTimeOffset.UtcNow,
            signedIn ? issuer : null,
            signedIn ? subject : null,
            signedIn ? who!.FindFirst("email")?.Value : null,
            string.IsNullOrEmpty(visitorSession) ? null : VisitorMark(visitorSession),
            kind,
            succeeded,
            HostOf(target),
            detail == null ? null : Storable(detail),
            country,
            browser));
    }

    // Some of it is typed by visitors, so it is made into text the database takes: PostgreSQL has no NUL character,
    // and half of a character of two, which the cut can leave, cannot be encoded.
    private static string Storable(string detail) =>
        Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(detail.Length > DetailLength ? detail[..DetailLength] : detail)).Replace("\0", string.Empty);

    private static string VisitorMark(string session) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(session)), 0, 8);

    private static string? HostOf(string? target) =>
        string.IsNullOrWhiteSpace(target) ? null
        : Uri.TryCreate(target, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.Host.ToLowerInvariant()
        : null;
}

public static class ActivityExtensions
{
    /// <summary>Registers the activity log and its writer. They need UdapEd's database.</summary>
    public static void AddActivityLog(this WebApplicationBuilder builder)
    {
        builder.Services.Configure<ActivityOptions>(builder.Configuration.GetSection(ActivityOptions.Section));
        builder.Services.AddSingleton<ActivityLog>();
        builder.Services.AddSingleton<ActivityReportStore>();
        builder.Services.AddHostedService<ActivityWriter>();
    }

    /// <summary>Notes a step of whoever made this request. Does nothing in a UdapEd without a database.</summary>
    public static void RecordActivity(this HttpContext context, string kind, bool succeeded, string? target = null, string? detail = null) =>
        context.RecordActivity(context.User, kind, succeeded, target, detail);

    /// <summary>Notes a step of <paramref name="who"/>, for the moment of signing in, when the request has no user yet.</summary>
    public static void RecordActivity(this HttpContext context, ClaimsPrincipal? who, string kind, bool succeeded, string? target = null, string? detail = null)
    {
        if (context.RequestServices.GetService<ActivityLog>() is not { } log)
        {
            return;
        }

        string? session = null;

        try
        {
            session = context.Session.Id;
        }
        catch (InvalidOperationException)
        {
            // No session on this request: a visitor's step is then counted without telling visitors apart.
        }

        log.Record(who, session, kind, succeeded, target, detail,
            RequestOrigin.Country(context.Request), RequestOrigin.Browser(context.Request.Headers.UserAgent));
    }
}

/// <summary>Stores queued steps a batch at a time, and once a day removes the ones past their retention.</summary>
public sealed class ActivityWriter(
    ActivityLog log,
    UdapEdDataSource database,
    Microsoft.Extensions.Options.IOptions<ActivityOptions> options,
    ILogger<ActivityWriter> logger) : BackgroundService
{
    private const int BatchSize = 100;
    private static readonly TimeSpan PruneEvery = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<ActivityEvent>(BatchSize);
        var nextPrune = DateTimeOffset.UtcNow;

        try
        {
            while (await log.Queue.WaitToReadAsync(stoppingToken))
            {
                while (batch.Count < BatchSize && log.Queue.TryRead(out var step))
                {
                    batch.Add(step);
                }

                try
                {
                    await StoreAsync(batch, stoppingToken);

                    if (DateTimeOffset.UtcNow >= nextPrune)
                    {
                        nextPrune = DateTimeOffset.UtcNow + PruneEvery;
                        await PruneAsync(stoppingToken);
                    }
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    // Any failure: one that left this method would stop the whole server.
                    logger.LogWarning(ex, "Could not store {Count} activity rows; they are dropped", batch.Count);
                }

                batch.Clear();
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping.
        }
    }

    private async Task StoreAsync(List<ActivityEvent> steps, CancellationToken token)
    {
        await using var command = database.Source.CreateCommand(
            """
            INSERT INTO udaped.activity_event (occurred_at, issuer, subject, email, visitor, kind, succeeded, target, detail, country, browser)
            SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::boolean[], $8::text[], $9::text[],
                                 $10::text[], $11::text[])
            """);

        command.Parameters.AddWithValue(steps.Select(step => step.OccurredAt).ToArray());
        AddTexts(command, steps, step => step.Issuer);
        AddTexts(command, steps, step => step.Subject);
        AddTexts(command, steps, step => step.Email);
        AddTexts(command, steps, step => step.Visitor);
        AddTexts(command, steps, step => step.Kind);
        command.Parameters.AddWithValue(steps.Select(step => step.Succeeded).ToArray());
        AddTexts(command, steps, step => step.Target);
        AddTexts(command, steps, step => step.Detail);
        AddTexts(command, steps, step => step.Country);
        AddTexts(command, steps, step => step.Browser);

        await command.ExecuteNonQueryAsync(token);
    }

    private static void AddTexts(NpgsqlCommand command, List<ActivityEvent> steps, Func<ActivityEvent, string?> value) =>
        command.Parameters.Add(new NpgsqlParameter
        {
            Value = steps.Select(value).ToArray(),
            NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text
        });

    private async Task PruneAsync(CancellationToken token)
    {
        await using var command = database.Source.CreateCommand(
            "DELETE FROM udaped.activity_event WHERE occurred_at < now() - make_interval(days => $1)");
        command.Parameters.AddWithValue(Math.Max(1, options.Value.RetentionDays));

        var removed = await command.ExecuteNonQueryAsync(token);

        if (removed > 0)
        {
            logger.LogInformation("Removed {Count} activity rows past {Days} days", removed, options.Value.RetentionDays);
        }
    }
}

/// <summary>
/// Notes the action as a step once it has answered, for actions whose status code says whether it worked.
/// Actions that answer 200 with a failure inside call <see cref="ActivityExtensions.RecordActivity(HttpContext, string, bool, string?, string?)"/> themselves.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class NotesActivityAttribute(string kind, string? detail = null) : Microsoft.AspNetCore.Mvc.Filters.ActionFilterAttribute
{
    /// <summary>The session entry that holds the address of the server the action calls, when it calls one.</summary>
    public string? TargetSessionKey { get; set; }

    /// <summary>The argument that names the server the action calls, when the request does: an address or a <see cref="SearchForm"/>.</summary>
    public string? TargetArgument { get; set; }

    public override void OnActionExecuting(Microsoft.AspNetCore.Mvc.Filters.ActionExecutingContext context)
    {
        if (TargetArgument != null && context.ActionArguments.TryGetValue(TargetArgument, out var argument))
        {
            context.HttpContext.Items[typeof(NotesActivityAttribute)] = argument is SearchForm form ? form.Url : argument as string;
        }
    }

    /// <summary>An action that throws has no result to execute, so its failure is noted here.</summary>
    public override void OnActionExecuted(Microsoft.AspNetCore.Mvc.Filters.ActionExecutedContext context)
    {
        if (context.Exception != null && !context.ExceptionHandled)
        {
            Note(context.HttpContext, false);
        }
    }

    public override void OnResultExecuted(Microsoft.AspNetCore.Mvc.Filters.ResultExecutedContext context) =>
        Note(context.HttpContext, context.Exception == null && context.HttpContext.Response.StatusCode < 400);

    private void Note(HttpContext http, bool succeeded)
    {
        var target = TargetSessionKey == null
            ? http.Items[typeof(NotesActivityAttribute)] as string
            : http.Session.GetString(TargetSessionKey);

        http.RecordActivity(kind, succeeded, target, detail);
    }
}
