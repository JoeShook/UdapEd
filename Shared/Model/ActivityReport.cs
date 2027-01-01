#region (c) 2027 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>The steps UdapEd takes note of. <see cref="Journey"/> is the order a person normally takes them in.</summary>
public static class ActivityKinds
{
    public const string SignIn = "sign-in";
    public const string Discovery = "discovery";
    public const string Certificate = "certificate";
    public const string Registration = "registration";
    public const string IdentityProvider = "identity-provider";
    public const string Token = "token";
    public const string Data = "data";

    /// <summary>From finding a server to reading data from it.</summary>
    public static readonly IReadOnlyList<string> Journey = [Discovery, Certificate, Registration, Token, Data];

    public static string Title(string kind) => kind switch
    {
        SignIn => "Sign-in",
        Discovery => "Discovery",
        Certificate => "Certificate",
        Registration => "Registration",
        IdentityProvider => "Identity provider",
        Token => "Token",
        Data => "FHIR data",
        _ => kind
    };
}

/// <summary>What people did in UdapEd over a period, for its administrators.</summary>
public class ActivityReport
{
    /// <summary>False when this UdapEd keeps no activity: it has no database.</summary>
    public bool Available { get; set; }

    public int Hours { get; set; }

    public int Steps { get; set; }

    public int Failed { get; set; }

    /// <summary>Signed-in people who did something.</summary>
    public int ActivePeople { get; set; }

    /// <summary>Browser sessions that did something without signing in.</summary>
    public int ActiveVisitors { get; set; }

    /// <summary>"hour" or "day": the width of one <see cref="Timeline"/> entry.</summary>
    public string Bucket { get; set; } = "day";

    /// <summary>Every hour or UTC day of the period in order, those with no steps too.</summary>
    public List<ActivityBucket> Timeline { get; set; } = [];

    /// <summary>For each step of the journey, how many people and visitors got through it at least once.</summary>
    public List<ActivityJourneyStep> Journey { get; set; } = [];

    public List<ActivityServer> Servers { get; set; } = [];

    /// <summary>The signed-in people, the latest seen first.</summary>
    public List<ActivityPerson> People { get; set; } = [];

    public List<ActivityStep> Recent { get; set; } = [];
}

public class ActivityBucket
{
    public DateTimeOffset Start { get; set; }

    public int Succeeded { get; set; }

    public int Failed { get; set; }
}

public class ActivityJourneyStep
{
    public string Kind { get; set; } = string.Empty;

    /// <summary>People and visitors for whom the step worked at least once.</summary>
    public int Reached { get; set; }

    /// <summary>People and visitors who tried the step and for whom it never worked.</summary>
    public int Stuck { get; set; }
}

public class ActivityServer
{
    public string Host { get; set; } = string.Empty;

    public int Succeeded { get; set; }

    public int Failed { get; set; }

    /// <summary>People and visitors who called it.</summary>
    public int Callers { get; set; }
}

public class ActivityPerson
{
    public string Issuer { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public string? Email { get; set; }

    public DateTimeOffset LastSeen { get; set; }

    public int Steps { get; set; }

    public int Failed { get; set; }

    /// <summary>The kinds of step that worked for them at least once.</summary>
    public List<string> Reached { get; set; } = [];

    /// <summary>The kinds of step they tried that never worked: where they may need a hand.</summary>
    public List<string> Stuck { get; set; } = [];

    public string Name => string.IsNullOrEmpty(Email) ? Subject : Email!;
}

public class ActivityStep
{
    public DateTimeOffset OccurredAt { get; set; }

    /// <summary>The person's address, or empty for a visitor.</summary>
    public string? Email { get; set; }

    public bool SignedIn { get; set; }

    public string Kind { get; set; } = string.Empty;

    public bool Succeeded { get; set; }

    public string? Target { get; set; }

    public string? Detail { get; set; }
}
