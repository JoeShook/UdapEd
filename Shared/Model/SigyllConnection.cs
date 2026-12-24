#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>Whether this UdapEd is set up to call the Sigyll certificate service, and as whom.</summary>
public class SigyllConnectionStatus
{
    /// <summary>True when this server can keep a connection to Sigyll at all (it has a database, and an administrator asks).</summary>
    public bool Available { get; set; }

    /// <summary>False until the server has both Sigyll's address and its client id there: it never calls Sigyll before.</summary>
    public bool Configured { get; set; }

    public string? BaseAddress { get; set; }

    public string? ClientId { get; set; }
}

/// <summary>What an administrator saves: which Sigyll to call, and UdapEd's client id there.</summary>
public class SigyllConnectionSettings
{
    public string? BaseAddress { get; set; }

    /// <summary>May be empty: Sigyll's portal gives it when UdapEd's key is registered there.</summary>
    public string? ClientId { get; set; }
}

/// <summary>
/// What came of testing the connection: a token asked for, then one call that changes nothing. It never holds
/// a token, a signed request or a key.
/// </summary>
public class SigyllConnectionResult
{
    public bool Worked { get; set; }

    /// <summary>
    /// Null when it worked. Otherwise <c>setup</c> (nothing was sent: a setting or the key is missing),
    /// <c>token</c> (the token request) or <c>api</c> (the call with the token).
    /// </summary>
    public string? FailedStep { get; set; }

    /// <summary>The HTTP status Sigyll answered with; null when there was no answer.</summary>
    public int? Status { get; set; }

    /// <summary>Sigyll's error code, for example <c>invalid_client</c>.</summary>
    public string? Error { get; set; }

    /// <summary>What Sigyll said, or what is missing here.</summary>
    public string? Description { get; set; }

    /// <summary>The key id of the client key the token request was signed with.</summary>
    public string? KeyId { get; set; }

    /// <summary>What Sigyll lets UdapEd ask for, each as "profile in trust domain". Empty until its staff grant some.</summary>
    public List<string> Profiles { get; set; } = [];

    /// <summary>What was sent and what came back, in order, for whoever wants to see how the test worked.</summary>
    public List<SigyllExchange> Exchanges { get; set; } = [];
}
