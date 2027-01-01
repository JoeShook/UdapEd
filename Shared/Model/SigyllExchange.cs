#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>
/// One request UdapEd sent to Sigyll, and what came back, made safe to show: a JWT appears as its decoded
/// header and claims without its signature, and the access token is never here.
/// </summary>
public class SigyllExchange
{
    /// <summary><c>token</c> (the token request) or <c>api</c> (the call with the token).</summary>
    public string Step { get; set; } = string.Empty;

    public string Method { get; set; } = string.Empty;

    public string Address { get; set; } = string.Empty;

    public List<SigyllField> RequestHeaders { get; set; } = [];

    /// <summary>The fields of a form body. Empty when the request has none.</summary>
    public List<SigyllField> Form { get; set; } = [];

    /// <summary>A JSON body, indented. Null when the request has none.</summary>
    public string? RequestBody { get; set; }

    /// <summary>The JWTs in the request and in the answer, decoded.</summary>
    public List<SigyllShownJwt> Jwts { get; set; } = [];

    /// <summary>Null when no answer came.</summary>
    public int? Status { get; set; }

    public List<SigyllField> ResponseHeaders { get; set; } = [];

    /// <summary>The answer's body, with the access token taken out.</summary>
    public string? ResponseBody { get; set; }

    /// <summary>Why no answer came, when none did.</summary>
    public string? Failure { get; set; }
}

public class SigyllField
{
    public string Name { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    /// <summary>The moment <see cref="Value"/> states, when it states one, so a page can say it in the reader's own time too.</summary>
    public DateTimeOffset? Time { get; set; }
}

/// <summary>A JWT as its decoded header and claims. The signature is left out, so this cannot be sent again.</summary>
public class SigyllShownJwt
{
    public const string Assertion = "assertion";
    public const string Proof = "proof";
    public const string AccessToken = "access-token";

    /// <summary><see cref="Assertion"/>, <see cref="Proof"/> or <see cref="AccessToken"/>.</summary>
    public string Kind { get; set; } = string.Empty;

    public string Header { get; set; } = string.Empty;

    public string Claims { get; set; } = string.Empty;
}
