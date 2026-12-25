namespace UdapEd.Server.Tests;

/// <summary>What a whole JWT looks like in text: a header and a payload, each a JSON object in base64url, with a dot after each.</summary>
/// <remarks>
/// "eyJ" alone is not enough to look for: a certificate or a request for one is base64 too, and now and then holds
/// those three letters by chance.
/// </remarks>
public static class JwtShape
{
    public const string Pattern = @"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.";
}
