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
/// An identity service the app sends the user to before it asks a data holder for access, such as CLEAR or
/// ID.me. The list is the host's configuration; client credentials never leave the host.
/// </summary>
public class IdentityProviderInfo
{
    /// <summary>The key used in sign-in links.</summary>
    public string Name { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    /// <summary>The OpenID Connect issuer.</summary>
    public string Authority { get; set; } = string.Empty;

    /// <summary>Set when the app registers itself at this identity service with UDAP, in this community.</summary>
    public string? UdapCommunity { get; set; }
}

/// <summary>
/// How the app became a client of an identity service through UDAP Dynamic Client Registration. Shown to the
/// user; it holds nothing secret.
/// </summary>
public class IdentityProviderUdapRegistration
{
    public string Community { get; set; } = string.Empty;

    public string MetadataUrl { get; set; } = string.Empty;

    /// <summary>The trust anchor the identity service's signed metadata was validated against.</summary>
    public string? Anchor { get; set; }

    public string RegistrationEndpoint { get; set; } = string.Empty;

    public string TokenEndpoint { get; set; } = string.Empty;

    /// <summary>The app's own client certificate.</summary>
    public string? CertificateSubject { get; set; }

    public string? CertificateThumbprint { get; set; }

    /// <summary>The signed software statement that was posted.</summary>
    public string? SoftwareStatement { get; set; }

    public int RegistrationStatus { get; set; }

    public string? RegistrationResponse { get; set; }

    public string ClientId { get; set; } = string.Empty;

    public DateTime? RegisteredAtUtc { get; set; }

    public string? Error { get; set; }
}

/// <summary>The identity token the user's sign-in at an identity service produced.</summary>
public class IdentityProviderSignIn
{
    public string Name { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    /// <summary>The <c>iss</c> of the identity token.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>This app's client_id at the identity service: the <c>aud</c> of the identity token.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Set when the app registered itself with UDAP instead of using a client registered ahead of time.</summary>
    public IdentityProviderUdapRegistration? Udap { get; set; }

    public string? Subject { get; set; }

    /// <summary>The identity token as issued.</summary>
    public string IdToken { get; set; } = string.Empty;

    public DateTime? ExpiresAtUtc { get; set; }

    public DateTime SignedInAtUtc { get; set; }
}

/// <summary>What the host holds for this browser session: a sign-in, or why the last attempt failed.</summary>
public class IdentityProviderStatus
{
    public IdentityProviderSignIn? SignIn { get; set; }

    public string? Error { get; set; }
}

/// <summary>
/// The Authorization Extension Object that carries the user's identity token to a data holder in the client
/// assertion of a Pushed Authorization Request. The name and members follow the working draft
/// "UDAP JWT-Based Pushed Authorization Requests" and may change with it.
/// </summary>
public static class UserIdTokenExtension
{
    public const string Name = "udap-user-id-token";

    public const string Version = "1";

    public static string Json(string idToken, string? useCase = null)
    {
        var members = new Dictionary<string, string>
        {
            ["version"] = Version,
            ["id_token"] = idToken
        };

        if (!string.IsNullOrWhiteSpace(useCase))
        {
            members["use_case"] = useCase;
        }

        return System.Text.Json.JsonSerializer.Serialize(members);
    }
}
