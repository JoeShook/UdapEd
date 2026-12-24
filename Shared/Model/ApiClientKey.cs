#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>The public half of a key pair UdapEd signs with when it calls another service's API.</summary>
public class ApiClientKey
{
    public string KeyId { get; set; } = string.Empty;

    public string Algorithm { get; set; } = string.Empty;

    /// <summary>The public key as a JSON Web Key. This is what gets registered at the other service.</summary>
    public string PublicJwk { get; set; } = "{}";

    /// <summary>The same public key as a PEM block (SubjectPublicKeyInfo), for a service that takes that.</summary>
    public string PublicPem { get; set; } = string.Empty;

    /// <summary>
    /// When the administrator who made the key meant it to be replaced by. Null when no date was chosen.
    /// A key pair carries no end date itself: UdapEd warns from this date and keeps signing.
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>new, current or retired.</summary>
    public string State { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTimeOffset? ConfirmedAt { get; set; }

    public DateTimeOffset? RetiredAt { get; set; }
}

/// <summary>What the administration page shows for one API's client keys.</summary>
public class ApiClientKeys
{
    /// <summary>False when this UdapEd has nowhere to keep a private key; the reason is in <see cref="Problem"/>.</summary>
    public bool Available { get; set; }

    public string? Problem { get; set; }

    public List<ApiClientKey> Keys { get; set; } = [];
}
