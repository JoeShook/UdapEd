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

    /// <summary>
    /// The public key as a JSON Web Key, with <c>iat</c> and, when the key has a date, <c>exp</c>. This is what
    /// gets registered at the other service.
    /// </summary>
    public string PublicJwk { get; set; } = "{}";

    /// <summary>
    /// The same public key as a PEM block, for a service that takes that: a certificate the key signed itself,
    /// which ends on <see cref="ExpiresAt"/>. A key made before UdapEd did that has the bare public key here.
    /// </summary>
    public string PublicPem { get; set; } = string.Empty;

    /// <summary>
    /// When the key expires. The date goes to the other service with the public key, and that service decides
    /// what the date means there; UdapEd warns ahead of it. Null only for a key made before every key had one.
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
