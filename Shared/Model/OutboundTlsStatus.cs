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
/// How UdapEd's server protects its outbound connections, and the state of this session's
/// "Require hybrid post-quantum TLS" switch.
/// </summary>
public class OutboundTlsStatus
{
    /// <summary>What every outbound connection gets, for example "TLS 1.3 only".</summary>
    public string Mode { get; set; } = string.Empty;

    /// <summary>The session switch can be changed here.</summary>
    public bool SwitchAvailable { get; set; }

    /// <summary>The deployment requires hybrid post-quantum TLS for every session, so the switch is on and fixed.</summary>
    public bool SwitchLocked { get; set; }

    /// <summary>This session's HTTPS connections must use hybrid post-quantum key exchange.</summary>
    public bool HybridRequired { get; set; }

    /// <summary>Why the switch can't be used, or other detail worth showing.</summary>
    public string? Note { get; set; }

    public static OutboundTlsStatus NotAvailableHere => new()
    {
        Mode = "This device's TLS defaults",
        Note = "Outbound connections use this device's TLS stack, which can't be limited to hybrid post-quantum key exchange."
    };
}
