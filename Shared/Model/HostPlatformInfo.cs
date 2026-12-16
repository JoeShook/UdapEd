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
/// What UdapEd's server runs on, as far as its cryptography goes: the operating system, the .NET runtime, the
/// library .NET does its cryptography with, and which post-quantum algorithms that library offers.
/// </summary>
public class HostPlatformInfo
{
    public string OperatingSystem { get; set; } = string.Empty;

    public string Runtime { get; set; } = string.Empty;

    /// <summary>For example "OpenSSL 3.5.5" on Linux.</summary>
    public string Cryptography { get; set; } = string.Empty;

    /// <summary>The post-quantum algorithm families the server can use. On Linux they need OpenSSL 3.5 or newer.</summary>
    public List<string> PostQuantum { get; set; } = [];

    /// <summary>The post-quantum algorithm families the server lacks.</summary>
    public List<string> PostQuantumMissing { get; set; } = [];

    /// <summary>One line: which post-quantum families work on the server.</summary>
    public string PostQuantumSummary =>
        PostQuantumMissing.Count == 0 ? "All available"
        : PostQuantum.Count == 0 ? "Not available"
        : $"{string.Join(", ", PostQuantum)} only";
}
