#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using UdapEd.Shared.Model;

namespace UdapEd.Server;

/// <summary>Reads what this server runs on, for the Settings page and <c>GET /Infrastructure/Platform</c>.</summary>
public static class HostPlatform
{
    public static HostPlatformInfo Current { get; } = Read();

    private static HostPlatformInfo Read()
    {
#pragma warning disable SYSLIB5006 // SLH-DSA and composite ML-DSA are still marked experimental in .NET 10
        (string Name, bool Supported)[] families =
        [
            ("ML-DSA", MLDsa.IsSupported),
            ("ML-KEM", MLKem.IsSupported),
            ("SLH-DSA", SlhDsa.IsSupported),
            ("Composite ML-DSA", CompositeMLDsa.IsSupported)
        ];
#pragma warning restore SYSLIB5006

        return new HostPlatformInfo
        {
            OperatingSystem = RuntimeInformation.OSDescription.Trim(),
            Runtime = RuntimeInformation.FrameworkDescription,
            Cryptography = CryptographyLibrary(),
            PostQuantum = families.Where(family => family.Supported).Select(family => family.Name).ToList(),
            PostQuantumMissing = families.Where(family => !family.Supported).Select(family => family.Name).ToList()
        };
    }

    private static string CryptographyLibrary()
    {
        if (OperatingSystem.IsWindows()) return "Windows CNG";
        if (OperatingSystem.IsMacOS()) return "Apple CryptoKit / Security framework";
        try
        {
            return $"OpenSSL {FormatOpenSslVersion(SafeEvpPKeyHandle.OpenSslVersion)}";
        }
        catch (Exception e) when (e is PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return "OpenSSL (version unknown)";
        }
    }

    /// <summary>
    /// OpenSSL packs its version into one number. Since 3.0 that is 0xMNN00PP0: major, minor, patch.
    /// 0x30500050 is 3.5.5.
    /// </summary>
    public static string FormatOpenSslVersion(long version) =>
        $"{(version >> 28) & 0xF}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFF}";
}
