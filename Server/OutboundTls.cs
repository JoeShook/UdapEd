#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Authentication;
using System.Security.Cryptography;

namespace UdapEd.Server;

/// <summary>
/// The "Tls" settings for every connection UdapEd's server makes to FHIR, authorization and other servers.
/// </summary>
public sealed class OutboundTlsOptions
{
    /// <summary>Allow TLS 1.3 only.</summary>
    public bool Tls13Only { get; set; }

    /// <summary>
    /// Require the hybrid post-quantum key exchange X25519MLKEM768 (TLS 1.3 only), so recorded traffic can't be
    /// decrypted later with a quantum computer. A server that can't negotiate it is refused.
    /// </summary>
    /// <remarks>
    /// .NET has no API for TLS key-exchange groups: on Linux OpenSSL chooses them. The container's entrypoint points
    /// OPENSSL_CONF at a configuration that allows only X25519MLKEM768 when Tls__RequireHybridPqc is true, and
    /// <see cref="OutboundTls.Verify"/> stops the server at startup unless that took effect. OpenSSL before 3.5
    /// ignores the unknown group name and silently falls back to classical key exchange, so the check is not optional.
    /// </remarks>
    public bool RequireHybridPqc { get; set; }
}

/// <summary>
/// Applies <see cref="OutboundTlsOptions"/> to the HTTP handlers UdapEd's server creates, including the ones it creates
/// by hand rather than through IHttpClientFactory.
/// </summary>
public static class OutboundTls
{
    public const string HybridGroup = "X25519MLKEM768";

    public static OutboundTlsOptions Options { get; private set; } = new();

    public static void Configure(OutboundTlsOptions options) => Options = options;

    /// <summary>Restricts the handler to TLS 1.3 when the settings ask for it (hybrid PQC implies TLS 1.3).</summary>
    public static T Apply<T>(T handler) where T : HttpMessageHandler
    {
        if (!Options.Tls13Only && !Options.RequireHybridPqc)
        {
            return handler;
        }

        switch (handler)
        {
            case SocketsHttpHandler sockets:
                sockets.SslOptions.EnabledSslProtocols = SslProtocols.Tls13;
                break;
            case HttpClientHandler client:
                client.SslProtocols = SslProtocols.Tls13;
                break;
        }

        return handler;
    }

    /// <summary>
    /// Stops the server when hybrid PQC is required but the runtime can't enforce it: no ML-KEM in the TLS library
    /// (OpenSSL before 3.5, or not Linux), or OPENSSL_CONF not pointing at a configuration that allows only
    /// <see cref="HybridGroup"/>.
    /// </summary>
    public static string Verify()
    {
        if (!Options.RequireHybridPqc)
        {
            return Options.Tls13Only ? "Outbound TLS: TLS 1.3 only" : "Outbound TLS: system defaults";
        }

        if (!OperatingSystem.IsLinux() || !MLKem.IsSupported)
        {
            throw new InvalidOperationException(
                "Tls:RequireHybridPqc is set, but this runtime has no ML-KEM (it needs Linux with OpenSSL 3.5 or later), " +
                "so connections would fall back to classical key exchange. Run the Alpine image or turn the setting off.");
        }

        var conf = Environment.GetEnvironmentVariable("OPENSSL_CONF");
        if (string.IsNullOrEmpty(conf) || !File.Exists(conf) ||
            !File.ReadLines(conf).Any(line => line.Replace(" ", "").Equals($"Groups={HybridGroup}", StringComparison.Ordinal)))
        {
            throw new InvalidOperationException(
                $"Tls:RequireHybridPqc is set, but OPENSSL_CONF ({conf ?? "unset"}) does not restrict TLS to {HybridGroup}. " +
                "Set Tls__RequireHybridPqc=true in the environment so the container's entrypoint selects the hybrid PQC configuration.");
        }

        return $"Outbound TLS: TLS 1.3 with hybrid post-quantum key exchange only ({HybridGroup}, OpenSSL configuration {conf})";
    }
}
