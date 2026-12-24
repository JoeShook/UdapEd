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
using UdapEd.Shared.Model;

namespace UdapEd.Server;

/// <summary>
/// The "Tls" settings for every connection UdapEd's server makes to FHIR, authorization and other servers.
/// </summary>
public sealed class OutboundTlsOptions
{
    /// <summary>Allow TLS 1.3 only.</summary>
    public bool Tls13Only { get; set; }

    /// <summary>
    /// Require the hybrid post-quantum key exchange X25519MLKEM768 (TLS 1.3 only) for every session, so recorded
    /// traffic can't be decrypted later with a quantum computer. A server that can't negotiate it is refused.
    /// </summary>
    /// <remarks>
    /// .NET has no API for TLS key-exchange groups: on Linux OpenSSL chooses them. The container's entrypoint points
    /// OPENSSL_CONF at a configuration that allows only X25519MLKEM768 when Tls__RequireHybridPqc is true, and
    /// <see cref="OutboundTls.Verify"/> stops the server at startup unless that took effect. OpenSSL before 3.5
    /// ignores the unknown group name and silently falls back to classical key exchange, so the check is not optional.
    /// </remarks>
    public bool RequireHybridPqc { get; set; }

    /// <summary>
    /// The starting state of the per-session "Require hybrid post-quantum TLS" switch on the Settings page.
    /// </summary>
    public bool HybridPqcByDefault { get; set; }

    /// <summary>The OpenSSL configuration that allows only <see cref="OutboundTls.HybridGroup"/>.</summary>
    public string HybridPqcConfig { get; set; } = "/etc/ssl/udaped-hybrid-pqc.cnf";
}

/// <summary>
/// Applies <see cref="OutboundTlsOptions"/> to the HTTP handlers UdapEd's server creates, including the ones it creates
/// by hand rather than through IHttpClientFactory, and keeps the per-session hybrid post-quantum switch. Which
/// addresses those handlers may connect to is the business of <see cref="Services.Outbound.PublicAddressGuard"/>.
/// </summary>
public static class OutboundTls
{
    public const string HybridGroup = "X25519MLKEM768";

    private const string SessionKey = "OUTBOUND_TLS_HYBRID_PQC";

    public static OutboundTlsOptions Options { get; private set; } = new();

    public static IHttpContextAccessor? HttpContextAccessor { get; set; }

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
    /// For handlers created by hand: applies the settings and puts the session's hybrid post-quantum switch in front.
    /// Clients from IHttpClientFactory get the switch from <see cref="HybridPqcHandlerFilter"/>. Call it through
    /// <see cref="Services.Outbound.PublicAddressGuard.Pipeline"/>, which also keeps the connection away from
    /// UdapEd's own network.
    /// </summary>
    public static HttpMessageHandler Pipeline(HttpMessageHandler primary) =>
        new HybridPqcSwitchHandler { InnerHandler = Apply(primary) };

    /// <summary>
    /// Stops the server when hybrid PQC is required for every session but the runtime can't enforce it.
    /// </summary>
    public static string Verify()
    {
        if (!Options.RequireHybridPqc)
        {
            return Options.Tls13Only ? "Outbound TLS: TLS 1.3 only" : "Outbound TLS: system defaults";
        }

        var conf = Environment.GetEnvironmentVariable("OPENSSL_CONF");
        var problem = HybridConfigProblem(conf);
        if (problem != null)
        {
            throw new InvalidOperationException(
                $"Tls:RequireHybridPqc is set, but {problem} " +
                "Set Tls__RequireHybridPqc=true in the environment so the container's entrypoint selects the hybrid PQC configuration.");
        }

        return $"Outbound TLS: TLS 1.3 with hybrid post-quantum key exchange only ({HybridGroup}, OpenSSL configuration {conf})";
    }

    /// <summary>Null when this process's TLS is limited to <see cref="HybridGroup"/> by <paramref name="conf"/>.</summary>
    public static string? HybridConfigProblem(string? conf)
    {
        if (!OperatingSystem.IsLinux() || !MLKem.IsSupported)
        {
            return "this runtime has no ML-KEM (it needs Linux with OpenSSL 3.5 or later), so connections would fall back to classical key exchange.";
        }

        if (string.IsNullOrEmpty(conf) || !File.Exists(conf) ||
            !File.ReadLines(conf).Any(line => line.Replace(" ", "").Equals($"Groups={HybridGroup}", StringComparison.Ordinal)))
        {
            return $"OPENSSL_CONF ({conf ?? "unset"}) does not restrict TLS to {HybridGroup}.";
        }

        return null;
    }

    /// <summary>Null when the per-session switch can work here: the hybrid-only forwarder can be started.</summary>
    public static string? SessionSwitchProblem()
    {
        if (Options.RequireHybridPqc)
        {
            return null;
        }

        if (!OperatingSystem.IsLinux() || !MLKem.IsSupported)
        {
            return "This server's TLS library has no ML-KEM (it needs Linux with OpenSSL 3.5 or later, as in the Alpine image).";
        }

        return File.Exists(Options.HybridPqcConfig) ? null : $"The hybrid-only OpenSSL configuration {Options.HybridPqcConfig} is missing.";
    }

    /// <summary>
    /// This request's HTTPS connections must go through the hybrid-only forwarder. False when the whole process is
    /// already hybrid-only (<see cref="OutboundTlsOptions.RequireHybridPqc"/>).
    /// </summary>
    public static bool HybridRequiredForCurrentSession()
    {
        if (Options.RequireHybridPqc)
        {
            return false;
        }

        return SessionValue(HttpContextAccessor?.HttpContext) ?? Options.HybridPqcByDefault;
    }

    public static OutboundTlsStatus Status(HttpContext? context)
    {
        if (Options.RequireHybridPqc)
        {
            return new OutboundTlsStatus
            {
                Mode = $"TLS 1.3 with hybrid post-quantum key exchange ({HybridGroup}) only, for every session",
                SwitchLocked = true,
                HybridRequired = true,
                Note = "Required by this deployment (Tls__RequireHybridPqc)."
            };
        }

        var mlKem = OperatingSystem.IsLinux() && MLKem.IsSupported;
        var mode = (Options.Tls13Only ? "TLS 1.3 only" : "System TLS defaults") +
                   (mlKem ? $"; hybrid post-quantum key exchange ({HybridGroup}) when the server supports it" : "");

        var problem = SessionSwitchProblem() ?? HybridPqcForwarder.Problem;
        return new OutboundTlsStatus
        {
            Mode = mode,
            SwitchAvailable = problem == null,
            HybridRequired = problem == null && (SessionValue(context) ?? Options.HybridPqcByDefault),
            Note = problem
        };
    }

    public static void SetSessionValue(HttpContext context, bool required) =>
        context.Session.SetString(SessionKey, required ? "true" : "false");

    private static bool? SessionValue(HttpContext? context)
    {
        try
        {
            return context?.Session.GetString(SessionKey) switch
            {
                "true" => true,
                "false" => false,
                _ => null
            };
        }
        catch (InvalidOperationException)
        {
            // No session on this request (for example a health check).
            return null;
        }
    }
}
