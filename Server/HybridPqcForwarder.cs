#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Http;
using Serilog;
using UdapEd.Server.Services.Outbound;

namespace UdapEd.Server;

/// <summary>
/// Makes the per-session "Require hybrid post-quantum TLS" switch possible.
/// </summary>
/// <remarks>
/// OpenSSL reads its configuration once per process and .NET has no per-connection API for key-exchange groups, so
/// one process can't mix hybrid-only and ordinary connections. UdapEd's server therefore starts a second copy of itself
/// in forwarder mode, with OPENSSL_CONF limiting TLS to TLS 1.3 and X25519MLKEM768. A session with the switch on sends
/// its HTTPS requests to that process over loopback (plain HTTP inside the container, guarded by a random token), and
/// the forwarder makes the real connection, so a server that can't negotiate the hybrid group is refused.
/// </remarks>
public static class HybridPqcForwarder
{
    public const string ModeArgument = "--hybrid-pqc-forwarder";

    private const string PortVariable = "UDAPED_PQC_FORWARDER_PORT";
    private const string TokenVariable = "UDAPED_PQC_FORWARDER_TOKEN";
    private const string TokenHeader = "X-UdapEd-Forward-Token";
    private const string TargetHeader = "X-UdapEd-Forward-To";
    private const string FollowRedirectsHeader = "X-UdapEd-Follow-Redirects";
    private const string DecompressHeader = "X-UdapEd-Decompress";
    private const string FinalUriHeader = "X-UdapEd-Final-Uri";
    private const string ErrorHeader = "X-UdapEd-Forward-Error";
    private const string ErrorKindHeader = "X-UdapEd-Forward-Error-Kind";
    private const string AddressRefused = "address";
    private const string LogPrefix = "[hybrid-pqc-forwarder] ";

    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "TE", "Trailer"
    };

    // ---- In UdapEd's server ----

    private static Process? _process;
    private static int _port;
    private static string _token = string.Empty;
    private static volatile string? _problem = "the hybrid post-quantum forwarder has not been started.";

    private static readonly HttpMessageInvoker Loopback = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None,
        UseCookies = false
    });

    /// <summary>Null when the forwarder is running and answering.</summary>
    public static string? Problem => _problem;

    /// <summary>Starts the forwarder process. Readiness is checked in the background.</summary>
    /// <param name="allowPrivateAddresses">
    /// The "Outbound:AllowPrivateAddresses" setting. The forwarder makes the real connection for a session that
    /// requires hybrid post-quantum TLS, so it is the forwarder that keeps the outbound address guard there.
    /// </param>
    public static void Start(string opensslConfig, bool allowPrivateAddresses)
    {
        _token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        _port = FreeLoopbackPort();

        var processPath = Environment.ProcessPath ?? "dotnet";
        var start = new ProcessStartInfo(processPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        if (Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            start.ArgumentList.Add(typeof(HybridPqcForwarder).Assembly.Location);
        }

        start.ArgumentList.Add(ModeArgument);
        start.Environment["OPENSSL_CONF"] = opensslConfig;
        start.Environment[PortVariable] = _port.ToString();
        start.Environment[TokenVariable] = _token;
        start.Environment[OutboundOptions.AllowPrivateAddressesVariable] = allowPrivateAddresses ? "true" : "false";
        foreach (var name in new[] { "ASPNETCORE_URLS", "ASPNETCORE_HTTP_PORTS", "ASPNETCORE_HTTPS_PORTS", "HTTP_PORTS", "HTTPS_PORTS" })
        {
            start.Environment.Remove(name);
        }

        _problem = "the hybrid post-quantum forwarder is starting.";
        _process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the hybrid post-quantum forwarder.");
        _process.OutputDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine(LogPrefix + e.Data); };
        _process.ErrorDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine(LogPrefix + e.Data); };
        _process.BeginOutputReadLine();
        _process.BeginErrorReadLine();
        _process.EnableRaisingEvents = true;
        _process.Exited += (_, _) =>
        {
            _problem = $"the hybrid post-quantum forwarder stopped (exit code {_process.ExitCode}).";
            Log.Error("Hybrid post-quantum forwarder stopped with exit code {ExitCode}", _process.ExitCode);
        };

        _ = WaitUntilReadyAsync();
    }

    public static void Stop()
    {
        try
        {
            if (_process is { HasExited: false })
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // Already gone.
        }
    }

    private static async Task WaitUntilReadyAsync()
    {
        for (var attempt = 0; attempt < 60 && _process is { HasExited: false }; attempt++)
        {
            try
            {
                using var probe = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{_port}/__health");
                probe.Headers.Add(TokenHeader, _token);
                using var response = await Loopback.SendAsync(probe, CancellationToken.None);
                if (response.IsSuccessStatusCode)
                {
                    _problem = null;
                    Log.Information("Hybrid post-quantum forwarder ready on 127.0.0.1:{Port}", _port);
                    return;
                }
            }
            catch (HttpRequestException)
            {
                // Not listening yet.
            }

            await Task.Delay(500);
        }

        if (_process is { HasExited: false })
        {
            _problem = "the hybrid post-quantum forwarder did not answer within 30 seconds.";
        }

        Log.Error("Hybrid post-quantum forwarder is not available: {Problem}", _problem);
    }

    /// <summary>Sends <paramref name="request"/> through the forwarder, honoring the primary handler's settings.</summary>
    internal static async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, HttpMessageHandler? primary, CancellationToken cancellationToken)
    {
        var target = request.RequestUri!;
        var problem = _problem;
        if (problem != null)
        {
            throw new HttpRequestException(
                $"This session requires hybrid post-quantum TLS, but {problem} {target.Host} was not contacted.");
        }

        var (followRedirects, decompress, mutualTls) = Inspect(primary);
        if (mutualTls)
        {
            throw new HttpRequestException(
                $"This session requires hybrid post-quantum TLS, which doesn't cover mutual TLS yet. {target.Host} was not contacted. " +
                "Turn off \"Require hybrid post-quantum TLS\" in Settings to use mTLS.");
        }

        var forward = new HttpRequestMessage(request.Method, $"http://127.0.0.1:{_port}/")
        {
            Version = HttpVersion.Version11,
            Content = request.Content
        };

        foreach (var header in request.Headers)
        {
            if (!HopByHop.Contains(header.Key))
            {
                forward.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        forward.Headers.TryAddWithoutValidation(TokenHeader, _token);
        forward.Headers.TryAddWithoutValidation(TargetHeader, target.AbsoluteUri);
        forward.Headers.TryAddWithoutValidation(FollowRedirectsHeader, followRedirects ? "true" : "false");
        forward.Headers.TryAddWithoutValidation(DecompressHeader, decompress ? "true" : "false");

        var response = await Loopback.SendAsync(forward, cancellationToken);

        if (response.Headers.TryGetValues(ErrorHeader, out var errors))
        {
            var kind = response.Headers.TryGetValues(ErrorKindHeader, out var kinds) ? kinds.FirstOrDefault() : null;
            var detail = errors.FirstOrDefault();
            response.Dispose();

            if (kind == AddressRefused)
            {
                throw new OutboundAddressRefusedException(detail ?? target.Host);
            }

            throw new HttpRequestException(kind == "tls"
                ? $"{target.Host} could not negotiate hybrid post-quantum TLS (TLS 1.3 with {OutboundTls.HybridGroup}), which this session requires. " +
                  $"Turn off \"Require hybrid post-quantum TLS\" in Settings to connect with classical key exchange. ({detail})"
                : $"{target.Host}: {detail}");
        }

        if (response.Headers.TryGetValues(FinalUriHeader, out var finals) &&
            Uri.TryCreate(finals.FirstOrDefault(), UriKind.Absolute, out var final))
        {
            request.RequestUri = final;
        }

        response.Headers.Remove(FinalUriHeader);
        response.RequestMessage = request;
        return response;
    }

    private static (bool FollowRedirects, bool Decompress, bool MutualTls) Inspect(HttpMessageHandler? primary) => primary switch
    {
        HttpClientHandler h => (
            h.AllowAutoRedirect,
            h.AutomaticDecompression != DecompressionMethods.None,
            (h.ClientCertificateOptions == ClientCertificateOption.Manual && h.ClientCertificates.Count > 0) ||
            h.ServerCertificateCustomValidationCallback != null),
        SocketsHttpHandler s => (
            s.AllowAutoRedirect,
            s.AutomaticDecompression != DecompressionMethods.None,
            s.SslOptions.ClientCertificates?.Count > 0 ||
            s.SslOptions.LocalCertificateSelectionCallback != null ||
            s.SslOptions.RemoteCertificateValidationCallback != null),
        _ => (true, false, false)
    };

    private static int FreeLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    // ---- In the forwarder process ----

    /// <summary>Runs this process as the hybrid-only forwarder. Returns the exit code.</summary>
    public static async Task<int> RunAsync()
    {
        var problem = OutboundTls.HybridConfigProblem(Environment.GetEnvironmentVariable("OPENSSL_CONF"));
        if (problem != null)
        {
            Console.Error.WriteLine($"Refusing to forward: {problem}");
            return 1;
        }

        var port = int.Parse(Environment.GetEnvironmentVariable(PortVariable) ?? throw new InvalidOperationException($"{PortVariable} is not set"));
        var token = Environment.GetEnvironmentVariable(TokenVariable) ?? throw new InvalidOperationException($"{TokenVariable} is not set");

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(options => options.SingleLine = true);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, port));

        // Without the setting the guard is on: this process must never be the way around it.
        var allowPrivateAddresses = bool.TryParse(
            Environment.GetEnvironmentVariable(OutboundOptions.AllowPrivateAddressesVariable), out var allowed) && allowed;
        var guard = new PublicAddressGuard(allowPrivateAddresses ? null : PublicAddressGuard.PublicOnly);

        var app = builder.Build();
        var clients = new ConcurrentDictionary<(bool, bool), HttpMessageInvoker>();
        app.Run(context => ForwardAsync(context, token, clients, guard));

        Console.WriteLine($"Listening on 127.0.0.1:{port}; outbound TLS 1.3 with {OutboundTls.HybridGroup} only");
        await app.RunAsync();
        return 0;
    }

    private static async Task ForwardAsync(
        HttpContext context, string token, ConcurrentDictionary<(bool, bool), HttpMessageInvoker> clients, PublicAddressGuard guard)
    {
        var presented = Encoding.UTF8.GetBytes(context.Request.Headers[TokenHeader].ToString());
        if (!CryptographicOperations.FixedTimeEquals(presented, Encoding.UTF8.GetBytes(token)))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        if (context.Request.Path == "/__health")
        {
            await context.Response.WriteAsync("ok");
            return;
        }

        if (!Uri.TryCreate(context.Request.Headers[TargetHeader].ToString(), UriKind.Absolute, out var target) ||
            target.Scheme != Uri.UriSchemeHttps)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        var followRedirects = context.Request.Headers[FollowRedirectsHeader] == "true";
        var decompress = context.Request.Headers[DecompressHeader] == "true";

        using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method), target);
        if (context.Request.ContentLength > 0 || context.Request.Headers.TransferEncoding.Count > 0)
        {
            request.Content = new StreamContent(context.Request.Body);
        }

        foreach (var header in context.Request.Headers)
        {
            if (HopByHop.Contains(header.Key) || IsControlHeader(header.Key))
            {
                continue;
            }

            var values = header.Value.ToArray();
            if (!request.Headers.TryAddWithoutValidation(header.Key, values))
            {
                request.Content?.Headers.TryAddWithoutValidation(header.Key, values);
            }
        }

        var client = clients.GetOrAdd((followRedirects, decompress), key => new HttpMessageInvoker(guard.Protect(new SocketsHttpHandler
        {
            SslOptions = { EnabledSslProtocols = SslProtocols.Tls13 },
            AllowAutoRedirect = key.Item1,
            AutomaticDecompression = key.Item2 ? DecompressionMethods.All : DecompressionMethods.None,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        })));

        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, context.RequestAborted);
        }
        catch (HttpRequestException ex)
        {
            // A refusal travels back as the host that was refused, to be reported in the same words as elsewhere.
            var refused = OutboundAddressRefusedException.In(ex);
            var kind = refused != null ? AddressRefused : IsTlsFailure(ex) ? "tls" : "connect";
            var detail = refused != null ? Printable(refused.Host) : Describe(ex);
            Console.WriteLine($"{request.Method} {target.Host} refused ({kind}): {detail}");
            context.Response.StatusCode = StatusCodes.Status502BadGateway;
            context.Response.Headers[ErrorKindHeader] = kind;
            context.Response.Headers[ErrorHeader] = detail;
            return;
        }

        using (response)
        {
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers)
            {
                if (!HopByHop.Contains(header.Key))
                {
                    context.Response.Headers[header.Key] = header.Value.ToArray();
                }
            }

            foreach (var header in response.Content.Headers)
            {
                context.Response.Headers[header.Key] = header.Value.ToArray();
            }

            if (response.RequestMessage?.RequestUri is { } final)
            {
                context.Response.Headers[FinalUriHeader] = final.AbsoluteUri;
            }

            Console.WriteLine($"{request.Method} {target.Host} -> {(int)response.StatusCode} over TLS 1.3 with {OutboundTls.HybridGroup}");
            await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
        }
    }

    private static bool IsControlHeader(string name) =>
        name.Equals(TokenHeader, StringComparison.OrdinalIgnoreCase) ||
        name.Equals(TargetHeader, StringComparison.OrdinalIgnoreCase) ||
        name.Equals(FollowRedirectsHeader, StringComparison.OrdinalIgnoreCase) ||
        name.Equals(DecompressHeader, StringComparison.OrdinalIgnoreCase);

    private static bool IsTlsFailure(Exception ex)
    {
        for (Exception? e = ex; e != null; e = e.InnerException)
        {
            if (e is AuthenticationException)
            {
                return true;
            }
        }

        return false;
    }

    private static string Describe(Exception ex)
    {
        var parts = new List<string>();
        for (Exception? e = ex; e != null; e = e.InnerException)
        {
            parts.Add(e.Message);
        }

        return Printable(string.Join(" -> ", parts.Distinct()));
    }

    /// <summary>What can go in a response header: printable ASCII, at most 400 characters.</summary>
    private static string Printable(string text)
    {
        var safe = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            safe.Append(c is >= ' ' and <= '~' ? c : ' ');
        }

        return safe.Length > 400 ? safe.ToString(0, 400) : safe.ToString();
    }
}

/// <summary>
/// Sends a request through <see cref="HybridPqcForwarder"/> when the current session requires hybrid post-quantum TLS
/// and the request is HTTPS; otherwise passes it on unchanged. Plain HTTP (CRL and AIA downloads) is not affected.
/// </summary>
public sealed class HybridPqcSwitchHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is not { Scheme: "https" } || !OutboundTls.HybridRequiredForCurrentSession())
        {
            return base.SendAsync(request, cancellationToken);
        }

        var primary = InnerHandler;
        while (primary is DelegatingHandler delegating)
        {
            primary = delegating.InnerHandler;
        }

        return HybridPqcForwarder.SendAsync(request, primary, cancellationToken);
    }
}

/// <summary>
/// Adds <see cref="HybridPqcSwitchHandler"/> as the innermost handler of every IHttpClientFactory client, after each
/// client's own handlers (tokens, DPoP, request capture), so those still run.
/// </summary>
public sealed class HybridPqcHandlerFilter : IHttpMessageHandlerBuilderFilter
{
    public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next) => builder =>
    {
        next(builder);
        builder.AdditionalHandlers.Add(new HybridPqcSwitchHandler());
    };
}
