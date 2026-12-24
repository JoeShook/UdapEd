#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Sockets;

namespace UdapEd.Server.Services.Outbound;

/// <summary>Says whether UdapEd may connect to an address a host name resolved to.</summary>
public delegate bool OutboundAddressPolicy(IPEndPoint destination);

/// <summary>
/// Keeps the connections UdapEd makes for a visitor away from addresses only UdapEd's own server can reach: the
/// cloud metadata service, loopback and the private ranges.
/// </summary>
/// <remarks>
/// UdapEd exists to talk to whatever FHIR, authorization and certificate server a visitor names, so hosts cannot be
/// limited by name. The guard looks at the address instead, at the moment of connecting: it resolves the host
/// once, refuses when any answer is refused by the policy, and connects to the addresses it looked at. A redirect is
/// a new connection and is looked at the same way, and a name that answers differently a second time (DNS
/// rebinding) gains nothing because it is not asked a second time. The work happens once per new connection; pooled
/// connections are reused as before.
/// </remarks>
public sealed class PublicAddressGuard
{
    private static readonly IPNetwork[] Refused =
    [
        // IPv4
        IPNetwork.Parse("0.0.0.0/8"),        // "this network"
        IPNetwork.Parse("10.0.0.0/8"),       // private
        IPNetwork.Parse("100.64.0.0/10"),    // carrier-grade NAT, used inside cloud networks
        IPNetwork.Parse("127.0.0.0/8"),      // loopback
        IPNetwork.Parse("169.254.0.0/16"),   // link-local, where the cloud metadata service answers
        IPNetwork.Parse("172.16.0.0/12"),    // private
        IPNetwork.Parse("192.168.0.0/16"),   // private
        IPNetwork.Parse("224.0.0.0/4"),      // multicast
        IPNetwork.Parse("240.0.0.0/4"),      // reserved, and broadcast (255.255.255.255)

        // IPv6
        IPNetwork.Parse("::/96"),            // unspecified, loopback (::1) and the old IPv4-compatible form
        IPNetwork.Parse("fc00::/7"),         // unique local
        IPNetwork.Parse("fe80::/10"),        // link-local
        IPNetwork.Parse("fec0::/10"),        // site-local (retired, still routed by some networks)
        IPNetwork.Parse("ff00::/8")          // multicast
    ];

    /// <summary>The address translation prefix (RFC 6052) whose last four bytes are an IPv4 address.</summary>
    private static readonly IPNetwork Nat64 = IPNetwork.Parse("64:ff9b::/96");

    /// <summary>The policy of a public deployment: only addresses on the public internet.</summary>
    public static readonly OutboundAddressPolicy PublicOnly = destination => IsPublic(destination.Address);

    private readonly OutboundAddressPolicy? _policy;

    /// <param name="policy">What decides each address, or null to refuse nothing (a developer's machine).</param>
    public PublicAddressGuard(OutboundAddressPolicy? policy) => _policy = policy;

    /// <summary>False when nothing is refused, so handlers are left exactly as they were.</summary>
    public bool Enabled => _policy != null;

    /// <summary>
    /// True for an address on the public internet. An IPv6 address that carries an IPv4 address (IPv4-mapped, or
    /// the address translation prefix) is judged as that IPv4 address.
    /// </summary>
    public static bool IsPublic(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6 && Nat64.Contains(address))
        {
            address = new IPAddress(address.GetAddressBytes().AsSpan(12));
        }

        foreach (var network in Refused)
        {
            if (network.Contains(address))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Makes <paramref name="handler"/> connect through the guard. Returns the same handler.</summary>
    public SocketsHttpHandler Protect(SocketsHttpHandler handler)
    {
        if (Enabled)
        {
            handler.ConnectCallback = ConnectAsync;
        }

        return handler;
    }

    /// <summary>
    /// For a handler made by hand: connects through the guard, applies the outbound TLS settings and the session's
    /// hybrid post-quantum switch, and reports a refusal in plain words. Clients from IHttpClientFactory get the
    /// same from <see cref="OutboundAddressGuardSetup.AddOutboundAddressGuard"/>.
    /// </summary>
    public HttpMessageHandler Pipeline(SocketsHttpHandler primary) =>
        new OutboundRefusalHandler { InnerHandler = OutboundTls.Pipeline(Protect(primary)) };

    /// <summary>The addresses of <paramref name="host"/>, or a refusal when any of them is not allowed.</summary>
    public async ValueTask<IPAddress[]> VetAsync(string host, int port, CancellationToken cancellationToken)
    {
        // An address written as a literal needs no lookup; a name is looked up exactly once.
        var addresses = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, cancellationToken);

        if (_policy != null)
        {
            foreach (var address in addresses)
            {
                if (!_policy(new IPEndPoint(address, port)))
                {
                    throw new OutboundAddressRefusedException(host);
                }
            }
        }

        return addresses;
    }

    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var endpoint = context.DnsEndPoint;
        var addresses = await VetAsync(endpoint.Host, endpoint.Port, cancellationToken);

        // The same socket SocketsHttpHandler makes for itself, connected to the addresses that were looked at
        // rather than to the name, so the name is not resolved again.
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(addresses, endpoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}

/// <summary>UdapEd would not connect to <see cref="Host"/> because it is inside UdapEd's own network.</summary>
public sealed class OutboundAddressRefusedException : HttpRequestException
{
    public OutboundAddressRefusedException(string host, Exception? inner = null)
        : base($"UdapEd does not fetch from addresses inside its own network ({host}).", inner)
    {
        Host = host;
    }

    public string Host { get; }

    /// <summary>The refusal behind <paramref name="exception"/>, however far the HTTP stack wrapped it.</summary>
    public static OutboundAddressRefusedException? In(Exception? exception)
    {
        for (; exception != null; exception = exception.InnerException)
        {
            if (exception is OutboundAddressRefusedException refused)
            {
                return refused;
            }
        }

        return null;
    }
}

/// <summary>
/// SocketsHttpHandler wraps what a connection attempt throws and adds "(host:port)" to the message. This handler
/// gives the caller the refusal itself, so a page shows one clear sentence.
/// </summary>
public sealed class OutboundRefusalHandler : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            return await base.SendAsync(request, cancellationToken);
        }
        catch (HttpRequestException ex) when (ex is not OutboundAddressRefusedException && OutboundAddressRefusedException.In(ex) is { } refused)
        {
            throw new OutboundAddressRefusedException(refused.Host, ex);
        }
    }
}
