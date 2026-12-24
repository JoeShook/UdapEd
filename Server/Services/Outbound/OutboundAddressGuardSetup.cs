#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Http;

namespace UdapEd.Server.Services.Outbound;

/// <summary>The "Outbound" settings.</summary>
public sealed class OutboundOptions
{
    public const string Section = "Outbound";

    /// <summary>The name the setting travels under to the hybrid post-quantum forwarder process.</summary>
    public const string AllowPrivateAddressesVariable = "Outbound__AllowPrivateAddresses";

    /// <summary>
    /// Let UdapEd connect to loopback, private and link-local addresses. Left unset it is true in Development,
    /// where the servers under test run on the developer's own machine, and false everywhere else.
    /// </summary>
    public bool? AllowPrivateAddresses { get; set; }

    public static bool AllowsPrivateAddresses(IConfiguration configuration, IHostEnvironment environment) =>
        configuration.GetSection(Section).Get<OutboundOptions>()?.AllowPrivateAddresses ?? environment.IsDevelopment();
}

public static class OutboundAddressGuardSetup
{
    /// <summary>
    /// Registers the <see cref="PublicAddressGuard"/> and puts it, with the outbound TLS settings, on every client
    /// IHttpClientFactory makes. Returns whether private addresses are allowed.
    /// </summary>
    public static bool AddOutboundAddressGuard(this WebApplicationBuilder builder)
    {
        var allowPrivate = OutboundOptions.AllowsPrivateAddresses(builder.Configuration, builder.Environment);

        builder.Services.AddSingleton(PublicAddressGuard.PublicOnly);
        builder.Services.AddSingleton(services =>
            new PublicAddressGuard(allowPrivate ? null : services.GetRequiredService<OutboundAddressPolicy>()));

        builder.Services.ConfigureHttpClientDefaults(http =>
        {
            http.ConfigurePrimaryHttpMessageHandler((handler, services) =>
            {
                OutboundTls.Apply(handler);

                // A client whose handler was replaced with something else (a stand-in in a test) is left alone.
                if (handler is SocketsHttpHandler sockets)
                {
                    services.GetRequiredService<PublicAddressGuard>().Protect(sockets);
                }
            });
            http.AddHttpMessageHandler(() => new OutboundRefusalHandler());
        });

        return allowPrivate;
    }

    /// <summary>
    /// For a client that only ever calls an address the operator configured (Secret Manager and the metadata
    /// service that gives its token, the accounts provider, Sigyll): takes the guard off, because such an address
    /// may rightly be inside the deployment's own network. Never use it for a client that is handed an address by
    /// a visitor.
    /// </summary>
    public static IHttpClientBuilder CallsOperatorChosenAddress(this IHttpClientBuilder http) =>
        http.ConfigurePrimaryHttpMessageHandler((handler, _) =>
        {
            if (handler is SocketsHttpHandler sockets)
            {
                sockets.ConnectCallback = null;
            }
        });
}
