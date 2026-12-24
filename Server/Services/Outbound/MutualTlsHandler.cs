#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using UdapEd.Shared.Services.Authentication;

namespace UdapEd.Server.Services.Outbound;

/// <summary>Builds the handler of a mutual TLS client: it presents a client certificate and may trust only given roots.</summary>
public static class MutualTlsHandler
{
    /// <param name="certificate">The client certificate to present, or null to present none.</param>
    /// <param name="anchors">The only roots a server's certificate may chain to, or null for the machine's own.</param>
    public static SocketsHttpHandler Create(X509Certificate2? certificate, X509Certificate2Collection? anchors, ILogger logger)
    {
        var handler = new SocketsHttpHandler();

        if (certificate != null)
        {
            // Present this certificate whatever issuers the server lists, as HttpClientHandler does for a
            // certificate added by hand.
            handler.SslOptions.ClientCertificates = [certificate];
            handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => certificate;
        }

        if (anchors != null)
        {
            handler.SslOptions.RemoteCertificateValidationCallback =
                HttpClientHandlerExtension.CreateCustomRootRemoteValidator(anchors, logger);
        }

        return handler;
    }
}
