#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

/// <summary>
/// The signed-in person's own client certificates. The server orders them from the certificate service and
/// keeps their private keys; the page never holds a key. A call the server refuses throws
/// <see cref="InvalidOperationException"/> with the server's reason, ready to show.
/// </summary>
public interface IMyCertificateService
{
    /// <summary>What can be asked for. Never throws: an offer that is not available says so.</summary>
    Task<MyCertificateOffer> GetOfferAsync();

    /// <summary>The person's certificates, newest first. Empty for a visitor and where the feature is absent.</summary>
    Task<List<MyCertificate>> ListAsync();

    Task<MyCertificate> OrderAsync(MyCertificateRequest request);

    /// <summary>Makes the certificate the client certificate of this browser session, and returns what was loaded.</summary>
    Task<CertificateStatusViewModel> UseAsync(Guid id);

    Task<MyCertificate> RevokeAsync(Guid id);
}

/// <summary>For hosts that keep no certificates for a person, such as the desktop app.</summary>
public class NullMyCertificateService : IMyCertificateService
{
    public Task<MyCertificateOffer> GetOfferAsync() => Task.FromResult(new MyCertificateOffer());

    public Task<List<MyCertificate>> ListAsync() => Task.FromResult(new List<MyCertificate>());

    public Task<MyCertificate> OrderAsync(MyCertificateRequest request) => throw new NotSupportedException();

    public Task<CertificateStatusViewModel> UseAsync(Guid id) => throw new NotSupportedException();

    public Task<MyCertificate> RevokeAsync(Guid id) => throw new NotSupportedException();
}
