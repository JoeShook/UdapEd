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
/// <see cref="InvalidOperationException"/> with the server's reason, ready to show; a refused order throws
/// <see cref="MyCertificateRefusedException"/>, which is one of those.
/// </summary>
public interface IMyCertificateService
{
    /// <summary>How the certificates page is laid out here. Never throws: where nothing is kept for a person, nothing is offered.</summary>
    Task<CertificateCards> GetCardsAsync();

    /// <summary>What can be asked for. Never throws: an offer that is not available says so.</summary>
    Task<MyCertificateOffer> GetOfferAsync();

    /// <summary>The person's certificates, newest first. Empty for a visitor and where the feature is absent.</summary>
    Task<List<MyCertificate>> ListAsync();

    Task<MyCertificate> OrderAsync(MyCertificateRequest request);

    /// <summary>The certificate read apart, with the authorities above it. Null when the person has no such certificate.</summary>
    Task<CertificateDetails?> DetailsAsync(Guid id);

    /// <summary>Makes the certificate the client certificate of this browser session, and returns what was loaded.</summary>
    Task<CertificateStatusViewModel> UseAsync(Guid id);

    Task<MyCertificate> RevokeAsync(Guid id);

    /// <summary>
    /// Renews the certificate: a new certificate and key take its place under the same names, and the one it
    /// replaces is revoked. A session that signs with it has to load it again (<see cref="UseAsync"/>).
    /// </summary>
    Task<MyCertificate> RenewAsync(Guid id);

    /// <summary>
    /// The certificate with its private key and issuers as a PKCS #12 file under <paramref name="password"/>.
    /// The password goes to the server for this one call and is kept nowhere.
    /// </summary>
    Task<DownloadedFile> DownloadAsync(Guid id, string password);

    /// <summary>Removes a revoked or expired certificate for good; its private key is destroyed.</summary>
    Task DeleteAsync(Guid id);

    /// <summary>
    /// Keeps the certificate file last uploaded in this browser session among the person's own, and marks it
    /// as the one the session signs with. The password goes to the server for this one call and is kept nowhere.
    /// </summary>
    Task<MyCertificate> KeepUploadedAsync(string password);
}

/// <summary>An order the server refused, with how far it got when the order asked to be shown that.</summary>
public class MyCertificateRefusedException(string message, CertificateMechanics? mechanics = null) : InvalidOperationException(message)
{
    public CertificateMechanics? Mechanics { get; } = mechanics;
}

/// <summary>For hosts that keep no certificates for a person, such as the desktop app.</summary>
public class NullMyCertificateService : IMyCertificateService
{
    public Task<CertificateCards> GetCardsAsync() => Task.FromResult(new CertificateCards());

    public Task<MyCertificateOffer> GetOfferAsync() => Task.FromResult(new MyCertificateOffer());

    public Task<List<MyCertificate>> ListAsync() => Task.FromResult(new List<MyCertificate>());

    public Task<MyCertificate> OrderAsync(MyCertificateRequest request) => throw new NotSupportedException();

    public Task<CertificateDetails?> DetailsAsync(Guid id) => Task.FromResult<CertificateDetails?>(null);

    public Task<CertificateStatusViewModel> UseAsync(Guid id) => throw new NotSupportedException();

    public Task<MyCertificate> RevokeAsync(Guid id) => throw new NotSupportedException();

    public Task<MyCertificate> RenewAsync(Guid id) => throw new NotSupportedException();

    public Task<DownloadedFile> DownloadAsync(Guid id, string password) => throw new NotSupportedException();

    public Task DeleteAsync(Guid id) => throw new NotSupportedException();

    public Task<MyCertificate> KeepUploadedAsync(string password) => throw new NotSupportedException();
}
