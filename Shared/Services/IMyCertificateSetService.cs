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
/// The signed-in person's sets of certificates: several made in one go, some wrong on purpose. The server asks
/// the certificate service for them and keeps their private keys. A call the server refuses throws
/// <see cref="InvalidOperationException"/> with the server's reason, ready to show; a refused request for a set
/// throws <see cref="MyCertificateRefusedException"/>, which is one of those.
/// </summary>
public interface IMyCertificateSetService
{
    /// <summary>The kinds of set that can be asked for. Never throws: an offer that is not available says so.</summary>
    Task<CertificateSetOffer> GetOfferAsync();

    /// <summary>The person's sets, newest first. Empty for a visitor and where the feature is absent.</summary>
    Task<List<MyCertificateSet>> ListAsync();

    Task<MyCertificateSet> AskAsync(CertificateSetRequest request);

    /// <summary>The person's ready-made test certificates as they are now. Never throws: not available says so.</summary>
    Task<ReadyMadeCertificates> GetReadyMadeAsync();

    /// <summary>Makes the person's ready-made test certificates when they have none that still works.</summary>
    Task<ReadyMadeCertificates> EnsureReadyMadeAsync();

    /// <summary>
    /// The whole set as one zip: each certificate with its private key as a PKCS #12 file under
    /// <paramref name="password"/>, and a note that says what each is.
    /// </summary>
    Task<DownloadedFile> DownloadAsync(Guid id, string password);

    /// <summary>Revokes what is still good of the set and removes all of it for good; the private keys are destroyed.</summary>
    Task DeleteAsync(Guid id);

    /// <summary>Adds to the set what its recipe makes and the set has no certificate of (<see cref="MyCertificateSet.NewEntries"/>).</summary>
    Task<MyCertificateSet> AddNewAsync(Guid id);
}

/// <summary>For hosts that keep no certificates for a person, such as the desktop app.</summary>
public class NullMyCertificateSetService : IMyCertificateSetService
{
    public Task<CertificateSetOffer> GetOfferAsync() => Task.FromResult(new CertificateSetOffer());

    public Task<List<MyCertificateSet>> ListAsync() => Task.FromResult(new List<MyCertificateSet>());

    public Task<MyCertificateSet> AskAsync(CertificateSetRequest request) => throw new NotSupportedException();

    public Task<ReadyMadeCertificates> GetReadyMadeAsync() => Task.FromResult(new ReadyMadeCertificates());

    public Task<ReadyMadeCertificates> EnsureReadyMadeAsync() => throw new NotSupportedException();

    public Task<DownloadedFile> DownloadAsync(Guid id, string password) => throw new NotSupportedException();

    public Task DeleteAsync(Guid id) => throw new NotSupportedException();

    public Task<MyCertificateSet> AddNewAsync(Guid id) => throw new NotSupportedException();
}
