#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using Npgsql;
using UdapEd.Server.Admin;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>Who is asking: the person as their sign-in names them, and what the certificate service is told about them.</summary>
/// <param name="Requester">The person's email address when the sign-in gave one, else their subject. Sigyll's staff read it.</param>
public sealed record CertificateOwner(string Issuer, string Subject, string Requester);

/// <summary>
/// A request that could not be done, with a sentence for the person. <see cref="Invalid"/> says the request
/// itself was wrong; otherwise it was refused as things stand (a limit, the certificate service, the vault).
/// </summary>
public sealed class AccountCertificateException(string message, bool invalid = false) : Exception(message)
{
    public bool Invalid { get; } = invalid;

    /// <summary>How far an order got before it was refused, when the order asked to be shown that.</summary>
    public CertificateMechanics? Mechanics { get; set; }
}

/// <summary>A person's certificate with its private key and issuers, as a PKCS#12 that lives only for one call.</summary>
public sealed record CertificateWithKey(byte[] Pkcs12, string Password);

/// <summary>
/// A signed-in person's own client certificates. UdapEd makes the key pair and asks Sigyll for the
/// certificate with a signing request, so the private key never crosses the wire: it goes to the key vault
/// first, and only its reference is written to the database. Every call names the person, and a certificate
/// that is not theirs is, to them, not there.
/// </summary>
public sealed partial class AccountCertificateService(
    AccountCertificateStore store, SigyllClient sigyll, CurrentRecipes recipes, PrivateKeyVaults vaults, CertificateExporter exporter,
    IOptions<AccountCertificateOptions> options, ILogger<AccountCertificateService> logger, TimeProvider? clock = null)
{
    /// <summary>The kind of key these are, to the key vault: a vault of their own, apart from UdapEd's client keys.</summary>
    public const string VaultPurpose = "account-certificates";

    /// <summary>The only kind of name these certificates carry.</summary>
    private const string UriName = "uri";

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    private AccountCertificateOptions Options => options.Value;

    /// <summary>How the certificates page is laid out on this UdapEd. Nothing is asked of anyone for it.</summary>
    public CertificateCards Cards => Options.Cards;

    /// <summary>How long before its end a certificate is shown as worth renewing.</summary>
    internal TimeSpan RenewalNotice => TimeSpan.FromDays(Math.Max(0, Options.RenewalNoticeDays));

    private MyCertificate Shown(StoredAccountCertificate stored, DateTimeOffset now) => Shown(stored, now, RenewalNotice);

    /// <summary>
    /// What the person can ask for: the profiles Sigyll granted this UdapEd that take a URI name. When Sigyll
    /// cannot be asked, the offer says why and holds no profiles; it does not throw.
    /// </summary>
    /// <param name="requestOrigin">Scheme and host the person's browser reached this UdapEd at.</param>
    public async Task<MyCertificateOffer> OfferAsync(string requestOrigin, CancellationToken token = default)
    {
        var offer = new MyCertificateOffer { Available = true, MaxPerAccount = Options.MaxPerAccount };

        if (vaults.For(VaultPurpose).Problem is { } problem)
        {
            offer.Problem = problem;
            return offer;
        }

        try
        {
            var granted = (await sigyll.GetProfilesAsync(token)).Where(Orderable).ToList();
            offer.Profiles = [.. granted.Select(Offered)];
            offer.Connected = true;

            // Sigyll gives the same prefixes with every profile: they are set for UdapEd, not for a profile.
            offer.RequiredPrefixes = granted.Count > 0 ? [.. granted[0].UriPrefixes] : [];
            offer.NamePrefix = offer.RequiredPrefixes.Count > 0 ? offer.RequiredPrefixes[0] : OwnPrefix(requestOrigin);
        }
        catch (SigyllException ex)
        {
            offer.Problem = Explain(ex, "reading what UdapEd may ask for");
        }

        return offer;
    }

    /// <summary>What a name is suggested to start with where the certificate service sets no prefix: this UdapEd's own address.</summary>
    internal string OwnPrefix(string requestOrigin)
    {
        var origin = string.IsNullOrWhiteSpace(Options.PublicOrigin) ? requestOrigin : Options.PublicOrigin;

        return Options.SubjectAltNamePrefix.Replace("{origin}", origin.Trim().TrimEnd('/'), StringComparison.Ordinal);
    }

    /// <summary>The person's certificates, newest first.</summary>
    public async Task<List<MyCertificate>> ListAsync(CertificateOwner owner, CancellationToken token = default)
    {
        var now = _clock.GetUtcNow();

        return [.. (await store.ListAsync(owner.Issuer, owner.Subject, token)).Select(stored => Shown(stored, now))];
    }

    /// <summary>
    /// Makes a key pair, orders a certificate for it and records it. The key is in the vault before Sigyll is
    /// asked, so there is never a certificate whose key was lost; when the order or the record fails, the
    /// stored key is disabled again.
    /// </summary>
    /// <remarks>
    /// With <see cref="MyCertificateRequest.ShowMechanics"/> the answer, or the refusal, says how it went:
    /// the key, the signing request, what was sent to Sigyll and what came back. That is written down for this
    /// one call and handed back with it; nothing of it is kept.
    /// </remarks>
    /// <param name="requestOrigin">Scheme and host the person's browser reached this UdapEd at.</param>
    public async Task<MyCertificate> OrderAsync(
        CertificateOwner owner, MyCertificateRequest request, string requestOrigin, CancellationToken token = default)
    {
        if (!request.ShowMechanics)
        {
            return await OrderAsync(owner, request, requestOrigin, null, token);
        }

        var mechanics = new CertificateMechanics();
        using var recording = sigyll.Record(mechanics.Exchanges);

        try
        {
            var ordered = await OrderAsync(owner, request, requestOrigin, mechanics, token);
            ordered.Mechanics = mechanics;

            return ordered;
        }
        catch (AccountCertificateException refused)
        {
            refused.Mechanics = mechanics.IsEmpty ? null : mechanics;
            throw;
        }
    }

    private async Task<MyCertificate> OrderAsync(
        CertificateOwner owner, MyCertificateRequest request, string requestOrigin, CertificateMechanics? mechanics,
        CancellationToken token)
    {
        var label = (request.Label ?? string.Empty).Trim();

        if (label.Length is 0 or > MyCertificateRequest.MaxLabelLength || label.Any(char.IsControl))
        {
            throw new AccountCertificateException(
                $"Give the certificate a name of at most {MyCertificateRequest.MaxLabelLength} characters.", invalid: true);
        }

        // The names are the person's to choose and go into the certificate as typed. Whether this UdapEd may
        // ask for them is the certificate service's rule, and its refusal is passed on in its own words.
        IReadOnlyList<string> subjectAltNames = request.SubjectAltNames ?? [];

        if (SubjectAltNameRules.Problem(subjectAltNames) is { } unusable)
        {
            throw new AccountCertificateException(unusable, invalid: true);
        }

        var vault = vaults.For(VaultPurpose);

        if (vault.Problem is { } problem)
        {
            throw new AccountCertificateException(problem);
        }

        var now = _clock.GetUtcNow();

        if (await store.CountLiveAsync(owner.Issuer, owner.Subject, now, token) >= Options.MaxPerAccount)
        {
            throw new AccountCertificateException(
                $"You already have {Options.MaxPerAccount} certificates that are issued and not expired, which is the most one account may have. Revoke one you no longer use, then ask again.");
        }

        var profile = await ProfileAsync(request, token);
        var validityDays = ValidityDays(profile, request.ValidityDays);
        var id = Guid.NewGuid();
        var algorithm = KeyFor(profile, request.KeyAlgorithm);

        using var key = CertificateKeys.Create(algorithm);

        var order = new SigyllCertificateOrder
        {
            TrustDomainId = profile.TrustDomainId,
            ProfileId = profile.ProfileId,
            SubjectAltNames = [.. subjectAltNames.Select(name => new SigyllSubjectAltName(UriName, name))],
            ValidityDays = validityDays,
            Requester = Requester(owner),
            Csr = CertificateKeys.SigningRequestPem(key, label, subjectAltNames)
        };

        var reference = await vault.StoreAsync(key.ExportPkcs8PrivateKeyPem(), token);
        string? issuedSerial = null;

        if (mechanics != null)
        {
            mechanics.Key = KeyShown(algorithm);
            mechanics.SigningRequest = CertificateDescriber.SigningRequest(order.Csr);
        }

        try
        {
            // The id is new for every request, so a repeat of this very call (a retry after no answer came)
            // gets the first certificate again and never a second one.
            var issued = await sigyll.OrderCertificateAsync(order, IdempotencyKey(id), token);
            issuedSerial = issued.SerialNumber;

            var stored = Recorded(id, label, profile.TrustDomain, profile.Profile, subjectAltNames[0], algorithm, key, issued, reference, now)
                with { SubjectAltNames = [.. subjectAltNames.Select(name => new CertificateName(UriName, name))] };
            issuedSerial = stored.SerialNumber;
            await store.InsertAsync(owner.Issuer, owner.Subject, stored, token);

            logger.LogInformation("Certificate {Serial} ({Profile} in {TrustDomain}) was issued for an account", stored.SerialNumber, stored.Profile, stored.TrustDomain);

            if (mechanics != null)
            {
                mechanics.Certificate = CertificateDescriber.Certificate(stored.CertificatePem, stored.ChainPem);
            }

            return Shown(stored, now);
        }
        catch (Exception ex)
        {
            await TakeBackAsync(vault, reference, issuedSerial);

            throw ex switch
            {
                SigyllException refused => new AccountCertificateException(Explain(refused, "ordering the certificate")),
                _ when NotKept(ex) => new AccountCertificateException(NotKeptText(issuedSerial, "ordered")),
                _ => ex
            };
        }
    }

    /// <summary>
    /// The person's certificate read apart, with the authorities above it, from what was recorded when it was
    /// issued. Null when they have no such certificate. A revoked or expired one can still be read.
    /// </summary>
    public async Task<CertificateDetails?> DetailsAsync(CertificateOwner owner, Guid id, CancellationToken token = default) =>
        await store.GetAsync(owner.Issuer, owner.Subject, id, token) is { } stored
            ? CertificateDescriber.Certificate(stored.CertificatePem, stored.ChainPem)
            : null;

    /// <summary>
    /// The person's certificate with its key and issuers, ready to become a session's client certificate.
    /// Null when they have no such certificate. An expired or revoked one is given like any other: a server
    /// refusing it can only be shown by signing with it.
    /// </summary>
    public async Task<CertificateWithKey?> WithKeyAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        if (await store.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } stored)
        {
            return null;
        }

        // The password guards the bytes only between here and the session, within one request.
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        return new CertificateWithKey(
            exporter.Pkcs12(stored.CertificatePem, stored.ChainPem, await KeyAsync(stored, token), password), password);
    }

    /// <summary>
    /// The person's certificate with its private key and issuers as a PKCS #12 file under a password they chose,
    /// to keep or to load into another tool. Null when they have no such certificate. An expired or revoked one
    /// is given like any other, so that every way a server can refuse a certificate can be tried with the key in
    /// hand. The key is read from the vault for this one call and the password is not kept.
    /// </summary>
    public async Task<ExportedFile?> DownloadAsync(CertificateOwner owner, Guid id, string? password, CancellationToken token = default)
    {
        if (await store.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } stored)
        {
            return null;
        }

        if (password is not { Length: >= MyCertificateDownload.MinPasswordLength and <= MyCertificateDownload.MaxPasswordLength })
        {
            throw new AccountCertificateException(
                $"Choose a password of {MyCertificateDownload.MinPasswordLength} to {MyCertificateDownload.MaxPasswordLength} characters for the file.", invalid: true);
        }

        var file = CertificateExporter.Pkcs12File(
            stored.Label, exporter.Pkcs12(stored.CertificatePem, stored.ChainPem, await KeyAsync(stored, token), password));
        logger.LogInformation("Certificate {Serial} was downloaded with its key by its owner", stored.SerialNumber);

        return file;
    }

    /// <summary>The certificate's private key, read from the vault now. Nothing holds on to it after the caller is done.</summary>
    internal async Task<string> KeyAsync(StoredAccountCertificate stored, CancellationToken token)
    {
        var vault = vaults.For(VaultPurpose);

        try
        {
            try
            {
                return await vault.ReadAsync(stored.VaultReference, token);
            }
            catch (Exception ex) when (stored.State == MyCertificate.Revoked && ex is InvalidOperationException or HttpRequestException or IOException)
            {
                // Revoking used to disable the key. A certificate revoked back then gets its key back the first
                // time it is asked for; enabling a key that is not disabled changes nothing.
                logger.LogInformation("Enabling the key of revoked certificate {Serial} again: {Reason}", stored.SerialNumber, ex.Message);
                await vault.EnableAsync(stored.VaultReference, token);

                return await vault.ReadAsync(stored.VaultReference, token);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException)
        {
            // The message names what the vault answered, never the key.
            logger.LogWarning("The key of certificate {Serial} could not be read from the key vault: {Reason}", stored.SerialNumber, ex.Message);
            throw new AccountCertificateException("The certificate's private key could not be read from the key vault.");
        }
    }

    /// <summary>
    /// Revokes the person's certificate at Sigyll and records it. Null when they have no such certificate.
    /// Revoking one that is already revoked changes nothing. The key stays in the vault: the person can go on
    /// using and downloading the certificate to show a server refusing it, until they delete it
    /// (<see cref="DeleteAsync"/>).
    /// </summary>
    public async Task<MyCertificate?> RevokeAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        if (await store.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } stored)
        {
            return null;
        }

        var now = _clock.GetUtcNow();

        if (stored.State == MyCertificate.Revoked)
        {
            return Shown(stored, now);
        }

        if (stored.Uploaded)
        {
            throw new AccountCertificateException(NotIssuedHere("revoke"), invalid: true);
        }

        try
        {
            // Sigyll first: a certificate recorded as revoked here that others still trust would be the worse mistake.
            await sigyll.RevokeCertificateAsync(stored.SerialNumber, token: token);
        }
        catch (SigyllException ex)
        {
            throw new AccountCertificateException(Explain(ex, "revoking the certificate"));
        }

        var revoked = await store.RevokeAsync(owner.Issuer, owner.Subject, id, now, token) ?? stored;

        return Shown(revoked, now);
    }

    /// <summary>
    /// Removes a revoked or expired certificate of the person's for good: its key is destroyed in the vault and
    /// its record deleted. False when they have no such certificate. One that is issued and not expired is
    /// refused: it has to be revoked first, so that no certificate others still trust is left without a record.
    /// One the person uploaded goes whenever they say: it was never UdapEd's to take back.
    /// </summary>
    public async Task<bool> DeleteAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        if (await store.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } stored)
        {
            return false;
        }

        if (stored.TrustedAt(_clock.GetUtcNow()))
        {
            throw new AccountCertificateException("This certificate is still good. Revoke it first, then delete it.");
        }

        await DestroyKeyAsync(stored, token);
        await store.DeleteAsync(owner.Issuer, owner.Subject, id, token);
        logger.LogInformation("Certificate {Serial} was deleted by its owner", stored.SerialNumber);

        return true;
    }

    /// <summary>
    /// The key first: were the record deleted and the key left, nothing would point at the key any more. A vault
    /// that will not destroy is asked to disable instead, which is what it has always been allowed to do; a key
    /// that can be neither destroyed nor disabled keeps its record.
    /// </summary>
    internal async Task DestroyKeyAsync(StoredAccountCertificate stored, CancellationToken token)
    {
        var vault = vaults.For(VaultPurpose);

        try
        {
            try
            {
                await vault.DestroyAsync(stored.VaultReference, token);
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException)
            {
                logger.LogWarning("The key of certificate {Serial} could not be destroyed and is disabled instead: {Reason}", stored.SerialNumber, ex.Message);
                await vault.DisableAsync(stored.VaultReference, token);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException)
        {
            logger.LogWarning("The key of certificate {Serial} could be neither destroyed nor disabled: {Reason}", stored.SerialNumber, ex.Message);
            throw new AccountCertificateException("The certificate's private key could not be removed from the key vault, so the certificate was not deleted.");
        }
    }

    /// <summary>Printable, without spaces, and short enough for Sigyll's Idempotency-Key header.</summary>
    public static string IdempotencyKey(Guid certificateId) => "udaped-account-certificate-" + certificateId.ToString("N");

    /// <summary>What a person is told about the key pair. The key itself is never part of it.</summary>
    private static List<SigyllField> KeyShown(string algorithm) =>
    [
        new() { Name = "Made by", Value = "UdapEd's server, for this one certificate" },
        new() { Name = "Algorithm", Value = algorithm },
        new() { Name = "Public key", Value = "Goes into the signing request below, and from there into the certificate." },
        new() { Name = "Private key", Value = "Stored in UdapEd's key vault before Sigyll was asked. It is not shown here and not sent to Sigyll. You can download it with the certificate, under a password you choose." }
    ];

    private static bool TakesUriName(SigyllProfile profile) => profile.SanTypes.Contains(UriName, StringComparer.OrdinalIgnoreCase);

    /// <summary>A profile UdapEd can order from: it names clients by URI and allows a key UdapEd makes.</summary>
    private static bool Orderable(SigyllProfile profile) => TakesUriName(profile) && KeyFor(profile) != null;

    /// <summary>
    /// The key UdapEd makes for a profile; null when the profile allows none of them. UdapEd sends a signing
    /// request, so what counts is every key the profile allows, not only those Sigyll would make itself. A
    /// certificate service that does not say what it allows is asked as before.
    /// </summary>
    private static string? KeyFor(SigyllProfile profile) => KeysFor(profile).FirstOrDefault();

    /// <summary>Every key UdapEd could make for a certificate from this profile, the one it makes unasked first.</summary>
    private static IReadOnlyList<string> KeysFor(SigyllProfile profile) =>
        profile.AllowedKeys is { } allowed ? CertificateKeys.AllAmong(allowed) : [CertificateKeys.Choose(profile.KeyAlgorithms)];

    /// <summary>The key to make: the one the person asked for, when the profile offers it, or the profile's first when they asked for none.</summary>
    private static string KeyFor(SigyllProfile profile, string? asked)
    {
        var offered = KeysFor(profile);

        if (string.IsNullOrEmpty(asked))
        {
            return offered[0];
        }

        return offered.Contains(asked, StringComparer.Ordinal)
            ? asked
            : throw new AccountCertificateException($"A certificate of this kind takes a key that is {string.Join(" or ", offered)}.", invalid: true);
    }

    /// <summary>
    /// The lifetime to ask the certificate service for: what the person chose, when the kind lasts that long
    /// here, or the kind's own when they chose none.
    /// </summary>
    private int? ValidityDays(SigyllProfile profile, int? asked)
    {
        var longest = ValidityDays(profile) ?? profile.MaxValidityDays;

        return asked switch
        {
            null => ValidityDays(profile),
            < 1 => throw new AccountCertificateException("A certificate lasts at least one day.", invalid: true),
            var days when longest > 0 && days > longest => throw new AccountCertificateException(
                $"A certificate of this kind lasts at most {longest} days here.", invalid: true),
            _ => asked
        };
    }

    private MyCertificateProfile Offered(SigyllProfile profile) => new()
    {
        TrustDomainId = profile.TrustDomainId,
        TrustDomain = profile.TrustDomain,
        ProfileId = profile.ProfileId,
        Profile = profile.Profile,
        Description = profile.Description,
        ValidityDays = ValidityDays(profile) ?? profile.MaxValidityDays,
        KeyAlgorithm = KeyFor(profile)!,
        KeyAlgorithms = [.. KeysFor(profile)]
    };

    /// <summary>The configured lifetime, never longer than the profile's; null leaves it to the profile.</summary>
    private int? ValidityDays(SigyllProfile profile)
    {
        if (Options.ValidityDays is not (int days and > 0))
        {
            return null;
        }

        return profile.MaxValidityDays > 0 ? Math.Min(days, profile.MaxValidityDays) : days;
    }

    /// <summary>The granted profile the person chose, read from Sigyll now: what was granted may have changed since the page loaded.</summary>
    private async Task<SigyllProfile> ProfileAsync(MyCertificateRequest request, CancellationToken token)
    {
        IReadOnlyList<SigyllProfile> granted;

        try
        {
            granted = await sigyll.GetProfilesAsync(token);
        }
        catch (SigyllException ex)
        {
            throw new AccountCertificateException(Explain(ex, "reading what UdapEd may ask for"));
        }

        return granted.FirstOrDefault(profile =>
                   profile.TrustDomainId == request.TrustDomainId && profile.ProfileId == request.ProfileId && Orderable(profile))
               ?? throw new AccountCertificateException("That kind of certificate is not offered here. Choose one from the list.", invalid: true);
    }

    /// <summary>
    /// What goes in the database, read from the certificate itself. A certificate that is not for the key
    /// just made is refused: recording it would leave a certificate nobody can sign with.
    /// </summary>
    private static StoredAccountCertificate Recorded(
        Guid id, string label, string trustDomain, string profile, string subjectAltName, string algorithm, AsymmetricAlgorithm key,
        SigyllCertificate issued, string reference, DateTimeOffset now)
    {
        X509Certificate2 certificate;

        try
        {
            certificate = X509Certificate2.CreateFromPem(issued.Certificate ?? string.Empty);
        }
        catch (CryptographicException)
        {
            throw new AccountCertificateException("Sigyll answered the order without a certificate UdapEd could read.");
        }

        using (certificate)
        {
            if (!certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
            {
                throw new AccountCertificateException("Sigyll answered the order with a certificate for a different key.");
            }

            return new StoredAccountCertificate(
                id, label, trustDomain, profile, subjectAltName,
                string.IsNullOrWhiteSpace(issued.SerialNumber) ? certificate.SerialNumber : issued.SerialNumber,
                certificate.Thumbprint, algorithm,
                new DateTimeOffset(certificate.NotBefore.ToUniversalTime()), new DateTimeOffset(certificate.NotAfter.ToUniversalTime()),
                certificate.ExportCertificatePem(), issued.Chain ?? string.Empty, reference, MyCertificate.Issued, now, null);
        }
    }

    /// <summary>A certificate was issued but could not be recorded: nobody can use it, so it should not stay trusted.</summary>
    /// <summary>
    /// Takes back a certificate that could not be kept: nothing points at its key, which is made unusable, and
    /// what Sigyll issued is revoked. It never throws, for it runs when something already went wrong, and a
    /// vault that will not disable the key must not leave the certificate trusted.
    /// </summary>
    private async Task TakeBackAsync(IPrivateKeyVault vault, string? reference, string? issuedSerial)
    {
        if (reference != null)
        {
            try
            {
                await vault.DisableAsync(reference, CancellationToken.None);
            }
            catch (Exception ex) when (NotKept(ex))
            {
                logger.LogError("The key of a certificate that was not kept could not be disabled in the key vault: {Reason}", ex.Message);
            }
        }

        if (issuedSerial != null)
        {
            await RevokeUnrecorded(issuedSerial);
        }
    }

    /// <summary>The key vault or the database failed, as opposed to a bug: the person is told in a sentence.</summary>
    private static bool NotKept(Exception ex) => ex is InvalidOperationException or HttpRequestException or IOException or NpgsqlException;

    /// <param name="done">"ordered" or "renewed".</param>
    private static string NotKeptText(string? issuedSerial, string done) => issuedSerial == null
        ? $"UdapEd could not store a key for the certificate, so nothing was {done}. Try again in a moment."
        : $"Sigyll made the certificate, and UdapEd could not keep its key or record it, so nothing was {done}: the new certificate was taken back. Try again in a moment.";

    private async Task RevokeUnrecorded(string serialNumber)
    {
        try
        {
            await sigyll.RevokeCertificateAsync(serialNumber, "cessationOfOperation", CancellationToken.None);
        }
        catch (SigyllException ex) when (ex.Error == CertificateSetService.Problems.NotRevocable)
        {
            // From an authority nobody trusts: there is nothing to take back.
        }
        catch (Exception ex) when (ex is SigyllException or NpgsqlException or HttpRequestException)
        {
            logger.LogError("Certificate {Serial} was issued but not recorded, and could not be revoked at Sigyll: {Reason}", serialNumber, ex.Message);
        }
    }

    /// <param name="renewalNotice">How long before its end a certificate that is meant to work is worth renewing.</param>
    internal static MyCertificate Shown(StoredAccountCertificate stored, DateTimeOffset now, TimeSpan renewalNotice) => new()
    {
        Id = stored.Id,
        Label = stored.Label,
        SubjectAltName = stored.SubjectAltName,
        TrustDomain = stored.TrustDomain,
        Profile = stored.Profile,
        SerialNumber = stored.SerialNumber,
        Thumbprint = stored.Thumbprint,
        KeyAlgorithm = stored.KeyAlgorithm,
        NotBefore = stored.NotBefore,
        NotAfter = stored.NotAfter,
        // Revoked is recorded; expired is only what the dates say.
        State = stored.State == MyCertificate.Revoked ? MyCertificate.Revoked : stored.NotAfter <= now ? MyCertificate.Expired : MyCertificate.Issued,
        CreatedAt = stored.CreatedAt,
        RevokedAt = stored.RevokedAt,
        CertificatePem = stored.CertificatePem,
        SubjectAltNames = [.. stored.SubjectAltNames],
        Uploaded = stored.Uploaded,
        SetId = stored.Set?.SetId,
        SetName = stored.Set?.SetName,
        SetRecipe = stored.Set?.Recipe,
        ExpectedToWork = stored.Set?.ExpectedToWork ?? true,
        FaultCode = stored.Set?.FaultCode,
        FaultDescription = stored.Set?.FaultDescription,
        Warning = stored.Set?.Warning,
        EntryFingerprint = stored.Set?.Fingerprint,
        EntryId = stored.Set?.EntryId,
        Renewal = RenewalDue(stored, now, renewalNotice)
    };

    /// <summary>
    /// Why a certificate that is meant to work no longer does, or soon will not. One made wrong on purpose is
    /// as it should be whatever its dates say.
    /// </summary>
    private static string? RenewalDue(StoredAccountCertificate stored, DateTimeOffset now, TimeSpan notice) => stored switch
    {
        { Set.ExpectedToWork: false } => null,
        // Nothing here can renew it, so nothing is said about renewing it.
        { Uploaded: true } => null,
        { State: MyCertificate.Revoked } => MyCertificate.Renewals.Revoked,
        _ when stored.NotAfter <= now => MyCertificate.Renewals.Expired,
        _ when stored.NotAfter - now <= notice => MyCertificate.Renewals.ExpiresSoon,
        _ => null
    };

    /// <summary>
    /// A sentence for the person that says which step failed. What Sigyll said is about the request; it never
    /// holds a token, a signed request or a key.
    /// </summary>
    internal static string Explain(SigyllException failure, string doing)
    {
        if (failure.Status == 429)
        {
            // Which limit was reached is in Sigyll's own words; when to try again is worked out from its answer.
            var again = failure.RetryAfter is { } wait && wait > TimeSpan.Zero ? $"Try again in {Wait(wait)}." : "Try again later.";

            return $"Sigyll is not taking more requests from UdapEd for now. {again} Sigyll said: {failure.Message}";
        }

        // No answer at all: the message already says where Sigyll was looked for and what went wrong.
        if (failure.Status == null && failure.Step != SigyllSteps.Setup)
        {
            return failure.Message;
        }

        return failure.Step switch
        {
            SigyllSteps.Setup => $"UdapEd is not connected to Sigyll, the certificate service. {failure.Message}",
            SigyllSteps.Token => $"Sigyll did not let UdapEd sign in, so {doing} was not tried. Sigyll said: {failure.Message}",
            _ => $"Sigyll refused while {doing}. Sigyll said: {failure.Message}"
        };
    }

    private static string Wait(TimeSpan wait) => wait.TotalMinutes >= 1.5
        ? $"{Math.Ceiling(wait.TotalMinutes):0} minutes"
        : $"{Math.Max(1, Math.Ceiling(wait.TotalSeconds)):0} seconds";
}
