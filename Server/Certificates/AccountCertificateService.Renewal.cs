#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;
using Problems = UdapEd.Server.Certificates.CertificateSetService.Problems;

namespace UdapEd.Server.Certificates;

/// <summary>
/// Renewing one certificate. Sigyll makes a new certificate with the names the old one has, and for a
/// certificate of a set, from its recipe's entry as that is now, fault and all. The new one takes the old
/// one's place: the same entry in the person's list, a new key. The old certificate is left alone until the
/// new one is kept, so a renewal that fails part-way leaves the person with what they had.
/// </summary>
public sealed partial class AccountCertificateService
{
    private const string Superseded = "superseded";

    /// <summary>
    /// Renews the person's certificate and returns the new one. Null when they have no such certificate. Any
    /// certificate can be renewed, also one that is revoked or expired.
    /// </summary>
    public async Task<MyCertificate?> RenewAsync(CertificateOwner owner, Guid id, CancellationToken token = default)
    {
        if (await store.GetAsync(owner.Issuer, owner.Subject, id, token) is not { } stored)
        {
            return null;
        }

        if (stored.Uploaded)
        {
            throw new AccountCertificateException(NotIssuedHere("renew"), invalid: true);
        }

        var vault = vaults.For(VaultPurpose);

        if (vault.Problem is { } problem)
        {
            throw new AccountCertificateException(problem);
        }

        var now = _clock.GetUtcNow();
        var renewal = new SigyllRenewal { Requester = Requester(owner) };
        // New for every request, so a repeat of this very call never makes a second certificate.
        var idempotencyKey = IdempotencyKey(Guid.NewGuid());
        string? reference = null, issuedSerial = null;
        StoredAccountCertificate renewed;

        try
        {
            if (stored.Set == null)
            {
                // Asked for on its own: the key is made here, as it was the first time, and is in the vault before Sigyll is asked.
                using var key = CertificateKeys.Create(stored.KeyAlgorithm);
                renewal.Csr = CertificateKeys.SigningRequestPem(key, stored.Label, UriNamesOf(stored));
                reference = await vault.StoreAsync(key.ExportPkcs8PrivateKeyPem(), token);

                var issued = await sigyll.RenewCertificateAsync(stored.SerialNumber, renewal, idempotencyKey, token);
                issuedSerial = issued.SerialNumber;
                renewed = Recorded(
                    stored.Id, stored.Label, stored.TrustDomain, issued.Profile ?? stored.Profile, stored.SubjectAltName, stored.KeyAlgorithm,
                    key, issued, reference, now) with { SubjectAltNames = stored.SubjectAltNames, CreatedAt = stored.CreatedAt };
            }
            else
            {
                // Of a set: Sigyll makes the key, and hands it over once under a password made for this one request.
                var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
                renewal.P12Password = password;

                var issued = await sigyll.RenewCertificateAsync(stored.SerialNumber, renewal, idempotencyKey, token);
                issuedSerial = issued.SerialNumber;

                var opened = OpenedCertificate.Open(stored.Label, Pkcs12(issued), password, issued.Certificate, issued.Chain, issued.SerialNumber);
                // The person waited for Sigyll; their giving up now must not leave a certificate without its key.
                reference = await vault.StoreAsync(opened.PrivateKeyPem, CancellationToken.None);
                renewed = Renewed(stored, issued, opened, reference, now);
                // Made from the recipe as it is now, which may be newer than the one last read.
                recipes.Forget();
            }

            issuedSerial = renewed.SerialNumber;

            if (!await store.ReplaceAsync(owner.Issuer, owner.Subject, stored.VaultReference, renewed, CancellationToken.None))
            {
                throw new AccountCertificateException("This certificate was renewed or deleted meanwhile. Look at your certificates again.");
            }
        }
        catch (Exception ex)
        {
            // Nothing points at the new key, and nobody can use the new certificate: neither is left usable.
            await TakeBackAsync(vault, reference, issuedSerial);

            if (ex is SigyllException refused)
            {
                throw new AccountCertificateException(RenewalRefused(refused));
            }

            if (NotKept(ex))
            {
                logger.LogError("Certificate {Serial} could not be renewed: {Kind}: {Reason}", stored.SerialNumber, ex.GetType().Name, ex.Message);
                throw new AccountCertificateException($"{NotKeptText(issuedSerial, "renewed")} You still have the certificate you had.");
            }

            throw;
        }

        logger.LogInformation("Certificate {Old} was renewed for its owner as {Serial}", stored.SerialNumber, renewed.SerialNumber);

        var shown = Shown(renewed, now);
        shown.RenewalWarning = await RetireAsync(stored, now);

        return shown;
    }

    /// <summary>
    /// Deals with the certificate a renewal replaced, once nothing points at it any more: one that could still
    /// be trusted is revoked, and its key is destroyed. Returns what the person is told when the certificate
    /// could not be revoked; it never throws, for the renewal itself is done.
    /// </summary>
    private async Task<string?> RetireAsync(StoredAccountCertificate replaced, DateTimeOffset now)
    {
        string? warning = null;

        if (replaced.TrustedAt(now))
        {
            try
            {
                await sigyll.RevokeCertificateAsync(replaced.SerialNumber, Superseded, CancellationToken.None);
            }
            catch (SigyllException ex) when (ex.Error == Problems.NotRevocable)
            {
                // From an authority nobody trusts: there is nothing to take back.
            }
            catch (Exception ex) when (ex is SigyllException or HttpRequestException)
            {
                logger.LogError("Certificate {Serial} was replaced by a renewal and could not be revoked at Sigyll: {Reason}", replaced.SerialNumber, ex.Message);
                warning = $"The certificate this one replaces ({replaced.SerialNumber}) could not be revoked, so it may still be trusted until {replaced.NotAfter.ToUniversalTime():yyyy-MM-dd}. Nobody holds its key. Tell whoever runs this UdapEd.";
            }
        }

        try
        {
            await DestroyKeyAsync(replaced, CancellationToken.None);
        }
        catch (AccountCertificateException)
        {
            // Already logged with the certificate's serial number. No record points at the key any more.
        }

        return warning;
    }

    /// <summary>The URIs a certificate asked for on its own carries, as they were asked for the first time.</summary>
    private static IReadOnlyList<string> UriNamesOf(StoredAccountCertificate stored)
    {
        string[] names = [.. stored.SubjectAltNames.Where(name => name.Type == UriName).Select(name => name.Value)];

        return names.Length > 0 ? names : [stored.SubjectAltName];
    }

    /// <summary>The record of a renewed certificate of a set: the old one's place, and everything else as Sigyll made it now.</summary>
    private static StoredAccountCertificate Renewed(
        StoredAccountCertificate stored, SigyllRenewed issued, OpenedCertificate opened, string reference, DateTimeOffset now)
    {
        var entry = issued.RecipeEntry;
        var given = issued.SubjectAltNames.Count > 0 ? issued.SubjectAltNames : entry?.SubjectAltNames ?? [];
        IReadOnlyList<CertificateName> names = given.Count > 0 ? [.. given.Select(name => new CertificateName(name.Type, name.Value))] : stored.SubjectAltNames;
        var revoked = (issued.Status ?? entry?.Status) == SigyllRecipeIssued.Revoked;
        var set = stored.Set!;

        return stored with
        {
            Profile = issued.Profile ?? entry?.Profile ?? stored.Profile,
            SubjectAltName = names.Count > 0 ? names[0].Value : stored.SubjectAltName,
            SerialNumber = opened.SerialNumber,
            Thumbprint = opened.Thumbprint,
            KeyAlgorithm = issued.KeyAlgorithm ?? entry?.KeyAlgorithm ?? stored.KeyAlgorithm,
            NotBefore = opened.NotBefore,
            NotAfter = opened.NotAfter,
            CertificatePem = opened.CertificatePem,
            ChainPem = opened.ChainPem,
            VaultReference = reference,
            State = revoked ? MyCertificate.Revoked : MyCertificate.Issued,
            RevokedAt = revoked ? issued.RevokedAt ?? entry?.RevokedAt ?? now : null,
            SubjectAltNames = names,
            // Without the entry, Sigyll said nothing new about what the certificate is meant to be.
            Set = set with
            {
                // A certificate from before Sigyll gave entry ids gets its entry's id here.
                EntryId = entry?.Id ?? set.EntryId,
                ExpectedToWork = entry?.ExpectedToWork ?? set.ExpectedToWork,
                FaultCode = entry == null ? set.FaultCode : entry.Fault?.Code,
                FaultDescription = entry == null ? set.FaultDescription : entry.Fault?.Description,
                Warning = issued.Warning ?? entry?.Warning,
                Fingerprint = issued.Recipe?.Fingerprint ?? entry?.Fingerprint
            }
        };
    }

    private static byte[] Pkcs12(SigyllCertificate issued)
    {
        try
        {
            return string.IsNullOrWhiteSpace(issued.Pkcs12)
                ? throw new AccountCertificateException("Sigyll answered the renewal without the file that holds the new key.")
                : Convert.FromBase64String(issued.Pkcs12);
        }
        catch (FormatException)
        {
            throw new AccountCertificateException("Sigyll answered the renewal with a file UdapEd could not read.");
        }
    }

    /// <summary>What Sigyll's audit trail is told about who asked: at most 256 characters.</summary>
    private static string Requester(CertificateOwner owner) => owner.Requester.Length > 256 ? owner.Requester[..256] : owner.Requester;

    private static string RenewalRefused(SigyllException refused)
    {
        var said = $"Sigyll said: {refused.Message}";

        return refused switch
        {
            // A route that is not there answers 404 without a problem code; a certificate that is not there has one.
            { Status: 404, Error: null } => "The certificate service this UdapEd is connected to cannot renew a certificate yet.",
            { Error: Problems.NotFound } => "Sigyll does not have this certificate as one of UdapEd's, so it cannot be renewed. Delete it and ask for a new one.",
            { Error: Problems.EntryGone } => $"The recipe this certificate was made from no longer has it, so it cannot be renewed. {said}",
            { Error: Problems.KeyNotAllowed } => $"This kind of certificate no longer allows the key this one has. Ask for a new certificate instead. {said}",
            { Error: Problems.NotGranted or Problems.RecipeNotOffered } => $"This kind of certificate is not offered to UdapEd any more. {said}",
            { Error: Problems.NameNotAllowed } => $"Sigyll no longer takes the name this certificate has. {said}",
            { Error: Problems.RequestInProgress } => $"Sigyll is still working on this very request. Look at your certificates again in a moment. {said}",
            _ => Explain(refused, "renewing the certificate")
        };
    }
}
