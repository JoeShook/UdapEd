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
using Udap.Util.Extensions;
using UdapEd.Server.Extensions;
using UdapEd.Shared;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>
/// The client certificate a browser session signs with. However a certificate arrives (a file the person
/// uploaded, a packaged test certificate, one of the person's own from the certificate service), it becomes
/// the session's certificate here and nowhere else, so every way in leaves the session the same.
/// </summary>
public static class ClientCertificateSession
{
    /// <summary>
    /// The session keeps the certificate and key as a PKCS#12 under this fixed password. The code that signs
    /// opens it with the same one.
    /// </summary>
    public const string StoredPassword = "ILikePasswords";

    // The id of the person's own certificate, while that is the session's certificate.
    private const string FromAccount = "udap_clientCertificateFromAccount";

    /// <summary>
    /// Opens the PKCS#12 with the first of <paramref name="passwords"/> that fits and makes it the session's
    /// client certificate. The intermediates the file carries are kept for the x5c header, to be included when
    /// asked. When no password fits, nothing changes and the answer says <see cref="CertLoadedEnum.InvalidPassword"/>.
    /// </summary>
    public static CertificateStatusViewModel ActivateClientCertificate(
        this ISession session, byte[] pkcs12, ILogger logger, params string?[] passwords)
    {
        var result = new CertificateStatusViewModel
        {
            CertLoaded = CertLoadedEnum.InvalidPassword,
            UserSuppliedCertificate = (session.GetInt32(UdapEdConstants.UDAP_CLIENT_UPLOADED_CERTIFICATE) ?? 0) != 0
        };

        foreach (var password in passwords)
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadPkcs12(pkcs12, password, X509KeyStorageFlags.Exportable);
                var stored = Convert.ToBase64String(certificate.Export(X509ContentType.Pkcs12, StoredPassword));

                session.SetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY, stored);
                session.StorePkcs12Intermediates(
                    UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES,
                    UdapEdConstants.UDAP_PKCS12_INTERMEDIATE_CERTIFICATES, pkcs12, password, certificate, logger);
                // Whatever was loaded before, this one is not yet known to be the person's own.
                session.Remove(FromAccount);

                Describe(certificate, result);

                break;
            }
            catch (CryptographicException ex)
            {
                // Says what was wrong with the file or the password, never the password.
                logger.LogWarning("The client certificate could not be opened: {Reason}", ex.Message);
            }
        }

        return result;
    }

    /// <summary>Records that the session's certificate is the signed-in person's own, so it leaves with them.</summary>
    public static void MarkClientCertificateFromAccount(this ISession session, Guid id) =>
        session.SetString(FromAccount, id.ToString("N"));

    /// <summary>The id of the person's own certificate the session signs with; null when it signs with another, or none.</summary>
    public static Guid? AccountClientCertificate(this ISession session) =>
        Guid.TryParseExact(session.GetString(FromAccount), "N", out var id) ? id : null;

    /// <summary>The session has no client certificate afterwards.</summary>
    public static void ClearClientCertificate(this ISession session)
    {
        session.Remove(UdapEdConstants.UDAP_CLIENT_CERTIFICATE_WITH_KEY);
        session.Remove(UdapEdConstants.UDAP_CLIENT_CERTIFICATE);
        session.Remove(UdapEdConstants.UDAP_CLIENT_UPLOADED_CERTIFICATE);
        session.Remove(UdapEdConstants.UDAP_INTERMEDIATE_CERTIFICATES);
        session.Remove(UdapEdConstants.UDAP_PKCS12_INTERMEDIATE_CERTIFICATES);
        session.Remove(FromAccount);
    }

    private static void Describe(X509Certificate2 certificate, CertificateStatusViewModel result)
    {
        result.DistinguishedName = certificate.SubjectName.Name;
        result.Thumbprint = certificate.Thumbprint;
        result.CertLoaded = certificate.NotAfter < DateTime.Now.Date ? CertLoadedEnum.Expired : CertLoadedEnum.Positive;
        result.SubjectAltNames = certificate
            .GetSubjectAltNames(n => n.TagNo == (int)X509Extensions.GeneralNameType.URI)
            .Select(tuple => tuple.Item2)
            .ToList();
        result.PublicKeyAlgorithm = certificate.GetPublicKeyAlgorithm();
        result.Issuer = certificate.IssuerName.EnumerateRelativeDistinguishedNames().FirstOrDefault()?.GetSingleElementValue() ?? string.Empty;
    }
}
