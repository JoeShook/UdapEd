using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Text;
using Udap.Util.Extensions;
using UdapEd.Shared.Extensions;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;
using System;
using System.Numerics;

namespace UdapEd.Shared.Model;
public class CertificateDisplayBuilder
{
    private readonly X509Certificate2 _cert;

    public CertificateDisplayBuilder(X509Certificate2 cert)
    {
        _cert = cert;
    }

    /// <summary>
    /// Every certificate of a JWT's <c>x5c</c> header read apart, in the header's order: the signing certificate
    /// first, then whatever the sender put after it. <see cref="CertificateViewModel.Size"/> is the signing certificate's.
    /// </summary>
    public static CertificateViewModel? FromX5c(IList<string> certificates)
    {
        CertificateViewModel? all = null;

        foreach (var encoded in certificates)
        {
            using var certificate = X509Certificate2.CreateFromPem(Convert.FromBase64String(encoded).ToPemFormat());

            if (new CertificateDisplayBuilder(certificate).BuildCertificateDisplayData() is not { } one)
            {
                continue;
            }

            if (all == null)
            {
                all = one;
                all.Size = System.Text.Encoding.UTF8.GetByteCount(encoded);
                all.X5cWarning = X5cChain.MissingIssuerWarning(certificates);
            }
            else
            {
                all.TableDisplay.AddRange(one.TableDisplay);
            }
        }

        return all;
    }

    public CertificateViewModel? BuildCertificateDisplayData()
    {
        var data = new Dictionary<string, string>();

        data.Add("Serial Number", GetSerialNumber(_cert));
        data.Add("Subject", _cert.Subject);
        data.Add("Subject Alternative Names", GetSANs(_cert));
        data.Add("Public Key Algorithm", GetPublicKeyAlgorithm(_cert));
        data.Add("Certificate Policy", BuildPolicyInfo(_cert));
        data.Add("Start Date", _cert.GetEffectiveDateString());
        data.Add("End Date", _cert.GetExpirationDateString());
        data.Add("Key Usage", GetKeyUsage(_cert));
        // data.Add("Extended Key Usage", GetExtendedKeyUsage(cert));
        data.Add("Issuer", _cert.Issuer);
        data.Add("Subject Key Identifier", GetSubjectKeyIdentifier(_cert));
        data.Add("Authority Key Identifier", GetAuthorityKeyIdentifier(_cert));

        var aiaUrls = GetAIAUrls(_cert);
        int i = 0;
        
        foreach (var url in aiaUrls ?? new List<string>())
        {
            data.Add(aiaUrls?.Count > 1 ? 
                $"[{i}] Authority Information Access" :
                "Authority Information Access"
                , url);
            i++;
        }

        var crlUrls = GetCrlDistributionPoints(_cert);
        i = 0;

        foreach (var url in crlUrls ?? new List<string>())
        {
            data.Add(crlUrls?.Count > 1 ?
                $"[{i}] CRL Distribution" :
                "CRL Distribution"
                , url);
            i++;
        }

        data.Add("Thumbprint SHA1", _cert.Thumbprint);

        var result = new CertificateViewModel();
        result.Size = _cert.RawData.Length;
        result.TableDisplay.Add(data);
        return result;
    }

    private static List<string>? GetAIAUrls(X509Certificate2 cert)
    {
        var aiaExtensions =
            cert.Extensions["1.3.6.1.5.5.7.1.1"] as X509AuthorityInformationAccessExtension;

        if (aiaExtensions == null)
        {
            return null;
        }

        var urls = new List<string>();
        foreach (var url in aiaExtensions!.EnumerateCAIssuersUris())
        {
            urls.Add(url);
        }

        return urls;
    }

    private string GetPublicKeyAlgorithm(X509Certificate2 cert)
    {
        string keyAlgOid = cert.GetKeyAlgorithm();
        var oid = new Oid(keyAlgOid);

        // An ML-DSA key has no size to tell: its parameter set is its name.
        if (cert.GetPublicKeyAlgorithm() == CertificateExtensions.MlDsa)
        {
            return cert.GetDefaultSigningAlgorithm() ?? keyAlgOid;
        }

        var key = cert.GetRSAPublicKey() as AsymmetricAlgorithm ?? cert.GetECDsaPublicKey();
        return $"{oid.FriendlyName} ({key?.KeySize})";
    }

    private const string SerialHexLabel = "Hex : ";

    /// <summary>
    /// A serial number as hexadecimal the way a revocation list is shown: upper case, whole bytes, and without
    /// the zero byte its encoding puts in front of a number whose first bit is set. That byte only says the
    /// number is positive; it is not part of it, and with it a serial number does not look like its entry in a list.
    /// </summary>
    public static string SerialHex(string hex)
    {
        var digits = hex.Trim().TrimStart('0').ToUpperInvariant();

        return digits.Length == 0 ? "00" : digits.Length % 2 == 0 ? digits : "0" + digits;
    }

    /// <summary>The serial number, as <see cref="SerialHex"/> gives it, from a certificate's displayed fields; null when it is not there.</summary>
    public static string? SerialHexOf(IReadOnlyDictionary<string, string> display) =>
        display.TryGetValue("Serial Number", out var shown)
            ? shown.Split('\n').Select(line => line.Trim()).FirstOrDefault(line => line.StartsWith(SerialHexLabel, StringComparison.Ordinal))?[SerialHexLabel.Length..].Trim()
            : null;

    private string GetSerialNumber(X509Certificate2 cert)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{SerialHexLabel}{SerialHex(cert.SerialNumber)}");
        sb.AppendLine($"Decimal : {new BigInteger(cert.GetSerialNumber())}");

        return sb.ToString();
    }

    private string GetSANs(X509Certificate2 cert)
    {
        var sans = cert.GetSubjectAltNames();

        if (!sans.Any())
        {
            return string.Empty;
        }

        var sb = new StringBuilder();

        foreach (var tuple in sans)
        {
            sb.AppendLine($"{tuple.Item1} : {tuple.Item2}");
        }

        return sb.ToString();
    }

    private string BuildPolicyInfo(X509Certificate2 cert)
    {
        var extension = cert.GetExtensionValue("2.5.29.32") as Asn1OctetString;
        if (extension == null)
        {
            return string.Empty;
        }
        var policies = extension.GetOctets();
        var policyInfoList = CertificatePolicies.GetInstance(policies).GetPolicyInformation();
        return string.Join("\r\n", policyInfoList.Select(p => p.PolicyIdentifier.ToString()));
    }

    private string GetKeyUsage(X509Certificate2 cert)
    {
        var extensions = cert.Extensions.OfType<X509KeyUsageExtension>().ToList();

        if (!extensions.Any())
        {
            return String.Empty;
        }

        var keyUsage = extensions.First().KeyUsages;

        return string.Join("; ", keyUsage.ToKeyUsageToString());
    }

    private string GetExtendedKeyUsage(X509Certificate2 cert)
    {
        var ext = cert.GetExtensionValue(X509Extensions.ExtendedKeyUsage.Id) as Asn1OctetString;

        if (ext == null)
        {
            return string.Empty;
        }

        var instance = ExtendedKeyUsage.GetInstance(Asn1Object.FromByteArray(ext.GetOctets()));

        var joe = instance.GetAllUsages();
        return joe.ToString();
    }

    private string GetSubjectKeyIdentifier(X509Certificate2 cert)
    {
        var extensions = cert.Extensions.OfType<X509SubjectKeyIdentifierExtension>().ToList();

        if (!extensions.Any())
        {
            return string.Empty;
        }

        return extensions.First().SubjectKeyIdentifier ?? string.Empty;
    }

    private string GetAuthorityKeyIdentifier(X509Certificate2 cert)
    {
        var extensions = cert.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().ToList();

        if (!extensions.Any())
        {
            return string.Empty;
        }

        var bytes = extensions.First().KeyIdentifier?.ToArray();

        if (bytes == null)
        {
            return string.Empty;
        }

        return CreateByteStringRep(bytes);
    }

    private static List<string>? GetCrlDistributionPoints(X509Certificate2 cert)
    {
        var ext = cert.GetExtensionValue(X509Extensions.CrlDistributionPoints.Id);

        if (ext == null)
        {
            return null;
        }

        var distPoints = CrlDistPoint.GetInstance(ext);
        var urls = new List<string>();

        foreach (var distPoint in distPoints.GetDistributionPoints())
        {
            if (distPoint.DistributionPointName != null
                && distPoint.DistributionPointName.Type == DistributionPointName.FullName)
            {
                var names = GeneralNames.GetInstance(distPoint.DistributionPointName.Name);

                foreach (var generalName in names.GetNames())
                {
                    var name = generalName.Name.ToString();
                    if (name != null)
                    {
                        urls.Add(name);
                    }
                }
            }
        }

        return urls;
    }

    private static string CreateByteStringRep(byte[] bytes)
    {
        var c = new char[bytes.Length * 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i] >> 4;
            c[i * 2] = (char)(55 + b + (((b - 10) >> 31) & -7));
            b = bytes[i] & 0xF;
            c[i * 2 + 1] = (char)(55 + b + (((b - 10) >> 31) & -7));
        }
        return new string(c);

    }
}
