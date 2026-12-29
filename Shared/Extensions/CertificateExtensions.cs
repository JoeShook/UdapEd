#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Unicode;
using Udap.Model;

namespace UdapEd.Shared.Extensions;

public static class CertificateExtensions
{
    public static string GetPublicKeyAlgorithm(this X509Certificate2 certificate)
    {
        string keyAlgOid = certificate.GetKeyAlgorithm();
        var oid = new Oid(keyAlgOid);

        if (oid.Value == "1.2.840.113549.1.1.1")
        {
            return "RS";
        }

        if (oid.Value == "1.2.840.10045.2.1")
        {
            return "ES";
        }

        return "";
    }

    /// <summary>
    /// The JWS algorithm that fits the certificate's key, for a page to start with: RS256 for an RSA key, and
    /// for an elliptic curve key the one of its curve (ES256 for P-256, ES384 for P-384), since a curve signs
    /// with one algorithm only. Null for a key this tool has no algorithm for.
    /// </summary>
    public static string? GetDefaultSigningAlgorithm(this X509Certificate2 certificate)
    {
        switch (certificate.GetPublicKeyAlgorithm())
        {
            case "RS":
                return UdapConstants.SupportedAlgorithm.RS256;

            case "ES":
                using (var key = certificate.GetECDsaPublicKey())
                {
                    return key?.KeySize switch
                    {
                        256 => UdapConstants.SupportedAlgorithm.ES256,
                        384 => UdapConstants.SupportedAlgorithm.ES384,
                        _ => null
                    };
                }

            default:
                return null;
        }
    }

    public static string ToPemFormat(this byte[]? rawData, bool lineBreaks = false)
    {
        if (rawData == null)
        {
            return string.Empty;
        }

        const string pemHeader = "-----BEGIN CERTIFICATE-----";
        var rawDataString = Encoding.UTF8.GetString(rawData);

        if (rawDataString.StartsWith(pemHeader))
        {
            return rawDataString;
        }

        var pem = new StringBuilder();
        pem.AppendLine("-----BEGIN CERTIFICATE-----");
        pem.AppendLine(Convert.ToBase64String(rawData, lineBreaks ? Base64FormattingOptions.None : Base64FormattingOptions.InsertLineBreaks));
        pem.AppendLine("-----END CERTIFICATE-----");

        return pem.ToString();
    }

    public static string ExportToPem(this X509Certificate2 cert, bool lineBreaks = false)
    {
        var builder = new StringBuilder();
        builder.AppendLine("-----BEGIN CERTIFICATE-----");
        builder.AppendLine(Convert.ToBase64String(cert.Export(X509ContentType.Cert),
            lineBreaks ? Base64FormattingOptions.None : Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine("-----END CERTIFICATE-----");
        return builder.ToString();
    }

    public static string ExportPrivateKeyToPem(this X509Certificate2 cert, bool lineBreaks = false)
    {
        var builder = new StringBuilder();
        var privateKey = cert.GetRSAPrivateKey();
        if (privateKey != null)
        {
            var keyBytes = privateKey.ExportPkcs8PrivateKey();
            builder.AppendLine("-----BEGIN PRIVATE KEY-----");
            builder.AppendLine(Convert.ToBase64String(keyBytes,
                lineBreaks ? Base64FormattingOptions.None : Base64FormattingOptions.InsertLineBreaks));
            builder.AppendLine("-----END PRIVATE KEY-----");
        }
        return builder.ToString();
    }

    public static string SerializeCertificates(this X509Certificate2Collection certificates)
    {
        var serializedCertificates = certificates
            .Select(cert => Convert.ToBase64String(cert.Export(X509ContentType.Cert)))
            .ToList();

        var stringBuilder = new StringBuilder();
        stringBuilder.Append("[");

        for (int i = 0; i < serializedCertificates.Count; i++)
        {
            stringBuilder.Append("\"");
            stringBuilder.Append(serializedCertificates[i]);
            stringBuilder.Append("\"");

            if (i < serializedCertificates.Count - 1)
            {
                stringBuilder.Append(",");
            }
        }

        stringBuilder.Append("]");

        return stringBuilder.ToString();
    }

    public static X509Certificate2Collection DeserializeCertificates(this string? serializedCertificates)
    {
        if (string.IsNullOrEmpty(serializedCertificates))
        {
            return new X509Certificate2Collection();
        }

        var base64Strings = JsonSerializer.Deserialize<List<string>>(serializedCertificates);
        var certificates = new X509Certificate2Collection();

        foreach (var base64String in base64Strings)
        {
            var certBytes = Convert.FromBase64String(base64String);
            var certificate = X509CertificateLoader.LoadCertificate(certBytes);
            certificates.Add(certificate);
        }

        return certificates;
    }
}
