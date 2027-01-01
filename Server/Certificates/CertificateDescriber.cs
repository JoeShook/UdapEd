#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Certificates;

/// <summary>
/// Reads a signing request or a certificate apart into names and values a person can be shown. Both hold
/// public things only. The page renders what this returns and decodes nothing itself.
/// </summary>
public static class CertificateDescriber
{
    private const string SubjectAltNameOid = "2.5.29.17";
    private const string CrlDistributionPointsOid = "2.5.29.31";
    private const string AuthorityInformationAccessOid = "1.3.6.1.5.5.7.1.1";
    private const string AuthorityKeyIdentifierOid = "2.5.29.35";
    private const string NotThere = "(not in the certificate)";

    private static readonly Dictionary<string, string> SignatureAlgorithms = new()
    {
        ["1.2.840.10045.4.3.2"] = "ECDSA with SHA-256",
        ["1.2.840.10045.4.3.3"] = "ECDSA with SHA-384",
        ["1.2.840.10045.4.3.4"] = "ECDSA with SHA-512",
        ["1.2.840.113549.1.1.11"] = "RSA with SHA-256 (PKCS #1 v1.5)",
        ["1.2.840.113549.1.1.12"] = "RSA with SHA-384 (PKCS #1 v1.5)",
        ["1.2.840.113549.1.1.13"] = "RSA with SHA-512 (PKCS #1 v1.5)",
        ["1.2.840.113549.1.1.10"] = "RSA with PSS padding"
    };

    private static readonly (X509KeyUsageFlags Flag, string Name)[] KeyUsages =
    [
        (X509KeyUsageFlags.DigitalSignature, "digital signature"),
        (X509KeyUsageFlags.NonRepudiation, "non-repudiation"),
        (X509KeyUsageFlags.KeyEncipherment, "key encipherment"),
        (X509KeyUsageFlags.DataEncipherment, "data encipherment"),
        (X509KeyUsageFlags.KeyAgreement, "key agreement"),
        (X509KeyUsageFlags.KeyCertSign, "signing certificates"),
        (X509KeyUsageFlags.CrlSign, "signing revocation lists"),
        (X509KeyUsageFlags.EncipherOnly, "encipher only"),
        (X509KeyUsageFlags.DecipherOnly, "decipher only")
    ];

    private static readonly Dictionary<string, string> ExtendedKeyUsages = new()
    {
        ["1.3.6.1.5.5.7.3.1"] = "server authentication",
        ["1.3.6.1.5.5.7.3.2"] = "client authentication",
        ["1.3.6.1.5.5.7.3.3"] = "code signing",
        ["1.3.6.1.5.5.7.3.4"] = "email protection",
        ["1.3.6.1.5.5.7.3.8"] = "time stamping",
        ["1.3.6.1.5.5.7.3.9"] = "OCSP signing"
    };

    /// <summary>A PKCS#10 signing request, PEM, read apart. Its own signature is checked on the way.</summary>
    /// <exception cref="CryptographicException">The text is not a signing request, or its signature is wrong.</exception>
    public static SigningRequestDetails SigningRequest(string pem)
    {
        // Loading checks the request's signature against the public key inside it. The hash named here is
        // only for signing something new with the request, which is never done.
        var request = CertificateRequest.LoadSigningRequestPem(
            pem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, RSASignaturePadding.Pkcs1);

        var names = request.CertificateExtensions.FirstOrDefault(extension => extension.Oid?.Value == SubjectAltNameOid);

        return new SigningRequestDetails
        {
            Pem = pem.Trim(),
            Fields =
            [
                Field("Subject", request.SubjectName.Name),
                Field("Subject alternative name", names == null ? "(none asked for)" : Lines(GeneralNames(names.RawData))),
                Field("Public key", Key(request.PublicKey)),
                Field("Signature algorithm", SignatureAlgorithm(SigningRequestSignatureOid(pem))),
                Field("Signature", "Made with the private key and checked against the public key above: whoever sent this holds the private key.")
            ]
        };
    }

    /// <summary>A certificate, PEM, read apart, with the authorities in <paramref name="chainPem"/> above it.</summary>
    /// <param name="chainPem">Zero or more certificates, PEM, the issuer of the certificate first.</param>
    /// <exception cref="CryptographicException">The text is not a certificate.</exception>
    public static CertificateDetails Certificate(string certificatePem, string? chainPem)
    {
        using var certificate = X509Certificate2.CreateFromPem(certificatePem);
        var above = new X509Certificate2Collection();

        try
        {
            if (!string.IsNullOrWhiteSpace(chainPem))
            {
                above.ImportFromPem(chainPem);
            }

            var details = new CertificateDetails { Fields = Fields(certificate) };
            var below = certificate;

            foreach (var authority in above)
            {
                details.Chain.Add(new CertificateChainEntry
                {
                    Subject = authority.SubjectName.Name,
                    Issuer = authority.IssuerName.Name,
                    Issued = below.SubjectName.Name,
                    Linked = Issued(authority, below),
                    Root = authority.SubjectName.RawData.AsSpan().SequenceEqual(authority.IssuerName.RawData),
                    ValidUntil = Date(authority.NotAfter),
                    ValidUntilTime = authority.NotAfter.ToUniversalTime()
                });

                below = authority;
            }

            return details;
        }
        finally
        {
            foreach (var authority in above)
            {
                authority.Dispose();
            }
        }
    }

    private static List<SigyllField> Fields(X509Certificate2 certificate)
    {
        var extensions = certificate.Extensions;
        var names = extensions.FirstOrDefault(extension => extension.Oid?.Value == SubjectAltNameOid);
        var keyUsage = extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        var extendedKeyUsage = extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        var basicConstraints = extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        var revocationLists = extensions.FirstOrDefault(extension => extension.Oid?.Value == CrlDistributionPointsOid);
        var access = extensions.FirstOrDefault(extension => extension.Oid?.Value == AuthorityInformationAccessOid) is { } found
            ? new X509AuthorityInformationAccessExtension(found.RawData, found.Critical)
            : null;

        var fields = new List<SigyllField>
        {
            Field("Subject", certificate.SubjectName.Name),
            Field("Issuer", certificate.IssuerName.Name),
            Field("Serial number", certificate.SerialNumber),
            Moment("Valid from", certificate.NotBefore),
            Moment("Valid until", certificate.NotAfter),
            Field("Subject alternative name", names == null ? NotThere : Lines(GeneralNames(names.RawData))),
            Field("Public key", Key(certificate.PublicKey)),
            Field("Signature algorithm", SignatureAlgorithm(certificate.SignatureAlgorithm.Value)),
            Field("Key usage", keyUsage == null
                ? NotThere
                : string.Join(", ", KeyUsages.Where(usage => keyUsage.KeyUsages.HasFlag(usage.Flag)).Select(usage => usage.Name))),
            Field("Extended key usage", extendedKeyUsage == null
                ? NotThere
                : Lines(extendedKeyUsage.EnhancedKeyUsages.Cast<Oid>().Select(ExtendedKeyUsage))),
            Field("Basic constraints", basicConstraints == null
                ? NotThere
                : !basicConstraints.CertificateAuthority
                    ? "Not a certificate authority: it cannot issue certificates."
                    : basicConstraints.HasPathLengthConstraint
                        ? $"A certificate authority, with at most {basicConstraints.PathLengthConstraint} more below it."
                        : "A certificate authority."),
            Field("Revocation list (CRL)", revocationLists == null ? NotThere : Lines(Uris(revocationLists.RawData))),
            Field("Issuer's certificate (AIA)", access == null ? NotThere : Lines(access.EnumerateCAIssuersUris()))
        };

        if (access?.EnumerateOcspUris().ToList() is { Count: > 0 } responders)
        {
            fields.Add(Field("Revocation responder (OCSP)", Lines(responders)));
        }

        fields.Add(Field("Thumbprint (SHA-1)", certificate.Thumbprint));
        fields.Add(Field("Thumbprint (SHA-256)", certificate.GetCertHashString(HashAlgorithmName.SHA256)));

        return fields;
    }

    /// <summary>Whether <paramref name="issued"/> names <paramref name="authority"/> as its issuer. Names and key identifiers are compared; no signature is checked.</summary>
    private static bool Issued(X509Certificate2 authority, X509Certificate2 issued)
    {
        if (!issued.IssuerName.RawData.AsSpan().SequenceEqual(authority.SubjectName.RawData))
        {
            return false;
        }

        var theirs = issued.Extensions.FirstOrDefault(extension => extension.Oid?.Value == AuthorityKeyIdentifierOid) is { } found
            ? new X509AuthorityKeyIdentifierExtension(found.RawData, found.Critical).KeyIdentifier
            : null;
        var own = authority.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()?.SubjectKeyIdentifier;

        return theirs == null || own == null || string.Equals(Convert.ToHexString(theirs.Value.Span), own, StringComparison.OrdinalIgnoreCase);
    }

    private static string Key(PublicKey key)
    {
        if (key.GetECDsaPublicKey() is { } ecdsa)
        {
            using (ecdsa)
            {
                return $"ECDSA, curve P-{ecdsa.KeySize}";
            }
        }

        if (key.GetRSAPublicKey() is { } rsa)
        {
            using (rsa)
            {
                return $"RSA, {rsa.KeySize} bits";
            }
        }

        return key.Oid.FriendlyName ?? key.Oid.Value ?? "(unknown)";
    }

    private static string SignatureAlgorithm(string? oid) =>
        oid == null ? "(unknown)" : SignatureAlgorithms.GetValueOrDefault(oid) ?? new Oid(oid).FriendlyName ?? oid;

    private static string ExtendedKeyUsage(Oid usage) =>
        usage.Value is { } oid && ExtendedKeyUsages.TryGetValue(oid, out var name) ? $"{name} ({oid})" : usage.FriendlyName ?? usage.Value ?? "(unknown)";

    /// <summary>
    /// The algorithm a signing request is signed with. A request is three parts in a row: what is asked for,
    /// the signature algorithm, the signature (RFC 2986 section 4.2).
    /// </summary>
    private static string SigningRequestSignatureOid(string pem)
    {
        var where = PemEncoding.Find(pem);
        var request = new AsnReader(Convert.FromBase64String(pem[where.Base64Data]), AsnEncodingRules.DER).ReadSequence();
        request.ReadEncodedValue();

        return request.ReadSequence().ReadObjectIdentifier();
    }

    /// <summary>The names in a subject alternative name extension (RFC 5280 section 4.2.1.6), each as "kind: value".</summary>
    private static IEnumerable<string> GeneralNames(byte[] extension)
    {
        var names = new AsnReader(extension, AsnEncodingRules.DER).ReadSequence();

        while (names.HasData)
        {
            var tag = names.PeekTag();

            if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue is 1 or 2 or 6)
            {
                var value = names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, tag.TagValue));
                yield return tag.TagValue switch { 1 => "Email: ", 2 => "DNS: ", _ => "URI: " } + value;
            }
            else if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 7)
            {
                yield return "IP: " + new IPAddress(names.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)));
            }
            else
            {
                names.ReadEncodedValue();
                yield return "(a name of another kind)";
            }
        }
    }

    /// <summary>
    /// Every URI in an extension, wherever it sits. A CRL distribution point nests its URI several layers
    /// down (RFC 5280 section 4.2.1.13), and a URI is always the context tag 6.
    /// </summary>
    private static List<string> Uris(ReadOnlyMemory<byte> encoded)
    {
        var uris = new List<string>();
        Collect(encoded);

        return uris;

        void Collect(ReadOnlyMemory<byte> values)
        {
            while (!values.IsEmpty)
            {
                var tag = AsnDecoder.ReadEncodedValue(values.Span, AsnEncodingRules.DER, out var offset, out var length, out var consumed);

                if (tag is { TagClass: TagClass.ContextSpecific, TagValue: 6, IsConstructed: false })
                {
                    uris.Add(System.Text.Encoding.ASCII.GetString(values.Span.Slice(offset, length)));
                }
                else if (tag.IsConstructed)
                {
                    Collect(values.Slice(offset, length));
                }

                values = values[consumed..];
            }
        }
    }

    private static string Lines(IEnumerable<string> values) => string.Join("\n", values) is { Length: > 0 } text ? text : "(empty)";

    private static string Date(DateTime local) => local.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);

    private static SigyllField Field(string name, string value) => new() { Name = name, Value = value };

    /// <summary>A time as the certificate states it, in UTC, with the moment itself for a page to say in the reader's time.</summary>
    private static SigyllField Moment(string name, DateTime local) => new() { Name = name, Value = Date(local), Time = local.ToUniversalTime() };
}
