namespace UdapEd.Shared.Model;

/// <summary>
/// How one certificate was asked for and issued, step by step, for a person who wants to see it. The server
/// fills this in while it works on an order that asked for it, and it travels with that order's answer only:
/// it is not stored. Nothing here can be used again: no private key, no access token, no signature of a JWT.
/// </summary>
public class CertificateMechanics
{
    /// <summary>The key pair UdapEd made. Empty when the order stopped before a key was made.</summary>
    public List<SigyllField> Key { get; set; } = [];

    /// <summary>The signing request sent to the certificate service. Null when the order stopped before one was made.</summary>
    public SigningRequestDetails? SigningRequest { get; set; }

    /// <summary>What UdapEd sent to the certificate service and what came back, in order.</summary>
    public List<SigyllExchange> Exchanges { get; set; } = [];

    /// <summary>The certificate that came back. Null when none did.</summary>
    public CertificateDetails? Certificate { get; set; }

    /// <summary>True when the order stopped before there was anything to show.</summary>
    public bool IsEmpty => Key.Count == 0 && SigningRequest == null && Exchanges.Count == 0 && Certificate == null;
}

/// <summary>A PKCS#10 signing request, read apart. It holds a public key and names, and no secret.</summary>
public class SigningRequestDetails
{
    public List<SigyllField> Fields { get; set; } = [];

    public string Pem { get; set; } = string.Empty;
}

/// <summary>A certificate read apart, and the certificate authorities above it.</summary>
public class CertificateDetails
{
    public List<SigyllField> Fields { get; set; } = [];

    /// <summary>The authorities above the certificate, the one that issued it first.</summary>
    public List<CertificateChainEntry> Chain { get; set; } = [];
}

/// <summary>One certificate authority in a chain.</summary>
public class CertificateChainEntry
{
    public string Subject { get; set; } = string.Empty;

    public string Issuer { get; set; } = string.Empty;

    /// <summary>What this authority issued: the subject of the certificate before it in the chain.</summary>
    public string Issued { get; set; } = string.Empty;

    /// <summary>
    /// True when the certificate before this one names this one as its issuer: the issuer name there is the
    /// subject name here and, where both carry key identifiers, they are the same.
    /// </summary>
    public bool Linked { get; set; }

    /// <summary>True for a root: subject and issuer are the same name.</summary>
    public bool Root { get; set; }

    public string ValidUntil { get; set; } = string.Empty;

    /// <summary>The moment <see cref="ValidUntil"/> states.</summary>
    public DateTimeOffset? ValidUntilTime { get; set; }
}

/// <summary>Why an order was refused, with how far it got when the order asked to be shown that.</summary>
public class MyCertificateRefusal
{
    public string Message { get; set; } = string.Empty;

    public CertificateMechanics? Mechanics { get; set; }
}
