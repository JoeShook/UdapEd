namespace UdapEd.Shared;

public static class UdapEdConstants
{
    public static string UDAP_INTERMEDIATE_CERTIFICATES = "udap_intermediateCertificates";
    public const string UDAP_CLIENT_CERTIFICATE_WITH_KEY = "udap_clientCertificateWithKey";
    public const string UDAP_CLIENT_CERTIFICATE = "udap_clientCertificate";
    public const string UDAP_CLIENT_UPLOADED_CERTIFICATE = "udap_client_upladed_cert";
    public static string CERTIFICATION_INTERMEDIATE_CERTIFICATES = "certification_intermediateCertificates";
    // Intermediates found in the loaded PKCS#12 file: available for x5c, sent only once included.
    public const string UDAP_PKCS12_INTERMEDIATE_CERTIFICATES = "udap_pkcs12IntermediateCertificates";
    public const string CERTIFICATION_PKCS12_INTERMEDIATE_CERTIFICATES = "certification_pkcs12IntermediateCertificates";
    public const string CERTIFICATION_CERTIFICATE_WITH_KEY = "certification_CertificateWithKey";
    public const string CERTIFICATION_CERTIFICATE = "certification_certificate";
    public const string CERTIFICATION_UPLOADED_CERTIFICATE = "certification_upladed_cert";
    public const string UDAP_ANCHOR_CERTIFICATE = "udap_anchorCertificate";
    public const string CLIENT_NAME = "FhirLabs UdapEd";

    public const string TOKEN = "Token";
    public const string BASE_URL = "BaseUrl";
    public const string DPOP_ENABLED = "DPoP_Enabled";
    public const string DPOP_SIGNING_ALG = "DPoP_SigningAlg";
    public const string CLIENT_HEADERS = "ClientHeaders";

    public const string MTLS_CLIENT_CERTIFICATE = "mtls_ClientCertificate";
    public const string MTLS_CLIENT_CERTIFICATE_WITH_KEY = "mtls_ClientCertificateWithKey";
    public const string MTLS_ANCHOR_CERTIFICATE = "mtls_anchorCertificate";

    /// <summary>
    /// See <a href="https://www.hl7.org/fhir/patient-operation-match.html">Patient-match</a>
    /// Canonical URL:: https://www.hl7.org/fhir/patient-operation-match.html
    ///
    /// The following are the defined In Parameter names from the Patient-match operation
    /// </summary>
    public static class PatientMatch
    {

        public static class InParameterNames
        {
            /// <summary>
            /// Note: One and only one resource where the name of the Parameter is "resource"
            /// used for $match operation.
            /// https://www.hl7.org/fhir/patient-operation-match.html#8.1.18.1
            /// </summary>
            public const string RESOURCE = "resource";

            /// <summary>
            /// Note: One and only one resource where the name of the Parameter is "IDIPatient"
            /// used for $idi-match operation.
            /// https://build.fhir.org/ig/HL7/fhir-identity-matching-ig/OperationDefinition-IDI-match.html
            /// </summary>
            public const string PATIENT = "patient"; // TODO change to "IDIPatient"

            public const string ONLY_CERTAIN_MATCHES = "onlyCertainMatches";

            public const string COUNT = "count";    
        }

        public static class OutParameterNames
        {
            public const string SEARCH = "search";
        }
    }

    public static class FhirClient
    {
        public const string EnableDecompression = "Enable_Decompression";

        public const string FhirCompressedSize = "X-Fhir-Compressed-Size";
        public const string FhirDecompressedSize = "X-Fhir-Decompressed-Size";
        public const string FhirOutgoingRequest = "X-Fhir-Outgoing-Request";
        public const string FhirElapsedMs = "X-Fhir-Elapsed-Ms";
        /// <summary>The FHIR server's status line and headers, as it sent them (base64 JSON <see cref="Model.IncomingResponseInfo"/>).</summary>
        public const string FhirResponseInfo = "X-Fhir-Response-Info";
        /// <summary>What a strict FHIR JSON parse found wrong with the body (base64 JSON string list); set for single reads and /metadata.</summary>
        public const string FhirJsonIssues = "X-Fhir-Json-Issues";
    }

    /// <summary>
    /// The NDH IG CapabilityStatement the Directory page falls back on for options a directory does not advertise.
    /// The file lives in UdapEd.Shared's wwwroot; Blazor serves a Razor class library's wwwroot under
    /// _content/{assembly name}/, and the MAUI app packages it under wwwroot/_content/{assembly name}/.
    /// To move to a newer NDH release, replace the file and change these together.
    /// </summary>
    public static class NationalDirectory
    {
        /// <summary>How the page tags options that come from the IG rather than the directory.</summary>
        public const string IgLabel = "NDH STU2";

        /// <summary>Path of the file inside UdapEd.Shared/wwwroot.</summary>
        public const string CapabilityStatementFile = "ndh/CapabilityStatement-ndh-server-2.0.0-ballot.json";

        /// <summary>URL of the file relative to the app's base address (Blazor WebAssembly).</summary>
        public const string CapabilityStatementUrl = "_content/UdapEd.Shared/" + CapabilityStatementFile;

        /// <summary>Path of the file in the MAUI app package.</summary>
        public const string CapabilityStatementPackagePath = "wwwroot/" + CapabilityStatementUrl;
    }
}