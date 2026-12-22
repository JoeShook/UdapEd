#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityModel;
using Udap.Model;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Shared.Conformance;

/// <summary>
/// Pushed Authorization Requests (RFC 9126) as a UDAP client uses them: the authorization request parameters in
/// the form body, the client authenticated with its signed Authentication Token, and the Authorization Extension
/// Objects in that token. The UDAP profile of PAR is still a draft, so the checks cite the RFC.
/// </summary>
public static class ParConformance
{
    public const string RequestUriUrnPrefix = "urn:ietf:params:oauth:request_uri:";

    private const int MaxAssertionLifetimeSeconds = 300;

    /// <summary>The <c>pushed_authorization_request_endpoint</c> claim of a server's signed_metadata; null when absent.</summary>
    public static string? SignedEndpoint(string? signedMetadata) =>
        JwtInspection.Parse(signedMetadata)?.Payload.String("pushed_authorization_request_endpoint");

    /// <summary>
    /// A guess at the authorization server's base URL: the PAR endpoint without its last two path segments
    /// (e.g. /connect/par). UDAP metadata does not publish the base URL, so this is only a starting point.
    /// </summary>
    public static string? GuessBaseUrl(string? endpoint)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            return null;
        }

        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var basePath = segments.Length > 2 ? "/" + string.Join('/', segments[..^2]) : string.Empty;

        return uri.GetLeftPart(UriPartial.Authority) + basePath;
    }

    /// <summary>Checks on the request before (or after) it is sent.</summary>
    /// <param name="request">The built request.</param>
    /// <param name="signedEndpoint">The PAR endpoint from the server's signed metadata, if it has one.</param>
    /// <param name="tokenEndpoint">The server's token endpoint.</param>
    public static List<ConformanceCheck> EvaluateRequest(
        PushedAuthorizationRequestModel? request,
        string? signedEndpoint,
        string? tokenEndpoint)
    {
        var checks = new List<ConformanceCheck>();
        if (request == null)
        {
            return checks;
        }

        checks.Add(ConformanceCheck.Of("rfc9126:5",
            "The PAR endpoint is the one in the server's signed metadata",
            !string.IsNullOrEmpty(signedEndpoint) && string.Equals(signedEndpoint, request.Endpoint, StringComparison.Ordinal),
            string.IsNullOrEmpty(signedEndpoint)
                ? "signed_metadata has no pushed_authorization_request_endpoint"
                : $"Posting to {request.Endpoint}; signed_metadata names {signedEndpoint}"));

        checks.Add(ConformanceCheck.Of("rfc9126:2",
            "The PAR endpoint is reached over https",
            request.Endpoint?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true,
            $"The endpoint is {request.Endpoint}"));

        var form = request.Form;
        string? Value(string name) => form.Where(p => p.Key == name).Select(p => p.Value).FirstOrDefault();

        checks.Add(ConformanceCheck.Of("rfc9126:2.1",
            "The request SHALL NOT carry a request_uri parameter",
            Value(PushedAuthorizationWire.RequestUriParameter) == null,
            "request_uri belongs in the authorization request that follows, not in the pushed one"));

        checks.Add(ConformanceCheck.Of("rfc9126:2.1",
            "The request carries response_type and redirect_uri, as an authorization request would",
            !string.IsNullOrEmpty(Value(OidcConstants.AuthorizeRequest.ResponseType)) &&
            !string.IsNullOrEmpty(Value(OidcConstants.AuthorizeRequest.RedirectUri)),
            "response_type or redirect_uri is missing"));

        checks.Add(ConformanceCheck.Of("ssraa:5.1",
            "A business-to-business authorization request SHALL include state",
            !string.IsNullOrEmpty(Value(OidcConstants.AuthorizeRequest.State)),
            "state is missing"));

        checks.Add(ConformanceCheck.Of("ssraa:5.1",
            "The request SHOULD use PKCE (code_challenge with S256)",
            !string.IsNullOrEmpty(Value(OidcConstants.AuthorizeRequest.CodeChallenge)) &&
            Value(OidcConstants.AuthorizeRequest.CodeChallengeMethod) == OidcConstants.CodeChallengeMethods.Sha256,
            "No S256 code_challenge in the pushed request",
            CheckOutcome.Warning));

        checks.Add(ConformanceCheck.Of("rfc9126:2",
            "The client authenticates as it does at the token endpoint: client_assertion_type, client_assertion and udap=1",
            Value(OidcConstants.TokenRequest.ClientAssertionType) == OidcConstants.ClientAssertionTypes.JwtBearer &&
            !string.IsNullOrEmpty(Value(OidcConstants.TokenRequest.ClientAssertion)) &&
            Value(UdapConstants.TokenRequest.Udap) == UdapConstants.UdapVersionsSupportedValue,
            "One of client_assertion_type, client_assertion or udap is missing or wrong"));

        var assertion = JwtInspection.Parse(request.ClientAssertion);
        if (assertion == null)
        {
            checks.Add(new ConformanceCheck("rfc9126:2", "client_assertion is a signed JWT", CheckOutcome.Fail,
                "The client assertion could not be read"));
            return checks;
        }

        var payload = assertion.Payload;
        var aud = payload.String("aud");
        var baseUrlGuess = GuessBaseUrl(request.Endpoint);

        var audienceKind =
            aud == null ? null
            : string.Equals(aud, request.Endpoint, StringComparison.Ordinal) ? "the PAR endpoint"
            : string.Equals(aud, tokenEndpoint, StringComparison.Ordinal) ? "the token endpoint"
            : string.Equals(aud, baseUrlGuess, StringComparison.Ordinal) ? "the server's base URL (derived from the PAR endpoint)"
            : null;

        checks.Add(audienceKind != null
            ? new ConformanceCheck("rfc9126:2",
                "The client assertion's aud names the server: its base URL, token endpoint or PAR endpoint",
                CheckOutcome.Pass, $"aud is {audienceKind}: {aud}")
            : new ConformanceCheck("rfc9126:2",
                "The client assertion's aud names the server: its base URL, token endpoint or PAR endpoint",
                CheckOutcome.Warning,
                $"aud is {aud ?? "missing"}. That is neither the PAR endpoint nor the token endpoint; it passes only if it is the server's base URL"));

        var iss = payload.String("iss");
        var sub = payload.String("sub");
        checks.Add(ConformanceCheck.Of("ssraa:5.2.1",
            "The client assertion's iss and sub are the client_id",
            !string.IsNullOrEmpty(request.ClientId) && iss == request.ClientId && sub == request.ClientId,
            $"client_id is {request.ClientId}; iss is {iss ?? "missing"}, sub is {sub ?? "missing"}"));

        var iat = payload.Long("iat");
        var exp = payload.Long("exp");
        checks.Add(ConformanceCheck.Of("ssraa:5.2.1",
            "The client assertion lives no longer than 5 minutes and has a jti",
            exp != null && iat != null && exp - iat <= MaxAssertionLifetimeSeconds && exp > iat && payload.Has("jti"),
            exp == null || iat == null ? "iat or exp is missing"
            : !payload.Has("jti") ? "jti is missing"
            : $"exp is {exp - iat} seconds after iat"));

        var extensions = payload["extensions"] as System.Text.Json.Nodes.JsonObject;
        var names = extensions?.Select(e => e.Key).ToList() ?? [];
        checks.Add(new ConformanceCheck("ssraa:5.2.1",
            "Authorization Extension Objects ride in the pushed request's client assertion",
            CheckOutcome.Info,
            names.Count == 0
                ? "This assertion carries none. A server that requires one (hl7-b2b, for example) rejects the request here, before the user is sent to log in"
                : $"Signed into this assertion: {string.Join(", ", names)}. The token request that follows must not repeat them"));

        var identityToken = JwtInspection.Parse((extensions?[UserIdTokenExtension.Name] as System.Text.Json.Nodes.JsonObject)?.String("id_token"));
        if (identityToken != null)
        {
            var acr = identityToken.Payload.String("acr");
            var issuer = identityToken.Payload.String("iss") ?? "an unnamed issuer";
            checks.Add(new ConformanceCheck("ssraa:5.2.1",
                $"The identity token in {UserIdTokenExtension.Name} states the user's assurance level (acr)",
                CheckOutcome.Info,
                acr == null
                    ? $"The token from {issuer} has no acr claim. A data holder that requires an assurance level from this identity service refuses the request here"
                    : $"acr is {acr}, from {issuer}. A data holder may accept this identity service only at certain levels, and refuses the request here when the token states another"));
        }

        return checks;
    }

    /// <summary>Checks on the PAR endpoint's answer.</summary>
    public static List<ConformanceCheck> EvaluateResponse(PushedAuthorizationResult? result)
    {
        var checks = new List<ConformanceCheck>();
        if (result == null)
        {
            return checks;
        }

        if (result.Failure != null)
        {
            checks.Add(new ConformanceCheck("rfc9126:2", "The PAR endpoint answers the request", CheckOutcome.Fail, result.Failure));
            return checks;
        }

        var isErrorResponse = result.Error != null || result.StatusCode >= 400;

        if (isErrorResponse)
        {
            checks.Add(new ConformanceCheck("rfc9126:2.3",
                "The server refused the pushed request",
                CheckOutcome.Info,
                $"{result.StatusCode} {result.Error}{(string.IsNullOrEmpty(result.ErrorDescription) ? "" : $": {result.ErrorDescription}")}"));

            checks.Add(ConformanceCheck.Of("rfc9126:2.3",
                "An error response is a 4xx (or 5xx) status with a JSON body holding error",
                result.StatusCode >= 400 && !string.IsNullOrEmpty(result.Error),
                result.StatusCode < 400
                    ? $"The status is {result.StatusCode} although the body holds an error"
                    : "The body has no error member"));

            return checks;
        }

        checks.Add(ConformanceCheck.Of("rfc9126:2.2",
            "A successful response SHALL be 201 Created",
            result.StatusCode == 201,
            $"The status is {result.StatusCode} {result.ReasonPhrase}"));

        checks.Add(ConformanceCheck.Of("rfc9126:2.2",
            "The response SHALL carry request_uri",
            !string.IsNullOrEmpty(result.RequestUri),
            "request_uri is missing"));

        checks.Add(ConformanceCheck.Of("rfc9126:2.2",
            "The response SHALL carry expires_in as a positive number of seconds",
            result.ExpiresIn is > 0,
            result.ExpiresIn == null ? "expires_in is missing or not an integer" : $"expires_in is {result.ExpiresIn}"));

        if (!string.IsNullOrEmpty(result.RequestUri))
        {
            checks.Add(ConformanceCheck.Of("rfc9126:2.2",
                $"request_uri SHOULD take the form {RequestUriUrnPrefix}<reference>",
                result.RequestUri.StartsWith(RequestUriUrnPrefix, StringComparison.Ordinal) &&
                result.RequestUri.Length > RequestUriUrnPrefix.Length,
                $"request_uri is {result.RequestUri}",
                CheckOutcome.Warning));

            var reference = result.RequestUri.StartsWith(RequestUriUrnPrefix, StringComparison.Ordinal)
                ? result.RequestUri[RequestUriUrnPrefix.Length..]
                : result.RequestUri;

            checks.Add(ConformanceCheck.Of("rfc9126:7.1",
                "The reference SHOULD be long enough to be unguessable",
                reference.Length >= 22,
                $"The reference is {reference.Length} characters; 128 bits of randomness needs about 22",
                CheckOutcome.Warning));
        }

        if (result.ExpiresIn is > 0)
        {
            checks.Add(ConformanceCheck.Of("rfc9126:2.2",
                "The request_uri SHOULD be short lived (5 to 600 seconds)",
                result.ExpiresIn is >= 5 and <= 600,
                $"expires_in is {result.ExpiresIn} seconds",
                CheckOutcome.Warning));
        }

        return checks;
    }
}
