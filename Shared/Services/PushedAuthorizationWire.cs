#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using Udap.Client;
using Udap.Common.Certificates;
using Udap.Model;
using Udap.Model.Access;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

/// <summary>
/// The wire side of a Pushed Authorization Request (RFC 9126), on top of the Udap libraries: the client
/// assertion is signed by <see cref="PushedAuthorizationRequestBuilder"/> and the request is sent by
/// <see cref="IUdapClient.PushAuthorizationRequest"/>, which only posts to the endpoint the server signed.
/// Signing needs the private key, so <see cref="Build"/> runs where the key is (the server controller, or the
/// device in the MAUI app).
/// </summary>
public static class PushedAuthorizationWire
{
    public const string RequestUriParameter = "request_uri";

    /// <summary>True for the form parameters that authenticate the client, as opposed to the authorization request.</summary>
    public static bool IsClientAuthentication(string name) =>
        name is OidcConstants.TokenRequest.ClientAssertionType or OidcConstants.TokenRequest.ClientAssertion or UdapConstants.TokenRequest.Udap;

    /// <summary>
    /// The form body: the authorization request parameters followed by the client authentication a UDAP client
    /// uses at the token endpoint (client_assertion_type, client_assertion, udap).
    /// </summary>
    public static PushedAuthorizationRequestModel Assemble(PushedAuthorizationBuildModel model, string clientAssertion)
    {
        var form = new List<KeyValuePair<string, string>>();

        if (!string.IsNullOrEmpty(model.ClientId) &&
            model.Parameters.All(p => p.Key != OidcConstants.AuthorizeRequest.ClientId))
        {
            form.Add(new(OidcConstants.AuthorizeRequest.ClientId, model.ClientId));
        }

        form.AddRange(model.Parameters.Where(p => !string.IsNullOrEmpty(p.Key)));
        form.Add(new(OidcConstants.TokenRequest.ClientAssertionType, OidcConstants.ClientAssertionTypes.JwtBearer));
        form.Add(new(OidcConstants.TokenRequest.ClientAssertion, clientAssertion));
        form.Add(new(UdapConstants.TokenRequest.Udap, UdapConstants.UdapVersionsSupportedValue));

        return new PushedAuthorizationRequestModel
        {
            Endpoint = model.Endpoint,
            ClientId = model.ClientId,
            Audience = string.IsNullOrEmpty(model.Audience) ? model.Endpoint : model.Audience,
            Form = form,
            ClientAssertion = clientAssertion,
            ExtensionNames = model.Extensions.Keys.ToList(),
            BuiltAtUtc = DateTime.UtcNow
        };
    }

    /// <summary>
    /// Signs the client assertion with the library's <see cref="PushedAuthorizationRequestBuilder"/> and returns
    /// the request for display and sending. Throws <see cref="JsonException"/> when an Authorization Extension
    /// Object is not valid JSON.
    /// </summary>
    public static PushedAuthorizationRequestModel? Build(
        PushedAuthorizationBuildModel model,
        List<X509Certificate2> certificates,
        string? signingAlgorithm)
    {
        var builder = PushedAuthorizationRequestBuilder.Create(model.ClientId, model.Endpoint, certificates);

        if (!string.IsNullOrEmpty(model.Audience))
        {
            builder.WithAudience(model.Audience);
        }

        foreach (var extension in ParseExtensions(model.Extensions))
        {
            builder.WithExtension<object>(extension.Key, extension.Value);
        }

        var clientAssertion = builder.Build(signingAlgorithm).ClientAssertion?.Value;

        return string.IsNullOrEmpty(clientAssertion) ? null : Assemble(model, clientAssertion);
    }

    /// <summary>
    /// The request as the library sends it: the well-known authorization parameters in their own properties,
    /// anything else (aud, idp, udap) as extra parameters, and the signed client assertion.
    /// </summary>
    public static PushedAuthorizationRequest ToRequest(PushedAuthorizationRequestModel model)
    {
        var request = new PushedAuthorizationRequest
        {
            Address = model.Endpoint,
            ClientId = model.ClientId,
            ClientCredentialStyle = ClientCredentialStyle.PostBody,
            ClientAssertion = new ClientAssertion
            {
                Type = OidcConstants.ClientAssertionTypes.JwtBearer,
                Value = model.ClientAssertion
            },
            // Set from the form below; the library requires one.
            ResponseType = string.Empty
        };

        foreach (var (name, value) in model.Form)
        {
            switch (name)
            {
                // Client authentication: the library writes these from ClientId and ClientAssertion.
                case OidcConstants.AuthorizeRequest.ClientId:
                case OidcConstants.TokenRequest.ClientAssertionType:
                case OidcConstants.TokenRequest.ClientAssertion:
                    break;
                case OidcConstants.AuthorizeRequest.ResponseType:
                    request.ResponseType = value;
                    break;
                case OidcConstants.AuthorizeRequest.Scope:
                    request.Scope = value;
                    break;
                case OidcConstants.AuthorizeRequest.RedirectUri:
                    request.RedirectUri = value;
                    break;
                case OidcConstants.AuthorizeRequest.State:
                    request.State = value;
                    break;
                case OidcConstants.AuthorizeRequest.Nonce:
                    request.Nonce = value;
                    break;
                case OidcConstants.AuthorizeRequest.CodeChallenge:
                    request.CodeChallenge = value;
                    break;
                case OidcConstants.AuthorizeRequest.CodeChallengeMethod:
                    request.CodeChallengeMethod = value;
                    break;
                default:
                    request.Parameters.Add(name, value);
                    break;
            }
        }

        return request;
    }

    /// <summary>Authorization Extension Objects as JSON values, ready for a builder's WithExtension.</summary>
    public static Dictionary<string, JsonElement> ParseExtensions(Dictionary<string, string>? extensions)
    {
        var parsed = new Dictionary<string, JsonElement>();

        foreach (var (name, json) in extensions ?? [])
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                continue;
            }

            using var document = JsonDocument.Parse(json);
            parsed[name] = document.RootElement.Clone();
        }

        return parsed;
    }

    /// <summary>
    /// Validates the server's UDAP metadata, then sends the request. The metadata is validated again here
    /// because that is what tells the client which PAR endpoint the server signed; a request addressed anywhere
    /// else is not sent. Never throws for an HTTP or transport failure.
    /// </summary>
    public static async Task<PushedAuthorizationResult> ValidateAndSendAsync(
        IUdapClient udapClient,
        ITrustAnchorStore? trustAnchorStore,
        string? metadataUrl,
        string? community,
        PushedAuthorizationRequestModel request,
        CancellationToken token = default)
    {
        if (string.IsNullOrEmpty(metadataUrl))
        {
            return new PushedAuthorizationResult
            {
                ReceivedAtUtc = DateTime.UtcNow,
                Failure = "Not sent: load the server's UDAP metadata first."
            };
        }

        try
        {
            var discovery = await udapClient.ValidateResource(metadataUrl, trustAnchorStore, community, cancellationToken: token);

            if (discovery.IsError || udapClient.UdapServerMetadata == null)
            {
                return new PushedAuthorizationResult
                {
                    ReceivedAtUtc = DateTime.UtcNow,
                    Failure = $"Not sent: the UDAP metadata at {metadataUrl} did not validate. {discovery.Error}".TrimEnd()
                };
            }
        }
        catch (Exception ex)
        {
            return new PushedAuthorizationResult
            {
                ReceivedAtUtc = DateTime.UtcNow,
                Failure = $"Not sent: the UDAP metadata at {metadataUrl} could not be validated. {ex.Message}"
            };
        }

        return await SendAsync(udapClient, request, token);
    }

    /// <summary>
    /// Sends the request through <see cref="IUdapClient.PushAuthorizationRequest"/> and reads the answer. The
    /// client must already hold validated metadata. Never throws for an HTTP or transport failure.
    /// </summary>
    public static async Task<PushedAuthorizationResult> SendAsync(
        IUdapClient udapClient,
        PushedAuthorizationRequestModel request,
        CancellationToken token = default)
    {
        var result = new PushedAuthorizationResult { ReceivedAtUtc = DateTime.UtcNow };

        if (string.IsNullOrEmpty(request.Endpoint))
        {
            result.Failure = "No pushed authorization request endpoint.";
            return result;
        }

        try
        {
            var response = await udapClient.PushAuthorizationRequest(ToRequest(request), token);

            result.ReceivedAtUtc = DateTime.UtcNow;

            if (response.HttpResponse == null)
            {
                // Refused by the client (not the signed endpoint), or the connection failed.
                result.Failure = response.Exception?.Message ?? response.Error ?? "The request was not sent.";
                return result;
            }

            result.StatusCode = (int)response.HttpStatusCode;
            result.ReasonPhrase = response.HttpResponse.ReasonPhrase;
            result.Headers = FormatHeaders(response.HttpResponse);
            result.Raw = response.Raw;

            ReadBody(result);
        }
        catch (Exception ex)
        {
            result.Failure = ex.Message;
        }

        return result;
    }

    /// <summary>Reads request_uri, expires_in, error and error_description from <see cref="PushedAuthorizationResult.Raw"/>.</summary>
    public static void ReadBody(PushedAuthorizationResult result)
    {
        if (string.IsNullOrWhiteSpace(result.Raw))
        {
            return;
        }

        try
        {
            using var document = JsonDocument.Parse(result.Raw);
            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            result.RequestUri = ReadString(root, RequestUriParameter);
            result.Error = ReadString(root, "error");
            result.ErrorDescription = ReadString(root, "error_description");

            if (root.TryGetProperty("expires_in", out var expiresIn) &&
                expiresIn.ValueKind == JsonValueKind.Number &&
                expiresIn.TryGetInt32(out var seconds))
            {
                result.ExpiresIn = seconds;
            }
        }
        catch (JsonException)
        {
            // Not JSON: Raw still shows what came back.
        }
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string FormatHeaders(HttpResponseMessage response)
    {
        var sb = new StringBuilder();

        foreach (var header in response.Headers.Concat(response.Content.Headers))
        {
            sb.Append(header.Key).Append(": ").AppendLine(string.Join(", ", header.Value));
        }

        return sb.ToString().TrimEnd();
    }
}
