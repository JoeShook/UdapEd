#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using System.Text.Json;
using Duende.IdentityModel;
using Udap.Model;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

/// <summary>
/// The wire side of a Pushed Authorization Request (RFC 9126): assembling the form body and posting it.
/// Signing the client assertion needs the private key, so that part lives where the key is (the server
/// controller, or the device in the MAUI app).
/// </summary>
public static class PushedAuthorizationWire
{
    public const string RequestUriParameter = "request_uri";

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

    /// <summary>Posts the request and reads the answer. Never throws for an HTTP or transport failure.</summary>
    public static async Task<PushedAuthorizationResult> SendAsync(
        HttpClient httpClient,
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
            using var message = new HttpRequestMessage(HttpMethod.Post, request.Endpoint);
            message.Content = new FormUrlEncodedContent(request.Form);
            message.Headers.Accept.ParseAdd("application/json");

            using var response = await httpClient.SendAsync(message, token);

            result.ReceivedAtUtc = DateTime.UtcNow;
            result.StatusCode = (int)response.StatusCode;
            result.ReasonPhrase = response.ReasonPhrase;
            result.Headers = FormatHeaders(response);
            result.Raw = await response.Content.ReadAsStringAsync(token);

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
