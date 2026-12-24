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
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.WebUtilities;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Sigyll;

/// <summary>
/// Turns a request to Sigyll and its answer into something an administrator can be shown. What could be used
/// again is left out: a JWT's signature, and the access token wherever it appears.
/// </summary>
internal static class SigyllExchanges
{
    private const string NotShown = "(not shown)";
    private const int LongestBody = 16 * 1024;

    // Written as it is read: a "+" stays a "+". The page shows this as text, never as markup or script.
    private static readonly JsonSerializerOptions Indented = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static readonly string[] AnswerHeaders = ["Content-Type", "Cache-Control", "WWW-Authenticate", "DPoP-Nonce", "Retry-After"];

    public static async Task<SigyllExchange> RequestAsync(HttpRequestMessage request, string step, CancellationToken cancel)
    {
        var exchange = new SigyllExchange
        {
            Step = step,
            Method = request.Method.Method,
            Address = request.RequestUri!.ToString()
        };

        if (request.Headers.Authorization is { } authorization)
        {
            exchange.RequestHeaders.Add(Field("Authorization", $"{authorization.Scheme} (the access token: not shown)"));
        }

        if (request.Headers.TryGetValues("DPoP", out var proofs) && Decode(proofs.First(), SigyllShownJwt.Proof) is { } proof)
        {
            exchange.RequestHeaders.Add(Field("DPoP", "(the proof below)"));
            exchange.Jwts.Add(proof);
        }

        if (request.Headers.Accept.Count > 0)
        {
            exchange.RequestHeaders.Add(Field("Accept", request.Headers.Accept.ToString()));
        }

        if (request.Content?.Headers.ContentType?.MediaType == "application/x-www-form-urlencoded")
        {
            exchange.RequestHeaders.Add(Field("Content-Type", "application/x-www-form-urlencoded"));

            foreach (var (name, values) in QueryHelpers.ParseQuery(await request.Content.ReadAsStringAsync(cancel)))
            {
                var value = values.ToString();

                if (name == "client_assertion" && Decode(value, SigyllShownJwt.Assertion) is { } assertion)
                {
                    exchange.Jwts.Insert(0, assertion);
                    value = "(the assertion below)";
                }

                exchange.Form.Add(Field(name, value));
            }
        }

        return exchange;
    }

    public static async Task AnswerAsync(SigyllExchange exchange, HttpResponseMessage response, CancellationToken cancel)
    {
        exchange.Status = (int)response.StatusCode;

        foreach (var name in AnswerHeaders)
        {
            if (response.Headers.TryGetValues(name, out var values) || response.Content.Headers.TryGetValues(name, out values))
            {
                exchange.ResponseHeaders.Add(Field(name, string.Join(", ", values)));
            }
        }

        // Buffered, so that whoever sent the request can still read the answer.
        await response.Content.LoadIntoBufferAsync(cancel);
        var text = await response.Content.ReadAsStringAsync(cancel);

        if (text.Length == 0)
        {
            return;
        }

        if (text.Length > LongestBody)
        {
            // Too long to read as JSON and so to take a token out of: the start is shown only when it is not a token answer.
            exchange.ResponseBody = exchange.Step == SigyllSteps.Token ? "(too long to show)" : text[..LongestBody] + "\n(cut short)";
            return;
        }

        try
        {
            var body = JsonNode.Parse(text);

            if (body is JsonObject answer && answer["access_token"] is JsonValue token && token.TryGetValue<string>(out var accessToken))
            {
                if (Decode(accessToken, SigyllShownJwt.AccessToken) is { } shown)
                {
                    exchange.Jwts.Add(shown);
                }

                answer["access_token"] = NotShown;
            }

            exchange.ResponseBody = body?.ToJsonString(Indented);
        }
        catch (JsonException)
        {
            exchange.ResponseBody = exchange.Step == SigyllSteps.Token ? "(not JSON: not shown)" : text;
        }
    }

    /// <summary>The header and claims of a JWT as indented JSON. Null when the text is not a JWT.</summary>
    private static SigyllShownJwt? Decode(string jwt, string kind)
    {
        var parts = jwt.Split('.');

        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            return new SigyllShownJwt { Kind = kind, Header = Part(parts[0]), Claims = Part(parts[1]) };
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }

        static string Part(string encoded) =>
            JsonNode.Parse(Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(encoded)))?.ToJsonString(Indented) ?? "null";
    }

    private static SigyllField Field(string name, string value) => new() { Name = name, Value = value };
}
