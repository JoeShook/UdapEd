#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.WebUtilities;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Sigyll;

/// <summary>
/// Turns a request to Sigyll and its answer into something a person can be shown. What could be used again is
/// left out: a JWT's signature, the access token wherever it appears, and a P12 or its password.
/// </summary>
internal static class SigyllExchanges
{
    private const string NotShown = "(not shown)";
    // An answer with a certificate and its chain is a few thousand characters; this leaves room for larger keys.
    private const int LongestBody = 256 * 1024;

    // Written as it is read: a "+" stays a "+". The page shows this as text, never as markup or script.
    private static readonly JsonSerializerOptions Indented = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static readonly string[] AnswerHeaders =
        ["Content-Type", "Cache-Control", "WWW-Authenticate", "DPoP-Nonce", "Retry-After", "Idempotency-Replayed", "Recipe-Run-Id", "Recipe-Complete"];

    /// <summary>Request headers that say something about the call and hold nothing to keep back.</summary>
    private static readonly string[] PlainRequestHeaders = ["Idempotency-Key"];

    /// <summary>What a JSON body may hold that must not be shown: a P12 carries a private key.</summary>
    private static readonly string[] KeptBack = ["access_token", "p12Password", "pkcs12"];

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

        foreach (var name in PlainRequestHeaders)
        {
            if (request.Headers.TryGetValues(name, out var values))
            {
                exchange.RequestHeaders.Add(Field(name, string.Join(", ", values)));
            }
        }

        if (request.Content?.Headers.ContentType?.MediaType == "application/json")
        {
            exchange.RequestHeaders.Add(Field("Content-Type", "application/json"));
            exchange.RequestBody = Shown(await request.Content.ReadAsStringAsync(cancel)) ?? "(not JSON: not shown)";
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

        if (response.Content.Headers.ContentType?.MediaType == "application/zip")
        {
            exchange.ResponseBody = ZipShown(await response.Content.ReadAsByteArrayAsync(cancel));
            return;
        }

        var text = await response.Content.ReadAsStringAsync(cancel);

        if (text.Length == 0)
        {
            return;
        }

        if (text.Length > LongestBody)
        {
            // Too long to read as JSON, and so to take out of it what must not be shown.
            exchange.ResponseBody = "(too long to show)";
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

                }

            exchange.ResponseBody = Shown(body);
        }
        catch (JsonException)
        {
            exchange.ResponseBody = exchange.Step == SigyllSteps.Token ? "(not JSON: not shown)" : text;
        }
    }

    /// <summary>
    /// A zip of certificates: the names of its files and its manifest, which holds certificates and no key.
    /// The P12 files hold private keys, so of those only the names are shown.
    /// </summary>
    private static string ZipShown(byte[] bytes)
    {
        try
        {
            using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
            var shown = new StringBuilder("(a zip file; its P12 files hold private keys and are not shown)\n");

            foreach (var entry in zip.Entries)
            {
                shown.Append(entry.FullName).Append('\n');
            }

            if (zip.GetEntry(SigyllClient.ManifestName) is { Length: > 0 and < LongestBody } manifest)
            {
                using var reader = new StreamReader(manifest.Open(), Encoding.UTF8);
                shown.Append('\n').Append(SigyllClient.ManifestName).Append(":\n").Append(Shown(reader.ReadToEnd()) ?? "(not JSON: not shown)");
            }

            return shown.ToString();
        }
        catch (InvalidDataException)
        {
            return "(said to be a zip file, and is not one: not shown)";
        }
    }

    /// <summary>A JSON body, indented, with what must not be shown taken out. Null when the text is not JSON.</summary>
    private static string? Shown(string json)
    {
        try
        {
            return Shown(JsonNode.Parse(json));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Shown(JsonNode? body)
    {
        if (body is JsonObject fields)
        {
            foreach (var name in KeptBack)
            {
                if (fields[name] is JsonValue)
                {
                    fields[name] = NotShown;
                }
            }
        }

        return body?.ToJsonString(Indented);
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
