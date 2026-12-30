#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace UdapEd.Server.Tests;

/// <summary>One certificate of a fake recipe: its label, and the fault it is made with (null for one meant to work).</summary>
public sealed record FakeRecipeEntry(
    string Label, string? Fault = null, int ValidityDays = 365, string KeyAlgorithm = "ECDSA-P384", string Profile = FakeRecipe.Profile)
{
    public const string Expired = "expired";
    public const string Revoked = "revoked";
    public const string WrongName = "wrongName";
    public const string Untrusted = "untrusted";

    /// <summary>Its own for good: a copy made to edit the entry, its label included, keeps it. No part of what the certificate is made from.</summary>
    [JsonIgnore]
    public string Id { get; init; } = $"rce_{Guid.NewGuid():N}";

    /// <summary>False for the one kind of certificate no authority holds, so none can revoke.</summary>
    public bool Revocable => Fault != Untrusted;

    public string Description => Fault switch
    {
        null => "For a client a server should accept.",
        Expired => "For showing a server refusing a client whose certificate has run out.",
        Revoked => "For showing a server that checks revocation refusing a client.",
        Untrusted => "For showing a server refusing a client whose issuer it does not trust.",
        _ => "For showing a server refusing a client that signs under another name than it registered."
    };

    public string? FaultDescription => Fault switch
    {
        null => null,
        Expired => "Its validity ended a day before it was made.",
        Revoked => "It was revoked straight after it was issued.",
        Untrusted => "The certificate is signed by a CA made for this one certificate and thrown away, so no one trusts it.",
        _ => "It is good in every way but its names."
    };
}

/// <summary>A recipe staff granted the client.</summary>
public sealed class FakeRecipe(string trustDomain, string name)
{
    /// <summary>The profile a certificate of a recipe is made from, unless its entry names another.</summary>
    public const string Profile = "client";

    public string TrustDomain { get; } = trustDomain;

    public string Name { get; } = name;

    /// <summary>One more for every edit (<see cref="FakeSigyll.EditRecipe"/>).</summary>
    public int Version { get; set; } = 1;

    public DateTimeOffset ChangedAt { get; set; } = DateTimeOffset.UtcNow;

    public string Description { get; set; } = "One certificate that works and one for each way a server should refuse a client.";

    public List<string> Types { get; } = ["uri", "dns", "email"];

    public List<string> RequiredTypes { get; } = ["uri"];

    public int Min { get; set; } = 1;

    public int Max { get; set; } = 50;

    public List<FakeRecipeEntry> Entries { get; } =
    [
        new("valid"), new("expired", FakeRecipeEntry.Expired), new("revoked", FakeRecipeEntry.Revoked), new("wrong-name", FakeRecipeEntry.WrongName)
    ];
}

/// <summary>
/// The recipes part of the fake Sigyll (<c>GET /api/v1/recipes</c>, <c>POST /api/v1/recipes/run</c>). A run makes
/// real certificates with real keys: the expired one has expired, the revoked one is reported revoked from then
/// on, the untrusted one is signed by an authority made for it alone, and one with a fault carries names changed
/// the way the recipe says. Nothing is granted until a test grants it.
/// </summary>
public sealed partial class FakeSigyll
{
    private readonly Dictionary<string, List<string>> _runsByKey = [];

    /// <summary>The recipes staff granted the client. Empty, as for an app nobody has granted any.</summary>
    public List<FakeRecipe> Recipes { get; } = [];

    /// <summary>Labels a run fails to make: they are in the manifest as failed, and the run is not complete.</summary>
    public HashSet<string> FailingEntries { get; } = [];

    /// <summary>True when the certificate that should come back revoked could not be revoked: it comes back issued, with a warning.</summary>
    public bool RevokingFails { get; set; }

    /// <summary>Changes a certificate's file before it goes into the answer; null leaves it out.</summary>
    public Func<string, byte[], byte[]?>? ChangeFile { get; set; }

    /// <summary>Answers a run that passed every check, after it made its certificates, instead of the zip.</summary>
    public Func<HttpResponseMessage?>? AfterRun { get; set; }

    /// <summary>The body of the last run that was asked for.</summary>
    public JsonElement? LastRun { get; private set; }

    /// <summary>The password of every run so far: what must never turn up anywhere.</summary>
    public List<string> RunPasswords { get; } = [];

    /// <summary>How many times the recipes were asked for.</summary>
    public int RecipesRead { get; private set; }

    /// <summary>
    /// False for a Sigyll from before 1.80: it gives a recipe's entries no ids, and makes the whole recipe whatever
    /// <c>entryIds</c> says, a field it does not know.
    /// </summary>
    public bool GivesEntryIds { get; set; } = true;

    /// <summary>How many runs made certificates.</summary>
    public int Runs { get; private set; }

    /// <summary>The serial numbers of everything runs made, in order.</summary>
    public List<string> MadeByRuns { get; } = [];

    public FakeRecipe GrantRecipe(string trustDomain, string name)
    {
        var recipe = new FakeRecipe(trustDomain, name);
        Recipes.Add(recipe);

        return recipe;
    }

    /// <summary>The answer to a run that was answered before: its files went out once and were not kept.</summary>
    public HttpResponseMessage NotRetained(IEnumerable<string> serialNumbers)
    {
        var gone = Problem(409, "p12-not-retained", "The run was answered before, and its files were not kept.", "Revoke its certificates and run the recipe again.");
        gone.Content = new StringContent(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["type"] = "urn:sigyll:problem:p12-not-retained", ["title"] = "The run was answered before, and its files were not kept.",
            ["status"] = 409, ["detail"] = "Revoke its certificates and run the recipe again.", ["code"] = "p12-not-retained",
            ["serialNumbers"] = serialNumbers.ToList()
        }), System.Text.Encoding.UTF8, "application/problem+json");

        return gone;
    }

    private HttpResponseMessage RecipesGranted()
    {
        RecipesRead++;

        return Reply(HttpStatusCode.OK, "application/json", new Dictionary<string, object?>
        {
            ["limits"] = Limits(),
            ["recipes"] = Recipes.Where(_ => MakesKeys).Select(Described).ToList()
        });
    }

    private Dictionary<string, object?> Described(FakeRecipe recipe)
    {
        var described = new Dictionary<string, object?>
        {
            ["description"] = recipe.Description,
            ["p12IncludesRoot"] = false,
            ["uriPrefixes"] = UriPrefixes.ToList(),
            ["inputs"] = new Dictionary<string, object?>
            {
                ["subjectAltNames"] = new Dictionary<string, object?>
                {
                    ["min"] = recipe.Min, ["max"] = recipe.Max, ["types"] = recipe.Types, ["requiredTypes"] = recipe.RequiredTypes
                },
                ["p12Password"] = new Dictionary<string, object?> { ["required"] = true, ["maxLength"] = 256 },
                ["requester"] = new Dictionary<string, object?> { ["required"] = false, ["maxLength"] = 256 },
                ["subject"] = new Dictionary<string, object?> { ["required"] = false }
            },
            ["certificates"] = recipe.Entries.Select(entry => Described(recipe, entry)).ToList()
        };
        Refer(described, "trustDomain", TrustDomainId(recipe.TrustDomain), recipe.TrustDomain);
        Refer(described, "recipe", RecipeId(recipe.Name), recipe.Name);
        SaySince170(described, "version", recipe.Version);
        SaySince170(described, "changedAt", recipe.ChangedAt.UtcDateTime);
        SaySince170(described, "issuer", Authority.Intermediate.Subject);

        return described;
    }

    private Dictionary<string, object?> Described(FakeRecipe recipe, FakeRecipeEntry entry)
    {
        var described = Described(entry);
        SaySince170(described, "fingerprint", Fingerprint(recipe, entry));
        SaySince180(described, "id", entry.Id);

        return described;
    }

    private Dictionary<string, object?> Described(FakeRecipeEntry entry) => new()
    {
        ["label"] = entry.Label,
        ["fileName"] = entry.Label + ".p12",
        ["description"] = entry.Description,
        ["profileId"] = ProfileId(entry.Profile),
        ["profile"] = Called(ProfileId(entry.Profile), entry.Profile),
        ["certificateType"] = "EndEntityClient",
        ["keyAlgorithm"] = entry.KeyAlgorithm,
        ["validityDays"] = entry.ValidityDays,
        ["sanTypes"] = new[] { "uri", "dns", "email" },
        ["expectedToWork"] = entry.Fault == null,
        ["fault"] = entry.Fault == null ? null : new Dictionary<string, object?> { ["code"] = entry.Fault, ["description"] = entry.FaultDescription },
        ["revocable"] = entry.Revocable,
        ["namePatterns"] = entry.Fault == null
            ? null
            : new Dictionary<string, object?>
            {
                ["uri"] = "{name}/" + entry.Label, ["dns"] = entry.Label + ".{name}", ["email"] = "{local}+" + entry.Label + "@{domain}"
            }
    };

    /// <summary>A name as a certificate with a fault carries it: the label added, as the recipe's patterns say.</summary>
    public static string Renamed(string label, string type, string value)
    {
        var at = value.IndexOf('@');

        return type switch
        {
            "dns" => $"{label}.{value}",
            "email" when at > 0 => $"{value[..at]}+{label}@{value[(at + 1)..]}",
            _ => $"{value.TrimEnd('/')}/{label}"
        };
    }

    /// <summary>
    /// The entries a run is to make, in the recipe's order: all of them, or only those <c>entryIds</c> names. Or
    /// the refusal: an id the recipe does not have, one sent twice, none at all, and an authority too old for it.
    /// </summary>
    private (HttpResponseMessage? Problem, List<FakeRecipeEntry> Entries) AskedFor(JsonElement run, FakeRecipe recipe)
    {
        if (!GivesEntryIds || Age == SigyllAge.OldPortal || !run.TryGetProperty("entryIds", out var given))
        {
            return (null, recipe.Entries);
        }

        if (Age == SigyllAge.OldAuthority)
        {
            return (Problem(400, "issuance-refused", "The CA refused.", "It cannot make only some of a recipe."), []);
        }

        var ids = given.EnumerateArray().Select(id => id.GetString()).ToList();
        var wrong = ids switch
        {
            [] => "entryIds is empty. Leave it out to make the whole recipe.",
            _ when ids.FirstOrDefault(id => recipe.Entries.All(entry => entry.Id != id)) is { } unknown => $"The recipe has no entry '{unknown}'.",
            _ when ids.Distinct().Count() != ids.Count => "entryIds holds an id twice.",
            _ => null
        };

        return wrong == null
            ? (null, [.. recipe.Entries.Where(entry => ids.Contains(entry.Id))])
            : (Problem(400, "invalid-request", "The request is not valid.", wrong), []);
    }

    private async Task<HttpResponseMessage> Run(HttpRequestMessage request, DateTimeOffset now)
    {
        if (request.Content?.Headers.ContentType?.MediaType != "application/json")
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send the body as application/json.");
        }

        var run = JsonDocument.Parse(await request.Content.ReadAsStringAsync()).RootElement.Clone();
        LastRun = run;
        string? Text(string name) => run.TryGetProperty(name, out var value) ? value.GetString() : null;

        if (MissingId(run, "recipes", "trustDomainId", "recipeId") is { } incomplete)
        {
            return incomplete;
        }

        if (Recipes.FirstOrDefault(r => TrustDomainId(r.TrustDomain) == Text("trustDomainId") && RecipeId(r.Name) == Text("recipeId")) is not { } recipe)
        {
            return Problem(403, "not-granted", "The client may not run this recipe in this trust domain.",
                "GET /api/v1/recipes lists the recipes the client may run, with the trustDomainId and recipeId to send.");
        }

        var recipeName = Called(RecipeId(recipe.Name), recipe.Name);

        if (!MakesKeys)
        {
            return Problem(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.", "A recipe makes every key, so it cannot be run here.");
        }

        var password = Text("p12Password");

        if (string.IsNullOrEmpty(password) || password.Length > 256)
        {
            return Problem(400, "invalid-request", "The request is not valid.", "p12Password is needed, at most 256 characters.");
        }

        RunPasswords.Add(password);

        var names = run.TryGetProperty("subjectAltNames", out var sans)
            ? sans.EnumerateArray().Select(san => (Type: san.GetProperty("type").GetString() ?? "", Value: san.GetProperty("value").GetString() ?? "")).ToList()
            : [];

        if (names.Count < recipe.Min || names.Count > recipe.Max || recipe.RequiredTypes.Any(type => names.All(name => name.Type != type)))
        {
            return Problem(400, "invalid-request", "The request is not valid.", "subjectAltNames does not fit the recipe.");
        }

        var notAllowed = names
            .Where(name => name.Type == "uri" && UriPrefixes.Count > 0 && !UriPrefixes.Any(prefix => name.Value.StartsWith(prefix, StringComparison.Ordinal) && name.Value.Length > prefix.Length))
            .Select(name => $"{name.Type} '{name.Value}'")
            .ToList();

        if (notAllowed.Count > 0)
        {
            return Problem(403, "name-not-allowed", "The client may not ask for that name.",
                $"This app may ask only for uri names that start with {string.Join(" or ", UriPrefixes)}. Not allowed: {string.Join(", ", notAllowed)}.");
        }

        var (refused, entries) = AskedFor(run, recipe);

        if (refused != null)
        {
            return refused;
        }

        var key = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.Single() : null;
        LastIdempotencyKey = key;

        if (key != null && _runsByKey.TryGetValue(key, out var earlier))
        {
            return NotRetained(earlier);
        }

        if (OverLimit(now) is { } over)
        {
            return over;
        }

        // Every key is held to the profile before the first certificate is made, so nothing is left half done.
        if (entries.FirstOrDefault(entry => KeyRefusal((recipe.TrustDomain, entry.Profile), entry.KeyAlgorithm) != null) is { } misfit)
        {
            return Problem(400, "recipe-failed", "The CA did not run the recipe. Nothing was issued.",
                $"Recipe '{recipeName}' can't be run: '{misfit.Label}' asks for a key its profile no longer allows. {KeyRefusal((recipe.TrustDomain, misfit.Profile), misfit.KeyAlgorithm)}");
        }

        Runs++;
        var runId = Guid.NewGuid().ToString("N");
        var listed = new List<Dictionary<string, object?>>();
        var files = new List<(string Name, byte[] Content)>();
        var serials = new List<string>();
        var complete = true;

        foreach (var entry in entries)
        {
            if (FailingEntries.Contains(entry.Label))
            {
                var described = Described(recipe, entry);
                complete = false;
                described["fileName"] = null;
                described["status"] = "failed";
                described["error"] = "The certificate authority did not answer in time.";
                listed.Add(described);
                continue;
            }

            var carried = entry.Fault == null ? names : [.. names.Select(name => (name.Type, Value: Renamed(entry.Label, name.Type, name.Value)))];
            var made = Make(recipe, entry, runId, carried, password, Text("requester"), now);
            complete &= !made.Listed.ContainsKey("warning");
            listed.Add(made.Listed);
            serials.Add(made.SerialNumber);

            if (made.File is { } file)
            {
                files.Add((entry.Label + ".p12", file));
            }
        }

        MadeByRuns.AddRange(serials);

        if (serials.Count > 0)
        {
            _counted.Add(now);
        }

        if (key != null)
        {
            _runsByKey[key] = serials;
        }

        if (AfterRun?.Invoke() is { } other)
        {
            return other;
        }

        if (serials.Count == 0)
        {
            return Problem(400, "recipe-failed", "The recipe made nothing.", "No certificate of the recipe could be issued.");
        }

        var manifest = new Dictionary<string, object?>
        {
            ["runId"] = runId,
            ["trustDomainId"] = TrustDomainId(recipe.TrustDomain),
            ["trustDomain"] = Called(TrustDomainId(recipe.TrustDomain), recipe.TrustDomain),
            ["recipeId"] = RecipeId(recipe.Name),
            ["recipe"] = recipeName,
            ["description"] = recipe.Description,
            ["requester"] = Text("requester"),
            ["createdAt"] = now.UtcDateTime,
            ["complete"] = complete,
            ["p12IncludesRoot"] = false,
            ["certificates"] = listed
        };
        SaySince170(manifest, "recipeVersion", recipe.Version);

        using var bytes = new MemoryStream();

        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in files.Append(("manifest.json", JsonSerializer.SerializeToUtf8Bytes(manifest))))
            {
                using var entry = zip.CreateEntry(name).Open();
                entry.Write(content);
            }
        }

        var answer = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes.ToArray()) };
        answer.Content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
        answer.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        answer.Headers.Add("Recipe-Run-Id", runId);
        answer.Headers.Add("Recipe-Complete", complete ? "true" : "false");

        return answer;
    }

    /// <summary>
    /// Makes one certificate of a recipe with its key: what a manifest says of it, and its file (null when
    /// <see cref="ChangeFile"/> left it out). A run makes all of them this way, and a renewal the one it renews.
    /// </summary>
    private (string SerialNumber, Dictionary<string, object?> Listed, byte[]? File) Make(
        FakeRecipe recipe, FakeRecipeEntry entry, string runId, IReadOnlyList<(string Type, string Value)> carried, string password,
        string? requester, DateTimeOffset now, string? replaces = null)
    {
        // An expired one ended a day before it was made; every other starts now.
        var notAfter = entry.Fault == FakeRecipeEntry.Expired ? now.AddDays(-1) : now.AddDays(entry.ValidityDays);
        var notBefore = entry.Fault == FakeRecipeEntry.Expired ? notAfter.AddDays(-entry.ValidityDays) : now.AddMinutes(-5);

        var (certificate, issuer) = entry.Revocable
            ? (Authority.IssueWithKey(carried[0].Value, carried, notBefore, notAfter, entry.KeyAlgorithm), Authority.Intermediate)
            : TestCertificateAuthority.IssueUntrusted(carried[0].Value, carried, notBefore, notAfter, entry.KeyAlgorithm);
        using var made = certificate;
        using var madeBy = entry.Revocable ? null : issuer;
        var described = Described(recipe, entry);
        var chain = entry.Revocable ? Authority.ChainPem : issuer.ExportCertificatePem();
        var revoked = entry.Fault == FakeRecipeEntry.Revoked && !RevokingFails;

        if (entry.Fault == FakeRecipeEntry.Revoked && RevokingFails)
        {
            described["warning"] = "It should have been revoked and could not be: it is still good.";
        }

        described["status"] = revoked ? "revoked" : "issued";
        described["error"] = null;
        described["subjectAltNames"] = carried.Select(name => new Dictionary<string, object?> { ["type"] = name.Type, ["value"] = name.Value }).ToList();
        described["serialNumber"] = certificate.SerialNumber;
        described["thumbprint"] = certificate.Thumbprint;
        described["subject"] = certificate.Subject;
        described["notBefore"] = notBefore.UtcDateTime;
        described["notAfter"] = notAfter.UtcDateTime;
        described["revokedAt"] = revoked ? now.UtcDateTime : null;
        described["revocationReason"] = revoked ? "cessationOfOperation" : null;
        described["certificate"] = certificate.ExportCertificatePem();
        described["chain"] = chain;

        var place = new Dictionary<string, object?> { ["runId"] = runId, ["label"] = entry.Label, ["fault"] = entry.Fault };
        SaySince170(place, "version", recipe.Version);
        SaySince170(place, "fingerprint", Fingerprint(recipe, entry));
        SaySince180(place, "entryId", entry.Id);
        _madeFrom[certificate.SerialNumber] = (recipe, entry, runId);

        // What Sigyll remembers of it, and so what a later read or a revoke finds: never the key or the file.
        _certificates[certificate.SerialNumber] = new Dictionary<string, object?>
        {
            ["id"] = (_certificates.Count + 1).ToString(),
            ["serialNumber"] = certificate.SerialNumber,
            ["thumbprint"] = certificate.Thumbprint,
            ["trustDomainId"] = TrustDomainId(recipe.TrustDomain),
            ["trustDomain"] = Called(TrustDomainId(recipe.TrustDomain), recipe.TrustDomain),
            ["profileId"] = described["profileId"],
            ["profile"] = described["profile"],
            ["subject"] = certificate.Subject,
            ["subjectAltNames"] = described["subjectAltNames"],
            ["keyAlgorithm"] = entry.KeyAlgorithm,
            ["serverMadeKey"] = true,
            ["notBefore"] = notBefore.UtcDateTime,
            ["notAfter"] = notAfter.UtcDateTime,
            ["status"] = described["status"],
            ["requester"] = requester,
            ["createdAt"] = now.UtcDateTime,
            ["revokedAt"] = described["revokedAt"],
            ["revocationReason"] = described["revocationReason"],
            ["revocable"] = entry.Revocable,
            ["replaces"] = replaces,
            ["certificate"] = described["certificate"],
            ["chain"] = chain,
            ["pkcs12"] = null,
            ["pkcs12IncludesRoot"] = null,
            ["recipe"] = place
        };

        // The root stays out of a file, except the throwaway one, which exists nowhere else.
        var bundle = new X509Certificate2Collection { certificate, issuer };
        var file = bundle.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);

        return (certificate.SerialNumber, described, ChangeFile == null ? file : ChangeFile(entry.Label, file));
    }
}
