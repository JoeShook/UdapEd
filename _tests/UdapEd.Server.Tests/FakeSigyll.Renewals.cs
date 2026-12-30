#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text.Json;

namespace UdapEd.Server.Tests;

/// <summary>How far a Sigyll is behind 1.70, the first that renews a certificate and says what a recipe's certificates are made from.</summary>
public enum SigyllAge
{
    Current,

    /// <summary>The portal is 1.70, its certificate authority is not: versions and fingerprints are there, and null.</summary>
    OldAuthority,

    /// <summary>The portal itself is older: it says nothing of versions and fingerprints, and has no address to renew at.</summary>
    OldPortal
}

/// <summary>A renewal as it was asked for.</summary>
public sealed record FakeRenewal(string SerialNumber, JsonElement Body, string? IdempotencyKey)
{
    public string? Text(string name) => Body.TryGetProperty(name, out var value) ? value.GetString() : null;
}

/// <summary>
/// The renewal part of the fake Sigyll (<c>POST /api/v1/certificates/{serial}/renew</c>, since 1.70). A certificate
/// that was ordered with a signing request is issued again for the key of a new one; a certificate of a recipe is
/// made again, in its run, from its entry as that is now. Either way the names stay, and so does the old certificate.
/// </summary>
public sealed partial class FakeSigyll
{
    /// <summary>Which recipe, entry (as it was then) and run each certificate of a recipe came from, by serial number.</summary>
    private readonly Dictionary<string, (FakeRecipe Recipe, FakeRecipeEntry Entry, string RunId)> _madeFrom = [];

    /// <summary>How often each profile was edited: part of the fingerprint of everything made from it.</summary>
    private readonly Dictionary<(string TrustDomain, string Profile), int> _profileEdits = [];

    public SigyllAge Age { get; set; }

    /// <summary>Every renewal that was asked for, in order, whatever came of it.</summary>
    public List<FakeRenewal> RenewalsAsked { get; } = [];

    /// <summary>The serial numbers of what renewals made, in order.</summary>
    public List<string> MadeByRenewals { get; } = [];

    /// <summary>Edits one entry of a recipe, or takes it out (null), as staff do in the portal.</summary>
    public void EditRecipe(FakeRecipe recipe, string label, Func<FakeRecipeEntry, FakeRecipeEntry?> change)
    {
        var at = recipe.Entries.FindIndex(entry => entry.Label == label);
        var changed = change(recipe.Entries[at]);
        recipe.Entries.RemoveAt(at);

        if (changed != null)
        {
            recipe.Entries.Insert(at, changed);
        }

        Edited(recipe);
    }

    /// <summary>Adds entries to a recipe, after those it has.</summary>
    public void AddToRecipe(FakeRecipe recipe, params FakeRecipeEntry[] added)
    {
        recipe.Entries.AddRange(added);
        Edited(recipe);
    }

    private void Edited(FakeRecipe recipe)
    {
        recipe.Version++;
        recipe.ChangedAt = Clock.GetUtcNow();
    }

    /// <summary>Changes what a profile puts in a certificate; no recipe is touched.</summary>
    public void EditProfile(string trustDomain, string profile) =>
        _profileEdits[(trustDomain, profile)] = _profileEdits.GetValueOrDefault((trustDomain, profile)) + 1;

    /// <summary>What a certificate of this entry is made from now: 16 lower case hex digits.</summary>
    public string Fingerprint(FakeRecipe recipe, FakeRecipeEntry entry)
    {
        var madeFrom = JsonSerializer.SerializeToUtf8Bytes(new { entry, edits = _profileEdits.GetValueOrDefault((recipe.TrustDomain, entry.Profile)) });

        return Convert.ToHexStringLower(SHA256.HashData(madeFrom))[..16];
    }

    /// <summary>Says something only a 1.70 Sigyll knows: null when its authority is older, and not at all when the portal is.</summary>
    private void SaySince170(Dictionary<string, object?> said, string name, object? value)
    {
        if (Age != SigyllAge.OldPortal)
        {
            said[name] = Age == SigyllAge.OldAuthority ? null : value;
        }
    }

    /// <summary>The same for what only a 1.80 Sigyll knows: a 1.70 one (<see cref="GivesEntryIds"/> is false) does not say it.</summary>
    private void SaySince180(Dictionary<string, object?> said, string name, object? value)
    {
        if (GivesEntryIds)
        {
            SaySince170(said, name, value);
        }
    }

    private async Task<HttpResponseMessage> Renew(HttpRequestMessage request, string serialNumber, DateTimeOffset now)
    {
        if (request.Content?.Headers.ContentType?.MediaType != "application/json")
        {
            return Problem(400, "invalid-request", "The request is not valid.", "Send the body as application/json.");
        }

        var key = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.Single() : null;
        var asked = new FakeRenewal(serialNumber, JsonDocument.Parse(await request.Content.ReadAsStringAsync()).RootElement.Clone(), key);
        RenewalsAsked.Add(asked);
        LastIdempotencyKey = key;

        if (!_certificates.TryGetValue(serialNumber, out var old))
        {
            return Problem(404, "not-found", "The client has no certificate with this serial number.", null);
        }

        // Whoever made the old key makes the new one.
        var (needed, refused) = old["serverMadeKey"] is true ? ("p12Password", "csr") : ("csr", "p12Password");

        if (string.IsNullOrWhiteSpace(asked.Text(needed)) || asked.Text(refused) != null)
        {
            return Problem(400, "invalid-request", "The request is not valid.", $"To renew this certificate send {needed}, and no {refused}.");
        }

        if (Replayed(key) is { } again)
        {
            return again;
        }

        var names = JsonSerializer.SerializeToElement(old["subjectAltNames"]);
        var notAllowed = names.EnumerateArray()
            .Select(name => (Type: name.GetProperty("type").GetString()!, Value: name.GetProperty("value").GetString()!))
            .Where(name => name.Type == "uri" && UriPrefixes.Count > 0 && !UriPrefixes.Any(prefix => name.Value.StartsWith(prefix, StringComparison.Ordinal)))
            .Select(name => $"{name.Type} '{name.Value}'")
            .ToList();

        if (notAllowed.Count > 0)
        {
            return Problem(403, "name-not-allowed", "The client may not ask for that name.",
                $"This app may ask only for uri names that start with {string.Join(" or ", UriPrefixes)}. Not allowed: {string.Join(", ", notAllowed)}.");
        }

        var (problem, renewed) = _madeFrom.TryGetValue(serialNumber, out var from)
            ? RenewFromRecipe(asked, from.Recipe, from.Entry, from.RunId, names, now)
            : RenewFromSigningRequest(asked, old, names, now);

        if (renewed == null)
        {
            return problem!;
        }

        var serial = (string)renewed["serialNumber"]!;
        _counted.Add(now);
        MadeByRenewals.Add(serial);

        if (key != null)
        {
            _ordersByKey[key] = serial;
        }

        return Created(serial, renewed);
    }

    private (HttpResponseMessage? Problem, Dictionary<string, object?>? Renewed) RenewFromRecipe(
        FakeRenewal asked, FakeRecipe recipe, FakeRecipeEntry madeFrom, string runId, JsonElement names, DateTimeOffset now)
    {
        if (!Recipes.Contains(recipe))
        {
            return (Problem(403, "recipe-not-offered", "The recipe is not offered to this client.", $"Recipe '{recipe.Name}' is no longer granted."), null);
        }

        if (!MakesKeys)
        {
            return (Problem(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.", "A recipe makes every key."), null);
        }

        if (recipe.Entries.FirstOrDefault(entry => entry.Id == madeFrom.Id) is not { } entry)
        {
            return (Problem(409, "entry-gone", "The recipe no longer has this certificate.", $"Recipe '{recipe.Name}' has no '{madeFrom.Label}' any more."), null);
        }

        if (KeyRefusal((recipe.TrustDomain, entry.Profile), entry.KeyAlgorithm) is { } keyRefused)
        {
            return (Problem(400, "key-not-allowed", "The profile does not allow that key.", keyRefused), null);
        }

        if (OverLimit(now) is { } over)
        {
            return (over, null);
        }

        var password = asked.Text("p12Password")!;
        RunPasswords.Add(password);
        var carried = names.EnumerateArray().Select(name => (name.GetProperty("type").GetString()!, name.GetProperty("value").GetString()!)).ToList();
        var made = Make(recipe, entry, runId, carried, password, asked.Text("requester"), now, replaces: asked.SerialNumber);

        return (null, new Dictionary<string, object?>(_certificates[made.SerialNumber])
        {
            ["pkcs12"] = made.File == null ? null : Convert.ToBase64String(made.File),
            ["pkcs12IncludesRoot"] = false,
            ["recipeEntry"] = made.Listed,
            ["warning"] = made.Listed.GetValueOrDefault("warning")
        });
    }

    private (HttpResponseMessage? Problem, Dictionary<string, object?>? Renewed) RenewFromSigningRequest(
        FakeRenewal asked, Dictionary<string, object?> old, JsonElement names, DateTimeOffset now)
    {
        if (old["serverMadeKey"] is true)
        {
            throw new NotSupportedException("The fake Sigyll does not renew an order whose key it made: UdapEd never asks for one.");
        }

        if (Granted((string)old["trustDomainId"]!, (string)old["profileId"]!) is not { } profile)
        {
            return (Problem(403, "not-granted", "The client may no longer use this certificate's trust domain and profile.", "GET /api/v1/profiles lists what the client may ask for."), null);
        }

        using var signed = Authority.Issue(asked.Text("csr")!, names, now);

        if (signed == null)
        {
            return (Problem(400, "invalid-request", "The request is not valid.", "csr is not a PKCS #10 signing request."), null);
        }

        var algorithm = TestCertificateAuthority.KeyAlgorithmOf(signed);

        if (KeyRefusal(profile, algorithm) is { } keyRefused)
        {
            return (Problem(400, "key-not-allowed", "The profile does not allow that key.", keyRefused), null);
        }

        if (OverLimit(now) is { } over)
        {
            return (over, null);
        }

        // Everything the old certificate's record says and the new one does not change stays: the names, the trust domain's id.
        _certificates[signed.SerialNumber] = new Dictionary<string, object?>(old)
        {
            ["id"] = (_certificates.Count + 1).ToString(),
            ["serialNumber"] = signed.SerialNumber,
            ["thumbprint"] = signed.Thumbprint,
            ["trustDomain"] = Called(TrustDomainId(profile.TrustDomain), profile.TrustDomain),
            ["profileId"] = ProfileId(profile.Profile),
            ["profile"] = Called(ProfileId(profile.Profile), profile.Profile),
            ["keyAlgorithm"] = algorithm,
            ["notBefore"] = signed.NotBefore.ToUniversalTime(),
            ["notAfter"] = signed.NotAfter.ToUniversalTime(),
            ["status"] = "issued",
            ["requester"] = asked.Text("requester"),
            ["createdAt"] = now.UtcDateTime,
            ["revokedAt"] = null,
            ["revocationReason"] = null,
            ["replaces"] = asked.SerialNumber,
            ["certificate"] = signed.ExportCertificatePem(),
            ["chain"] = Authority.ChainPem
        };

        return (null, new Dictionary<string, object?>(_certificates[signed.SerialNumber]) { ["recipeEntry"] = null, ["warning"] = null });
    }
}
