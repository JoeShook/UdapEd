#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Text.Json;

namespace UdapEd.Server.Sigyll;

public sealed partial class SigyllClient : ISigyllRecipes
{
    public const string ManifestName = "manifest.json";

    // A set of fifty certificates with their chains is well under this; it only stops an answer that is not one.
    private const int LongestRun = 16 * 1024 * 1024;

    public async Task<IReadOnlyList<SigyllRecipe>> GetRecipesAsync(CancellationToken token = default) =>
        (await SendAsync<RecipeList>(HttpMethod.Get, "api/v1/recipes", null, null, token)).Body.Recipes ?? [];

    public async Task<SigyllRecipeRun> RunRecipeAsync(SigyllRecipeRunRequest request, string? idempotencyKey = null, CancellationToken token = default)
    {
        var headers = idempotencyKey == null ? null : new Dictionary<string, string> { ["Idempotency-Key"] = idempotencyKey };

        return (await SendAsync(HttpMethod.Post, "api/v1/recipes/run", request, headers, "application/zip", ReadRun, RecipeRunTimeout, token)).Body;
    }

    /// <summary>
    /// Takes the zip apart: the manifest and each P12. The manifest says what was made; a P12 it does not name
    /// is not kept, and one it names that is not there is left for the caller to find missing.
    /// </summary>
    private static async Task<SigyllRecipeRun> ReadRun(HttpResponseMessage response, CancellationToken cancel)
    {
        var bytes = await response.Content.ReadAsByteArrayAsync(cancel);

        if (bytes.Length > LongestRun)
        {
            throw new InvalidDataException("The answer is larger than a set of certificates can be.");
        }

        using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
        var entry = zip.GetEntry(ManifestName) ?? throw new InvalidDataException("The answer holds no manifest.json.");

        await using var manifestText = entry.Open();
        var manifest = await JsonSerializer.DeserializeAsync<SigyllRecipeManifest>(manifestText, Json, cancel)
            ?? throw new InvalidDataException("The manifest is empty.");
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);

        foreach (var name in manifest.Certificates.Select(certificate => certificate.FileName).OfType<string>())
        {
            if (zip.GetEntry(name) is { Length: > 0 and < LongestRun } file)
            {
                await using var content = file.Open();
                using var copy = new MemoryStream();
                await content.CopyToAsync(copy, cancel);
                files[name] = copy.ToArray();
            }
        }

        return new SigyllRecipeRun(manifest, files);
    }

    private sealed record RecipeList(List<SigyllRecipe>? Recipes);
}
