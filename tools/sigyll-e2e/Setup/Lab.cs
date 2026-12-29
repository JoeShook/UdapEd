#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;

namespace SigyllE2E.Setup;

/// <summary>
/// The throwaway Sigyll as the script that started it wrote it down (<c>settings.json</c> in the lab's folder).
/// It holds the database password and keys made for this one Sigyll, so it stays in that folder.
/// </summary>
public sealed record LabSettings
{
    public const string FileName = "settings.json";

    /// <summary>The Sigyll checkout the applications were built from.</summary>
    public required string SigyllRepo { get; init; }

    public required string SigyllDb { get; init; }

    public required string PortalDb { get; init; }

    public required string PortalUrl { get; init; }

    /// <summary>Where the CA's certificates and CRLs are served, and the folder they are served from.</summary>
    public required string PublishUrl { get; init; }

    public required string PublishFolder { get; init; }

    /// <summary>The master key the CA encrypts its key passwords with (base64 of 32 bytes).</summary>
    public required string MasterKey { get; init; }

    /// <summary>What the portal's own process was started with, so its services can be used under the same settings.</summary>
    public required Dictionary<string, string> PortalEnvironment { get; init; }

    public static LabSettings Read(string folder) =>
        JsonSerializer.Deserialize<LabSettings>(File.ReadAllText(Path.Combine(folder, FileName)), JsonSerializerOptions.Web)
        ?? throw new InvalidDataException($"{FileName} is empty.");
}

/// <summary>What a test needs to know about the throwaway Sigyll (<c>lab.json</c>). Nothing in it is a secret.</summary>
/// <param name="SetupCommand">The assembly of this program, which a test runs to have its app registered.</param>
public sealed record LabDescription(
    string PortalUrl, string TrustDomainId, string TrustDomain, string ProfileId, string Profile, string RecipeId, string Recipe,
    string RootPem, string IssuingPem, string SetupCommand)
{
    public const string FileName = "lab.json";

    public static LabDescription Read(string folder) =>
        JsonSerializer.Deserialize<LabDescription>(File.ReadAllText(Path.Combine(folder, FileName)), JsonSerializerOptions.Web)
        ?? throw new InvalidDataException($"{FileName} is empty.");

    public void Write(string folder) =>
        File.WriteAllText(Path.Combine(folder, FileName), JsonSerializer.Serialize(this, JsonSerializerOptions.Web));
}
