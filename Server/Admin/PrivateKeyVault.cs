#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Serialization;

namespace UdapEd.Server.Admin;

/// <summary>
/// Where the private half of a key pair is kept. UdapEd's pages never read it back; only the code that
/// signs with it does.
/// </summary>
public interface IPrivateKeyVault
{
    /// <summary>Null when a key can be kept here; otherwise why not.</summary>
    string? Problem { get; }

    /// <summary>Stores the key and returns the reference to find it by.</summary>
    Task<string> StoreAsync(string pem, CancellationToken token = default);

    Task<string> ReadAsync(string reference, CancellationToken token = default);

    /// <summary>Makes the stored key unusable. It is disabled, not destroyed.</summary>
    Task DisableAsync(string reference, CancellationToken token = default);

    /// <summary>Makes a disabled key readable again. Enabling one that was never disabled changes nothing.</summary>
    Task EnableAsync(string reference, CancellationToken token = default);

    /// <summary>Destroys the stored key for good, whether it was disabled or not. There is no way back.</summary>
    Task DestroyAsync(string reference, CancellationToken token = default);
}

/// <summary>Settings, section <c>SigyllApi</c>.</summary>
public class SigyllApiOptions
{
    public const string Section = "SigyllApi";

    /// <summary>
    /// The Secret Manager secret that holds the client key, one version per key:
    /// <c>projects/{project}/secrets/{name}</c>. The secret is made once by an operator; UdapEd's service
    /// account may add, read and disable versions of this one secret and nothing else.
    /// </summary>
    public string? KeySecret { get; set; }
}

/// <summary>
/// One vault for each kind of key, so each kind has a Secret Manager secret of its own and a key of one kind
/// is never read as another.
/// </summary>
public sealed class PrivateKeyVaults(IReadOnlyDictionary<string, IPrivateKeyVault> vaults)
{
    /// <summary>The vault for a kind of key (<see cref="ApiClientKeyService.Purposes"/>).</summary>
    public IPrivateKeyVault For(string purpose) =>
        vaults.TryGetValue(purpose, out var vault) ? vault : throw new InvalidOperationException($"There is no key vault for \"{purpose}\".");

    /// <summary>
    /// The name of the Secret Manager secret for the key UdapEd signs in to the accounts server with.
    /// <paramref name="configured"/> (<c>Accounts:KeySecret</c>) is the whole name,
    /// <c>projects/{project}/secrets/{name}</c>, or only the last part. Left out, the secret is
    /// <see cref="DefaultAccountsSecret"/>. A name without its project is looked for in the project of the
    /// Sigyll key's secret. Null when no project is known.
    /// </summary>
    public static string? AccountsSecret(string? configured, string? sigyllSecret) =>
        SecretName(configured, sigyllSecret, DefaultAccountsSecret);

    /// <summary>
    /// The name of the Secret Manager secret for one kind of key. <paramref name="configured"/> is the whole
    /// name, <c>projects/{project}/secrets/{name}</c>, or only the last part; left out, the last part is
    /// <paramref name="defaultName"/>. A name without its project is looked for in the project of the Sigyll
    /// key's secret. Null when no project is known.
    /// </summary>
    public static string? SecretName(string? configured, string? sigyllSecret, string defaultName)
    {
        configured = configured?.Trim().TrimEnd('/');

        if (!string.IsNullOrEmpty(configured) && configured.Contains('/'))
        {
            return configured;
        }

        var parts = (sigyllSecret ?? string.Empty).Trim().Split('/');

        return parts is ["projects", { Length: > 0 } project, "secrets", ..]
            ? $"projects/{project}/secrets/{(string.IsNullOrEmpty(configured) ? defaultName : configured)}"
            : null;
    }

    public const string DefaultAccountsSecret = "udaped-accounts-client-key";
}

/// <summary>Used when nothing is configured outside development: nothing can be stored.</summary>
public sealed class NoPrivateKeyVault(string setting = "SigyllApi:KeySecret") : IPrivateKeyVault
{
    public string? Problem => $"This UdapEd has no key vault configured ({setting}).";

    public Task<string> StoreAsync(string pem, CancellationToken token = default) => throw new InvalidOperationException(Problem);

    public Task<string> ReadAsync(string reference, CancellationToken token = default) => throw new InvalidOperationException(Problem);

    public Task DisableAsync(string reference, CancellationToken token = default) => throw new InvalidOperationException(Problem);

    public Task EnableAsync(string reference, CancellationToken token = default) => throw new InvalidOperationException(Problem);

    public Task DestroyAsync(string reference, CancellationToken token = default) => throw new InvalidOperationException(Problem);
}

/// <summary>
/// For a developer's machine only: files under the user's local application data. Not registered outside the
/// Development environment.
/// </summary>
public sealed class DevelopmentFileKeyVault : IPrivateKeyVault
{
    private readonly string _folder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UdapEd", "dev-keys");

    public string? Problem => null;

    public async Task<string> StoreAsync(string pem, CancellationToken token = default)
    {
        Directory.CreateDirectory(_folder);
        var name = Guid.NewGuid().ToString("N") + ".pem";
        await File.WriteAllTextAsync(Path.Combine(_folder, name), pem, token);
        return "dev-file:" + name;
    }

    public Task<string> ReadAsync(string reference, CancellationToken token = default) =>
        File.ReadAllTextAsync(PathOf(reference), token);

    public Task DisableAsync(string reference, CancellationToken token = default)
    {
        var path = PathOf(reference);

        if (File.Exists(path))
        {
            File.Move(path, path + Disabled, overwrite: true);
        }

        return Task.CompletedTask;
    }

    public Task EnableAsync(string reference, CancellationToken token = default)
    {
        var path = PathOf(reference);

        if (!File.Exists(path) && File.Exists(path + Disabled))
        {
            File.Move(path + Disabled, path);
        }

        return Task.CompletedTask;
    }

    public Task DestroyAsync(string reference, CancellationToken token = default)
    {
        var path = PathOf(reference);
        File.Delete(path);
        File.Delete(path + Disabled);

        return Task.CompletedTask;
    }

    private const string Disabled = ".disabled";

    private string PathOf(string reference) =>
        Path.Combine(_folder, Path.GetFileName(reference["dev-file:".Length..]));
}

/// <summary>
/// Google Secret Manager over its REST API, signed in as the service account the server runs as (the
/// metadata server gives the token). Each key is a version of one secret.
/// </summary>
public sealed class SecretManagerKeyVault(HttpClient http, string secret) : IPrivateKeyVault
{
    private const string Api = "https://secretmanager.googleapis.com/v1/";
    private const string TokenUrl = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

    public string? Problem => null;

    public async Task<string> StoreAsync(string pem, CancellationToken token = default)
    {
        using var request = await Request(HttpMethod.Post, $"{secret}:addVersion", token);
        request.Content = JsonContent.Create(new { payload = new { data = Convert.ToBase64String(Encoding.UTF8.GetBytes(pem)) } });
        using var response = await http.SendAsync(request, token);
        await Check(response, "store the key");

        return (await response.Content.ReadFromJsonAsync<Version>(token))!.Name;
    }

    public async Task<string> ReadAsync(string reference, CancellationToken token = default)
    {
        using var request = await Request(HttpMethod.Get, $"{Mine(reference)}:access", token);
        using var response = await http.SendAsync(request, token);
        await Check(response, "read the key");

        return Encoding.UTF8.GetString(Convert.FromBase64String((await response.Content.ReadFromJsonAsync<Access>(token))!.Payload.Data));
    }

    public async Task DisableAsync(string reference, CancellationToken token = default)
    {
        using var request = await Request(HttpMethod.Post, $"{Mine(reference)}:disable", token);
        request.Content = JsonContent.Create(new { });
        using var response = await http.SendAsync(request, token);
        await Check(response, "disable the key");
    }

    public Task EnableAsync(string reference, CancellationToken token = default) => Change(reference, "enable", "enable the key", token);

    public Task DestroyAsync(string reference, CancellationToken token = default) => Change(reference, "destroy", "destroy the key", token);

    /// <summary>One of the version's state changes; Secret Manager answers the same for a version already in that state.</summary>
    private async Task Change(string reference, string action, string what, CancellationToken token)
    {
        using var request = await Request(HttpMethod.Post, $"{Mine(reference)}:{action}", token);
        request.Content = JsonContent.Create(new { });
        using var response = await http.SendAsync(request, token);
        await Check(response, what);
    }

    /// <summary>A reference is only followed when it is a version of this vault's own secret.</summary>
    /// <summary>
    /// The version a stored reference names, as a path under this vault's own secret. Secret Manager answers
    /// with the project's number where the secret was named by the project's id, so the two are not compared
    /// as text: the reference must name this secret, and only its version is taken from it.
    /// </summary>
    private string Mine(string reference) =>
        reference.Split('/') is ["projects", _, "secrets", var name, "versions", { Length: > 0 } version]
        && name == secret[(secret.LastIndexOf('/') + 1)..] && version.All(char.IsAsciiLetterOrDigit)
            ? $"{secret}/versions/{version}"
            : throw new InvalidOperationException("The key reference does not belong to this vault.");

    private async Task<HttpRequestMessage> Request(HttpMethod method, string path, CancellationToken token)
    {
        using var ask = new HttpRequestMessage(HttpMethod.Get, TokenUrl);
        ask.Headers.Add("Metadata-Flavor", "Google");
        using var answer = await http.SendAsync(ask, token);
        await Check(answer, "sign in to the key vault");
        var access = (await answer.Content.ReadFromJsonAsync<MetadataToken>(token))!.AccessToken;

        var request = new HttpRequestMessage(method, Api + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", access);
        return request;
    }

    // The vault's answer can name the secret but never holds key material on a failure; still, only the
    // status goes into the message.
    private static Task Check(HttpResponseMessage response, string what) => response.IsSuccessStatusCode
        ? Task.CompletedTask
        : throw new InvalidOperationException($"Could not {what}: the key vault answered {(int)response.StatusCode}.");

    private sealed record Version([property: JsonPropertyName("name")] string Name);

    private sealed record Access([property: JsonPropertyName("payload")] Payload Payload);

    private sealed record Payload([property: JsonPropertyName("data")] string Data);

    private sealed record MetadataToken([property: JsonPropertyName("access_token")] string AccessToken);
}
