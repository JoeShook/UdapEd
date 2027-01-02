#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

/// <summary>What an administrator of this UdapEd can do. The server refuses everyone else.</summary>
public interface IAdminService
{
    /// <summary>The key UdapEd calls the Sigyll certificate service with.</summary>
    public const string SigyllKeys = "sigyll";

    /// <summary>The key UdapEd proves itself with to the accounts server when it signs a person in.</summary>
    public const string AccountsKeys = "accounts";

    /// <summary>The keys of one kind: <see cref="SigyllKeys"/> or <see cref="AccountsKeys"/>.</summary>
    Task<ApiClientKeys> GetKeysAsync(string purpose);

    /// <summary>
    /// Makes a new key pair on the server. Only the public half comes back.
    /// <paramref name="expiresAt"/> is the date the key is to be replaced by, when one is chosen.
    /// </summary>
    Task<ApiClientKey> CreateKeyAsync(string purpose, DateTimeOffset? expiresAt = null);

    /// <summary>Says the new key is registered at the other service: it becomes the one in use and the previous one is retired.</summary>
    Task ConfirmKeyAsync(string purpose, string keyId);

    /// <summary>Throws away a new key that was never confirmed.</summary>
    Task DiscardKeyAsync(string purpose, string keyId);

    /// <summary>
    /// Asks the sign-in provider whether it answers and whether it accepts UdapEd's keys. Nobody is signed
    /// in and nothing is changed, here or there.
    /// </summary>
    Task<SignInProviderCheck> VerifySignInProviderAsync();

    /// <summary>What people did in UdapEd over the last <paramref name="hours"/> hours.</summary>
    Task<ActivityReport> GetActivityAsync(int hours) => Task.FromResult(new ActivityReport());

    /// <summary>One person's latest steps, newest first.</summary>
    Task<List<ActivityStep>> GetPersonActivityAsync(string issuer, string subject) => Task.FromResult(new List<ActivityStep>());

    /// <summary>The latest steps of one visitor's browser session, newest first.</summary>
    Task<List<ActivityStep>> GetVisitorActivityAsync(string mark) => Task.FromResult(new List<ActivityStep>());
}

public class NullAdminService : IAdminService
{
    public Task<ApiClientKeys> GetKeysAsync(string purpose) => Task.FromResult(new ApiClientKeys { Problem = "Not available in this app." });

    public Task<ApiClientKey> CreateKeyAsync(string purpose, DateTimeOffset? expiresAt = null) => throw new NotSupportedException();

    public Task ConfirmKeyAsync(string purpose, string keyId) => throw new NotSupportedException();

    public Task DiscardKeyAsync(string purpose, string keyId) => throw new NotSupportedException();

    public Task<SignInProviderCheck> VerifySignInProviderAsync() => throw new NotSupportedException();
}
