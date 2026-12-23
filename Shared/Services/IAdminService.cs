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
    Task<ApiClientKeys> GetSigyllKeysAsync();

    /// <summary>Makes a new key pair on the server. Only the public half comes back.</summary>
    Task<ApiClientKey> CreateSigyllKeyAsync();

    /// <summary>Says the new key is registered at the other service: it becomes the one in use and the previous one is retired.</summary>
    Task ConfirmSigyllKeyAsync(string keyId);

    /// <summary>Throws away a new key that was never confirmed.</summary>
    Task DiscardSigyllKeyAsync(string keyId);
}

public class NullAdminService : IAdminService
{
    public Task<ApiClientKeys> GetSigyllKeysAsync() => Task.FromResult(new ApiClientKeys { Problem = "Not available in this app." });

    public Task<ApiClientKey> CreateSigyllKeyAsync() => throw new NotSupportedException();

    public Task ConfirmSigyllKeyAsync(string keyId) => throw new NotSupportedException();

    public Task DiscardSigyllKeyAsync(string keyId) => throw new NotSupportedException();
}
