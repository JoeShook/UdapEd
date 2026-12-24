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

/// <summary>
/// UdapEd's connection to the Sigyll certificate service, as an administrator of this UdapEd sees it. The
/// connection itself lives on the server; the server refuses everyone else.
/// </summary>
public interface ISigyllConnectionService
{
    Task<SigyllConnectionStatus> GetStatusAsync();

    /// <summary>Saves Sigyll's address and UdapEd's client id there. Throws with the server's reason when they are refused.</summary>
    Task<SigyllConnectionStatus> SaveAsync(SigyllConnectionSettings settings);

    /// <summary>Has the server get a token from Sigyll and make one call that changes nothing.</summary>
    Task<SigyllConnectionResult> TestAsync();
}

public class NullSigyllConnectionService : ISigyllConnectionService
{
    public Task<SigyllConnectionStatus> GetStatusAsync() => Task.FromResult(new SigyllConnectionStatus());

    public Task<SigyllConnectionStatus> SaveAsync(SigyllConnectionSettings settings) => throw new NotSupportedException();

    public Task<SigyllConnectionResult> TestAsync() => throw new NotSupportedException();
}
