#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Model;

namespace UdapEd.Server.Sigyll;

/// <summary>
/// While this is open, every request the caller's own flow of calls sends to Sigyll is written down in
/// <see cref="Exchanges"/>, made safe to show. Other callers of the same client are not written down, and
/// nothing is kept once this is disposed: the list belongs to whoever opened it.
/// </summary>
public sealed class SigyllRecording : IDisposable
{
    private readonly AsyncLocal<List<SigyllExchange>?> _slot;
    private readonly List<SigyllExchange>? _before;

    internal SigyllRecording(AsyncLocal<List<SigyllExchange>?> slot, List<SigyllExchange> exchanges)
    {
        _slot = slot;
        _before = slot.Value;
        Exchanges = exchanges;
        slot.Value = exchanges;
    }

    public List<SigyllExchange> Exchanges { get; }

    public void Dispose() => _slot.Value = _before;
}
