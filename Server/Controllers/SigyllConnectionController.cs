#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using UdapEd.Server.Accounts;
using UdapEd.Server.Sigyll;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>
/// UdapEd's connection to the Sigyll certificate service, for administrators of this UdapEd only. Everyone
/// else gets 404, as if the address did not exist; so does everyone when this UdapEd has no database.
/// </summary>
[ApiController]
[Route("api/admin/sigyll-connection")]
[ResponseCache(NoStore = true)]
public class SigyllConnectionController(IOptions<AccountOptions> options) : ControllerBase
{
    private SigyllClient? Sigyll =>
        User.Identity?.IsAuthenticated == true && User.IsInRole(options.Value.AdminRole)
            ? HttpContext.RequestServices.GetService<SigyllClient>()
            : null;

    [HttpGet]
    public async Task<ActionResult<SigyllConnectionStatus>> Status(CancellationToken token)
    {
        if (Sigyll is not { } sigyll)
        {
            return NotFound();
        }

        return await StatusOf(sigyll, token);
    }

    /// <summary>Saves which Sigyll this UdapEd calls and the client id that Sigyll's portal gave it.</summary>
    [HttpPut]
    public async Task<ActionResult<SigyllConnectionStatus>> Save([FromBody] SigyllConnectionSettings settings, CancellationToken token)
    {
        if (Sigyll is not { } sigyll)
        {
            return NotFound();
        }

        var store = HttpContext.RequestServices.GetRequiredService<StoredSigyllSettings>();
        var who = User.FindFirst("email")?.Value ?? User.FindFirst("sub")?.Value ?? "administrator";

        if (await store.SaveAsync(settings.BaseAddress, settings.ClientId, who, token) is { } problem)
        {
            return BadRequest(problem);
        }

        return await StatusOf(sigyll, token);
    }

    private static async Task<SigyllConnectionStatus> StatusOf(SigyllClient sigyll, CancellationToken token)
    {
        await sigyll.LoadAsync(token);

        return new SigyllConnectionStatus
        {
            Available = true,
            Configured = sigyll.IsConfigured,
            BaseAddress = sigyll.BaseAddress,
            ClientId = string.IsNullOrEmpty(sigyll.ClientId) ? null : sigyll.ClientId
        };
    }

    /// <summary>Gets a token from Sigyll and reads the list of profiles. Nothing is issued or changed there.</summary>
    [HttpPost("test")]
    public async Task<ActionResult<SigyllConnectionResult>> Test(CancellationToken token)
    {
        if (Sigyll is not { } sigyll)
        {
            return NotFound();
        }

        return await sigyll.TestAsync(token);
    }
}
