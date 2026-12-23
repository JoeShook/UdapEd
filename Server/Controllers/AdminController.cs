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
using UdapEd.Server.Admin;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>
/// For administrators of this UdapEd only. Everyone else gets 404, as if the address did not exist; so does
/// everyone when this UdapEd has no database.
/// </summary>
[ApiController]
[Route("api/admin")]
[ResponseCache(NoStore = true)]
public class AdminController(IOptions<AccountOptions> options) : ControllerBase
{
    private ApiClientKeyService? Keys =>
        User.Identity?.IsAuthenticated == true && User.IsInRole(options.Value.AdminRole)
            ? HttpContext.RequestServices.GetService<ApiClientKeyService>()
            : null;

    private string Who => User.FindFirst("email")?.Value ?? User.FindFirst("sub")?.Value ?? "unknown";

    [HttpGet("sigyll-keys")]
    public async Task<ActionResult<ApiClientKeys>> List(CancellationToken token)
    {
        if (Keys is not { } keys)
        {
            return NotFound();
        }

        return new ApiClientKeys
        {
            Available = keys.Problem == null,
            Problem = keys.Problem,
            Keys = await keys.ListAsync(ApiClientKeyService.Sigyll, token)
        };
    }

    [HttpPost("sigyll-keys")]
    public async Task<ActionResult<ApiClientKey>> Create(CancellationToken token)
    {
        if (Keys is not { } keys)
        {
            return NotFound();
        }

        try
        {
            return await keys.CreateAsync(ApiClientKeyService.Sigyll, Who, token);
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(ex.Message);
        }
    }

    [HttpPost("sigyll-keys/{keyId}/confirm")]
    public async Task<IActionResult> Confirm(string keyId, CancellationToken token)
    {
        if (Keys is not { } keys)
        {
            return NotFound();
        }

        return await keys.ConfirmAsync(ApiClientKeyService.Sigyll, keyId, token) ? NoContent() : NotFound();
    }

    [HttpDelete("sigyll-keys/{keyId}")]
    public async Task<IActionResult> Discard(string keyId, CancellationToken token)
    {
        if (Keys is not { } keys)
        {
            return NotFound();
        }

        return await keys.DiscardAsync(ApiClientKeyService.Sigyll, keyId, token) ? NoContent() : NotFound();
    }
}
