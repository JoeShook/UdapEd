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
using UdapEd.Server.Tracking;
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
    /// <summary>The key service, for an administrator asking about a kind of key there is. Null for anyone and anything else.</summary>
    private ApiClientKeyService? KeysFor(string purpose) =>
        User.Identity?.IsAuthenticated == true && User.IsInRole(options.Value.AdminRole) && ApiClientKeyService.Purposes.Contains(purpose)
            ? HttpContext.RequestServices.GetService<ApiClientKeyService>()
            : null;

    private string Who => User.FindFirst("email")?.Value ?? User.FindFirst("sub")?.Value ?? "unknown";

    /// <summary>The keys of one kind, <c>sigyll-keys</c> or <c>accounts-keys</c>. Any other name does not exist.</summary>
    [HttpGet("{purpose}-keys")]
    public async Task<ActionResult<ApiClientKeys>> List(string purpose, CancellationToken token)
    {
        if (KeysFor(purpose) is not { } keys)
        {
            return NotFound();
        }

        return new ApiClientKeys
        {
            Available = keys.ProblemFor(purpose) == null,
            Problem = keys.ProblemFor(purpose),
            Keys = await keys.ListAsync(purpose, token)
        };
    }

    /// <summary>Makes a key pair. <paramref name="expires"/> is optional: the date it is to be replaced by.</summary>
    [HttpPost("{purpose}-keys")]
    public async Task<ActionResult<ApiClientKey>> Create(string purpose, [FromQuery] DateTimeOffset? expires, CancellationToken token)
    {
        if (KeysFor(purpose) is not { } keys)
        {
            return NotFound();
        }

        try
        {
            return await keys.CreateAsync(purpose, Who, token, expires);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(ex.Message.Split(" (Parameter")[0]);
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(ex.Message);
        }
    }

    /// <summary>
    /// Asks the sign-in provider whether it answers and whether it accepts UdapEd's keys. Nobody is signed
    /// in by it. The return address sent is this UdapEd's own, as the request reached it.
    /// </summary>
    [HttpPost("sign-in-provider/verify")]
    public async Task<ActionResult<SignInProviderCheck>> VerifySignInProvider(CancellationToken token)
    {
        if (KeysFor(ApiClientKeyService.Accounts) == null || HttpContext.RequestServices.GetService<SignInProviderVerifier>() is not { } verifier)
        {
            return NotFound();
        }

        return await verifier.VerifyAsync($"{Request.Scheme}://{Request.Host}{Request.PathBase}/signin-oidc", token);
    }

    /// <summary>The administrator asking, when this UdapEd keeps activity. Null for anyone else.</summary>
    private ActivityReportStore? Activity =>
        User.Identity?.IsAuthenticated == true && User.IsInRole(options.Value.AdminRole)
            ? HttpContext.RequestServices.GetService<ActivityReportStore>()
            : null;

    /// <summary>What people did in the last <paramref name="hours"/> hours.</summary>
    [HttpGet("activity")]
    public async Task<ActionResult<ActivityReport>> GetActivity([FromQuery] int hours = 24 * 7, CancellationToken token = default) =>
        Activity is { } activity ? await activity.GetAsync(hours, token) : NotFound();

    /// <summary>One person's latest steps.</summary>
    [HttpGet("activity/person")]
    public async Task<ActionResult<List<ActivityStep>>> GetPersonActivity([FromQuery] string issuer, [FromQuery] string subject, CancellationToken token) =>
        Activity is { } activity ? await activity.GetPersonAsync(issuer, subject, token) : NotFound();

    /// <summary>The latest steps of one visitor's browser session, by its mark.</summary>
    [HttpGet("activity/visitor")]
    public async Task<ActionResult<List<ActivityStep>>> GetVisitorActivity([FromQuery] string mark, CancellationToken token) =>
        Activity is { } activity ? await activity.GetVisitorAsync(mark, token) : NotFound();

    [HttpPost("{purpose}-keys/{keyId}/confirm")]
    public async Task<IActionResult> Confirm(string purpose, string keyId, CancellationToken token)
    {
        if (KeysFor(purpose) is not { } keys)
        {
            return NotFound();
        }

        return await keys.ConfirmAsync(purpose, keyId, token) ? NoContent() : NotFound();
    }

    [HttpDelete("{purpose}-keys/{keyId}")]
    public async Task<IActionResult> Discard(string purpose, string keyId, CancellationToken token)
    {
        if (KeysFor(purpose) is not { } keys)
        {
            return NotFound();
        }

        return await keys.DiscardAsync(purpose, keyId, token) ? NoContent() : NotFound();
    }
}
