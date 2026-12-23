#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Mvc;
using UdapEd.Server.Data;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Server.Controllers;

/// <summary>
/// The signed-in person's profile. It answers 404 when this UdapEd has no database and 401 to a visitor.
/// Only the profile properties are accepted (<see cref="ProfileSubset"/>), so tokens and keys cannot be put here.
/// </summary>
[ApiController]
[Route("api/profile")]
[ResponseCache(NoStore = true)]
public class ProfileController : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<ServerProfile>> Get(CancellationToken token)
    {
        if (Who(out var store, out var issuer, out var subject) is { } refusal)
        {
            return refusal;
        }

        var stored = await store.GetAsync(issuer, subject, token);

        return stored == null ? NoContent() : new ServerProfile { Revision = stored.Revision, Profile = stored.Json };
    }

    [HttpPut]
    public async Task<ActionResult<ServerProfile>> Put([FromBody] ServerProfile profile, CancellationToken token)
    {
        if (Who(out var store, out var issuer, out var subject) is { } refusal)
        {
            return refusal;
        }

        if (profile.Revision < 0)
        {
            return BadRequest("The revision cannot be negative.");
        }

        var unknown = ProfileSubset.UnknownProperties(profile.Profile);

        if (unknown.Count > 0)
        {
            return BadRequest($"Not profile properties: {string.Join(", ", unknown)}");
        }

        long? revision;

        try
        {
            revision = await store.SaveAsync(issuer, subject, profile.Profile, profile.Revision, token);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(ex.Message);
        }

        return revision == null
            ? Conflict("The profile on the server has changed. Read it again.")
            : new ServerProfile { Revision = revision.Value, Profile = profile.Profile };
    }

    [HttpDelete]
    public async Task<IActionResult> Delete(CancellationToken token)
    {
        if (Who(out var store, out var issuer, out var subject) is { } refusal)
        {
            return refusal;
        }

        await store.DeleteAsync(issuer, subject, token);

        return NoContent();
    }

    /// <summary>Returns the refusal, or null with the store and the person's key filled in.</summary>
    private ActionResult? Who(out ProfileStore store, out string issuer, out string subject)
    {
        store = HttpContext.RequestServices.GetService<ProfileStore>()!;
        issuer = User.FindFirst("iss")?.Value ?? string.Empty;
        subject = User.FindFirst("sub")?.Value ?? string.Empty;

        if (store == null)
        {
            return NotFound();
        }

        if (User.Identity?.IsAuthenticated != true || issuer.Length == 0 || subject.Length == 0)
        {
            return Unauthorized();
        }

        return null;
    }
}
