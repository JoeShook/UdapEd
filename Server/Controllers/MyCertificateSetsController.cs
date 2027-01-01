#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using Microsoft.AspNetCore.Mvc;
using UdapEd.Server.Certificates;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>
/// The signed-in person's sets of certificates. It answers 404 when this UdapEd keeps none (no database) and
/// 401 to a visitor. A set id that belongs to someone else answers 404, as one that does not exist. The
/// certificates of a set are used, downloaded, revoked and deleted one by one through
/// <see cref="MyCertificatesController"/>.
/// </summary>
[ApiController]
[Route("api/my-certificate-sets")]
[ResponseCache(NoStore = true)]
public class MyCertificateSetsController : ControllerBase
{
    /// <summary>The kinds of set that can be asked for, or one sentence about why none can.</summary>
    [HttpGet("kinds")]
    public async Task<ActionResult<CertificateSetOffer>> Kinds(CancellationToken token)
    {
        if (Who(out var sets, out _) is { } refusal)
        {
            return refusal;
        }

        return await sets.OfferAsync(token);
    }

    [HttpGet]
    public async Task<ActionResult<List<MyCertificateSet>>> List(CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        var mine = await sets.ListAsync(owner, token);
        await sets.MarkChangedAsync(mine, token);
        MarkActive(mine);

        return mine;
    }

    /// <summary>The person's ready-made test certificates as they are now. Nothing is made.</summary>
    [HttpGet("ready-made")]
    public async Task<ActionResult<ReadyMadeCertificates>> ReadyMade(CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        var mine = await sets.ReadyMadeAsync(owner, token);
        await sets.MarkChangedAsync(mine.Set is { } set ? [set] : [], token);
        MarkActive(mine.Set);

        return mine;
    }

    /// <summary>Makes the person's ready-made test certificates when they have none that still works, and answers with them.</summary>
    [HttpPost("ready-made")]
    public async Task<ActionResult<ReadyMadeCertificates>> EnsureReadyMade(CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            var (mine, removed) = await sets.EnsureReadyMadeAsync(owner, $"{Request.Scheme}://{Request.Host}", token);
            ForgetIfActive(removed);
            MarkActive(mine.Set);

            return mine;
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    [HttpPost]
    [NotesActivity(ActivityKinds.Certificate, "test suite")]
    public async Task<ActionResult<MyCertificateSet>> Run([FromBody] CertificateSetRequest request, CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            return await sets.RunAsync(owner, request, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>Has the certificate service make what the set's recipe makes and the set has no certificate of, and adds it to the set.</summary>
    [HttpPost("{id:guid}/add-new")]
    [NotesActivity(ActivityKinds.Certificate, "test suite additions")]
    public async Task<ActionResult<MyCertificateSet>> AddNew(Guid id, CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            if (await sets.AddNewAsync(owner, id, token) is not { } set)
            {
                return NotFound();
            }

            await sets.MarkChangedAsync([set], token);
            MarkActive(set);

            return set;
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>
    /// The whole set as one zip of PKCS #12 files under the password in the request, with a note that says what
    /// each is. The password comes in the body and the keys leave only in the files: neither is logged or kept.
    /// </summary>
    [HttpPost("{id:guid}/download")]
    [NotesActivity(ActivityKinds.Certificate, "test suite download")]
    public async Task<IActionResult> Download(Guid id, [FromBody] MyCertificateDownload? request, CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            return await sets.DownloadAsync(owner, id, request?.Password, token) is { } file
                ? File(file.Content, file.ContentType, file.FileName)
                : NotFound();
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>Revokes what is still good of the set and removes all of it for good, keys included.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken token)
    {
        if (Who(out var sets, out var owner) is { } refusal)
        {
            return refusal;
        }

        DeletedCertificateSet? deleted;

        try
        {
            deleted = await sets.DeleteAsync(owner, id, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }

        if (deleted == null)
        {
            return NotFound();
        }

        ForgetIfActive(deleted.Certificates);

        return NoContent();
    }

    /// <summary>The keys of these certificates are gone, so a session must not go on signing with the copy it holds.</summary>
    private void ForgetIfActive(IReadOnlyList<Guid> removed)
    {
        if (HttpContext.Session.AccountClientCertificate() is { } active && removed.Contains(active))
        {
            HttpContext.Session.ClearClientCertificate();
        }
    }

    /// <summary>Says which certificate this browser's session signs with.</summary>
    private void MarkActive(params IEnumerable<MyCertificateSet?> sets)
    {
        var active = HttpContext.Session.AccountClientCertificate();

        foreach (var certificate in sets.OfType<MyCertificateSet>().SelectMany(set => set.Certificates))
        {
            certificate.Active = certificate.Id == active;
        }
    }

    private ActionResult Refused(AccountCertificateException refusal)
    {
        object answer = refusal.Mechanics == null
            ? refusal.Message
            : new MyCertificateRefusal { Message = refusal.Message, Mechanics = refusal.Mechanics };

        return refusal.Invalid ? BadRequest(answer) : Conflict(answer);
    }

    /// <summary>Returns the refusal, or null with the service and the person filled in.</summary>
    private ActionResult? Who(out CertificateSetService sets, out CertificateOwner owner)
    {
        sets = HttpContext.RequestServices.GetService<CertificateSetService>()!;
        var issuer = User.FindFirst("iss")?.Value ?? string.Empty;
        var subject = User.FindFirst("sub")?.Value ?? string.Empty;
        var email = User.FindFirst("email")?.Value;
        owner = new CertificateOwner(issuer, subject, string.IsNullOrWhiteSpace(email) ? subject : email);

        if (sets == null)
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
