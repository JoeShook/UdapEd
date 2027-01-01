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
using UdapEd.Shared;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>
/// The signed-in person's own client certificates. It answers 404 when this UdapEd keeps none (no database)
/// and 401 to a visitor. A certificate id that belongs to someone else answers 404, as one that does not exist.
/// Nothing here returns a private key.
/// </summary>
[ApiController]
[Route("api/my-certificates")]
[ResponseCache(NoStore = true)]
public class MyCertificatesController(ILogger<MyCertificatesController> logger) : ControllerBase
{
    /// <summary>Scheme and host the person's browser reached this UdapEd at.</summary>
    private string Origin => $"{Request.Scheme}://{Request.Host}";

    /// <summary>How the certificates page is laid out here: which cards there are for a signed-in person.</summary>
    [HttpGet("cards")]
    public ActionResult<CertificateCards> Cards() =>
        Who(out var certificates, out _) is { } refusal ? refusal : certificates.Cards;

    /// <summary>The kinds of certificate that can be asked for, or one sentence about why none can.</summary>
    [HttpGet("profiles")]
    public async Task<ActionResult<MyCertificateOffer>> Profiles(CancellationToken token)
    {
        if (Who(out var certificates, out _) is { } refusal)
        {
            return refusal;
        }

        return await certificates.OfferAsync(Origin, token);
    }

    [HttpGet]
    public async Task<ActionResult<List<MyCertificate>>> List(CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        var mine = await certificates.ListAsync(owner, token);
        var active = HttpContext.Session.AccountClientCertificate();

        foreach (var certificate in mine)
        {
            certificate.Active = certificate.Id == active;
        }

        return mine;
    }

    [HttpPost]
    [NotesActivity(ActivityKinds.Certificate, "order")]
    public async Task<ActionResult<MyCertificate>> Order([FromBody] MyCertificateRequest request, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            return await certificates.OrderAsync(owner, request, Origin, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>The certificate read apart, with the authorities above it. To anyone but its owner it is not there.</summary>
    [HttpGet("{id:guid}/details")]
    public async Task<ActionResult<CertificateDetails>> Details(Guid id, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        return await certificates.DetailsAsync(owner, id, token) is { } details ? details : NotFound();
    }

    /// <summary>Makes the certificate the client certificate this browser session signs with.</summary>
    [HttpPost("{id:guid}/use")]
    public async Task<ActionResult<CertificateStatusViewModel>> Use(Guid id, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        CertificateWithKey? withKey;

        try
        {
            withKey = await certificates.WithKeyAsync(owner, id, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }

        if (withKey == null)
        {
            return NotFound();
        }

        // The same way in as a certificate file the person uploads.
        var status = HttpContext.Session.ActivateClientCertificate(withKey.Pkcs12, logger, withKey.Password);

        if (status.CertLoaded == CertLoadedEnum.InvalidPassword)
        {
            return Conflict("The certificate could not be loaded.");
        }

        // It is the person's own, so it leaves the session when they do.
        HttpContext.Session.MarkClientCertificateFromAccount(id, owner.Issuer, owner.Subject);

        return status;
    }

    /// <summary>
    /// The certificate with its private key and issuers, as a PKCS #12 file under the password in the request.
    /// The password comes in the body and the key leaves only as the file: neither is logged or kept, and the
    /// answer is not to be stored by anything on the way (the controller's no-store).
    /// </summary>
    [HttpPost("{id:guid}/download")]
    [NotesActivity(ActivityKinds.Certificate, "download")]
    public async Task<IActionResult> Download(Guid id, [FromBody] MyCertificateDownload? request, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            return await certificates.DownloadAsync(owner, id, request?.Password, token) is { } file
                ? File(file.Content, file.ContentType, file.FileName)
                : NotFound();
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    [HttpPost("{id:guid}/revoke")]
    [NotesActivity(ActivityKinds.Certificate, "revoke")]
    public async Task<ActionResult<MyCertificate>> Revoke(Guid id, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        MyCertificate? revoked;

        try
        {
            revoked = await certificates.RevokeAsync(owner, id, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }

        // A session that signs with it goes on doing so: a revoked certificate is kept to show a server refusing it.
        return revoked == null ? NotFound() : revoked;
    }

    /// <summary>
    /// Renews the certificate: a new certificate and key in its place, under the same names. The one it replaces
    /// is revoked and its key destroyed.
    /// </summary>
    [HttpPost("{id:guid}/renew")]
    [NotesActivity(ActivityKinds.Certificate, "renew")]
    public async Task<ActionResult<MyCertificate>> Renew(Guid id, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        MyCertificate? renewed;

        try
        {
            renewed = await certificates.RenewAsync(owner, id, token);
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }

        if (renewed == null)
        {
            return NotFound();
        }

        // The session holds a copy of the certificate that was replaced, whose key is gone: it must not go on
        // signing with it. The page loads the new one.
        if (HttpContext.Session.AccountClientCertificate() == id)
        {
            HttpContext.Session.ClearClientCertificate();
        }

        return renewed;
    }

    /// <summary>
    /// Keeps the certificate file the person last uploaded in this browser session among their own, and makes
    /// it the session's client certificate as one of theirs: it then leaves the session when they do.
    /// </summary>
    [HttpPost("keep-uploaded")]
    [NotesActivity(ActivityKinds.Certificate, "upload")]
    public async Task<ActionResult<MyCertificate>> KeepUploaded([FromBody] MyCertificateKeep? request, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        if (HttpContext.Session.GetString(UdapEdConstants.UDAP_CLIENT_CERTIFICATE) is not { } uploaded)
        {
            return BadRequest("Upload a certificate file first.");
        }

        byte[] file;

        try
        {
            file = Convert.FromBase64String(uploaded);
        }
        catch (FormatException)
        {
            return BadRequest("The uploaded file could not be read.");
        }

        try
        {
            var kept = await certificates.KeepUploadedAsync(owner, file, request?.Password, token);

            // The session signs with the very file that was kept, whatever it held a moment ago.
            if (HttpContext.Session.ActivateClientCertificate(file, logger, request?.Password).CertLoaded != CertLoadedEnum.InvalidPassword)
            {
                HttpContext.Session.MarkClientCertificateFromAccount(kept.Id, owner.Issuer, owner.Subject);
                kept.Active = true;
            }

            return kept;
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>Removes a revoked or expired certificate for good, with its key. One that is still good is refused.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken token)
    {
        if (Who(out var certificates, out var owner) is { } refusal)
        {
            return refusal;
        }

        try
        {
            if (!await certificates.DeleteAsync(owner, id, token))
            {
                return NotFound();
            }
        }
        catch (AccountCertificateException ex)
        {
            return Refused(ex);
        }

        // Its key is gone, so a session must not go on signing with the copy it holds.
        if (HttpContext.Session.AccountClientCertificate() == id)
        {
            HttpContext.Session.ClearClientCertificate();
        }

        return NoContent();
    }

    /// <summary>
    /// The sentence for the person. An order that asked how it went, and got far enough to have something to
    /// show, is answered with the sentence and that together.
    /// </summary>
    private ActionResult Refused(AccountCertificateException refusal)
    {
        object answer = refusal.Mechanics == null
            ? refusal.Message
            : new MyCertificateRefusal { Message = refusal.Message, Mechanics = refusal.Mechanics };

        return refusal.Invalid ? BadRequest(answer) : Conflict(answer);
    }

    /// <summary>Returns the refusal, or null with the service and the person filled in.</summary>
    private ActionResult? Who(out AccountCertificateService certificates, out CertificateOwner owner)
    {
        certificates = HttpContext.RequestServices.GetService<AccountCertificateService>()!;
        var issuer = User.FindFirst("iss")?.Value ?? string.Empty;
        var subject = User.FindFirst("sub")?.Value ?? string.Empty;
        var email = User.FindFirst("email")?.Value;
        owner = new CertificateOwner(issuer, subject, string.IsNullOrWhiteSpace(email) ? subject : email);

        if (certificates == null)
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
