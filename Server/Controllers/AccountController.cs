#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using UdapEd.Server.Accounts;
using UdapEd.Server.Certificates;
using UdapEd.Server.Data;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Controllers;

/// <summary>Signing in to UdapEd itself, signing out, and who is signed in.</summary>
public class AccountController(IOptions<AccountOptions> options) : Controller
{
    private readonly AccountOptions _options = options.Value;

    /// <summary>Anyone may ask. A visitor gets "not signed in".</summary>
    [HttpGet("api/account")]
    [ResponseCache(NoStore = true)]
    public AccountInfo Get()
    {
        var signedIn = User.Identity?.IsAuthenticated == true;

        return new AccountInfo
        {
            SignInAvailable = _options.Enabled,
            SignedIn = signedIn,
            Name = signedIn ? User.FindFirst("name")?.Value : null,
            Email = signedIn ? User.FindFirst("email")?.Value : null,
            IsAdmin = signedIn && User.IsInRole(_options.AdminRole),
            ProfileOnServer = signedIn && HttpContext.RequestServices.GetService<ProfileStore>() != null
        };
    }

    [HttpGet("account/sign-in")]
    public IActionResult SignIn(string? returnUrl = null)
    {
        if (!_options.Enabled)
        {
            return NotFound();
        }

        return Challenge(new AuthenticationProperties { RedirectUri = LocalOrHome(returnUrl) }, AccountSetup.ProviderScheme);
    }

    /// <summary>
    /// To the provider's page for creating an account. It is told which app this is and where to send the
    /// person once the new account is confirmed: this UdapEd's own sign-in address, which then brings them
    /// back to <paramref name="returnUrl"/> signed in. The provider accepts only an address of this app's.
    /// </summary>
    [HttpGet("account/sign-up")]
    public IActionResult SignUp(string? returnUrl = null)
    {
        if (!_options.Enabled)
        {
            return NotFound();
        }

        var signInHere = $"{Request.Scheme}://{Request.Host}{Request.PathBase}/account/sign-in?returnUrl={Uri.EscapeDataString(LocalOrHome(returnUrl))}";

        return Redirect(QueryHelpers.AddQueryString(
            _options.Authority!.TrimEnd('/') + "/" + _options.SignUpPath.TrimStart('/'),
            new Dictionary<string, string?> { ["client_id"] = _options.ClientId, ["return"] = signInHere }));
    }

    /// <summary>
    /// To the provider's administration pages, for an administrator of this UdapEd. The provider decides for
    /// itself who may open them; this only spares everyone else the trip.
    /// </summary>
    [HttpGet("account/administration")]
    public IActionResult ProviderAdministration()
    {
        if (!_options.Enabled || User.Identity?.IsAuthenticated != true || !User.IsInRole(_options.AdminRole))
        {
            return NotFound();
        }

        return Redirect(_options.Authority!.TrimEnd('/') + "/" + _options.AdminPath.TrimStart('/'));
    }

    /// <summary>
    /// To the provider's own page for the signed-in person: their password, passkeys and second step are kept
    /// there, not here.
    /// </summary>
    [HttpGet("account/manage")]
    public IActionResult ManageAccount()
    {
        if (!_options.Enabled || User.Identity?.IsAuthenticated != true)
        {
            return NotFound();
        }

        return Redirect(_options.Authority!.TrimEnd('/') + "/");
    }

    [HttpGet("account/sign-out")]
    public IActionResult SignOutOfUdapEd()
    {
        // A client certificate that came from the account leaves the browser session with the account. One the
        // person uploaded, or a packaged test certificate, was never the account's and stays.
        if (HttpContext.Session.AccountClientCertificate() != null)
        {
            HttpContext.Session.ClearClientCertificate();
        }

        if (!_options.Enabled || User.Identity?.IsAuthenticated != true)
        {
            return LocalRedirect("/");
        }

        // Ends the session here and at the provider, which then returns the browser to the home page.
        return SignOut(new AuthenticationProperties { RedirectUri = "/" }, AccountSetup.CookieScheme, AccountSetup.ProviderScheme);
    }

    /// <summary>Only a path on this site is accepted as the place to return to.</summary>
    private string LocalOrHome(string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl) ? returnUrl : "/";
}
