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
using Microsoft.Extensions.Options;
using UdapEd.Server.Accounts;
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

    /// <summary>To the provider's page for creating an account. The new account then signs in here as usual.</summary>
    [HttpGet("account/sign-up")]
    public IActionResult SignUp()
    {
        if (!_options.Enabled)
        {
            return NotFound();
        }

        return Redirect(_options.Authority!.TrimEnd('/') + "/" + _options.SignUpPath.TrimStart('/'));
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

    [HttpGet("account/sign-out")]
    public IActionResult SignOutOfUdapEd()
    {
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
