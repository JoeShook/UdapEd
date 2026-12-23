#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.HttpOverrides;

namespace UdapEd.Server.Accounts;

/// <summary>
/// Settings for signing people in to UdapEd itself, section <c>Accounts</c>. Without <see cref="Authority"/> and
/// <see cref="ClientId"/> there is no sign-in and UdapEd is used anonymously, as it always has been.
/// </summary>
public class AccountOptions
{
    public const string Section = "Accounts";

    /// <summary>The OpenID Connect provider's address, for example https://accounts.securedcontrols.net.</summary>
    public string? Authority { get; set; }

    /// <summary>This UdapEd's client id at the provider.</summary>
    public string? ClientId { get; set; }

    /// <summary>Only when the provider registered this UdapEd with a secret. PKCE is always used.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>The role, as the provider names it, that makes an account an administrator of this UdapEd.</summary>
    public string AdminRole { get; set; } = "admin";

    public bool Enabled => !string.IsNullOrWhiteSpace(Authority) && !string.IsNullOrWhiteSpace(ClientId);
}

public static class AccountSetup
{
    public const string CookieScheme = "udaped-account";
    public const string ProviderScheme = "udaped-oidc";

    /// <summary>
    /// Registers the account cookie always, so the pipeline is the same everywhere, and the OpenID Connect
    /// sign-in only when it is configured. Returns whether sign-in is available.
    /// </summary>
    public static bool AddUdapEdAccounts(this WebApplicationBuilder builder)
    {
        var section = builder.Configuration.GetSection(AccountOptions.Section);
        var options = section.Get<AccountOptions>() ?? new AccountOptions();
        builder.Services.Configure<AccountOptions>(section);

        var authentication = builder.Services
            .AddAuthentication(CookieScheme)
            .AddCookie(CookieScheme, cookie =>
            {
                cookie.Cookie.Name = ".UdapEd.Account";
                cookie.Cookie.HttpOnly = true;
                cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                // Lax: the cookie comes back on the return from the provider, and is not sent with another
                // site's POST, PUT or DELETE.
                cookie.Cookie.SameSite = SameSiteMode.Lax;
                cookie.ExpireTimeSpan = TimeSpan.FromHours(8);
                cookie.SlidingExpiration = true;
            });

        builder.Services.AddAuthorization();

        if (!options.Enabled)
        {
            return false;
        }

        authentication.AddOpenIdConnect(ProviderScheme, oidc =>
        {
            oidc.SignInScheme = CookieScheme;
            oidc.Authority = options.Authority;
            oidc.ClientId = options.ClientId;
            oidc.ClientSecret = string.IsNullOrWhiteSpace(options.ClientSecret) ? null : options.ClientSecret;
            oidc.ResponseType = "code";
            oidc.UsePkce = true;
            oidc.CallbackPath = "/signin-oidc";
            oidc.SignedOutCallbackPath = "/signout-callback-oidc";

            oidc.Scope.Clear();
            oidc.Scope.Add("openid");
            oidc.Scope.Add("profile");
            oidc.Scope.Add("email");
            oidc.Scope.Add("roles");

            // The ID token says who signed in; nothing more is fetched and no access token is kept.
            oidc.GetClaimsFromUserInfoEndpoint = false;
            oidc.MapInboundClaims = false;
            oidc.TokenValidationParameters.NameClaimType = "name";
            oidc.TokenValidationParameters.RoleClaimType = "role";

            oidc.Events.OnTokenValidated = context =>
            {
                // Only the ID token is kept, for signing out at the provider.
                var idToken = context.TokenEndpointResponse?.IdToken ?? context.ProtocolMessage.IdToken;
                context.Properties!.StoreTokens(string.IsNullOrEmpty(idToken)
                    ? []
                    : [new AuthenticationToken { Name = "id_token", Value = idToken }]);
                return Task.CompletedTask;
            };
        });

        // Behind the load balancer the request arrives as http. The provider must be given the https address.
        builder.Services.Configure<ForwardedHeadersOptions>(forwarded =>
        {
            forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedProto;
            forwarded.KnownIPNetworks.Clear();
            forwarded.KnownProxies.Clear();
        });

        return true;
    }
}
