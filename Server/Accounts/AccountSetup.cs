#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Tracking;
using UdapEd.Shared.Model;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using UdapEd.Server.Admin;
using UdapEd.Server.Data;
using UdapEd.Server.Services.Outbound;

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

    /// <summary>
    /// Only for a provider that registered this UdapEd with a secret. PKCE is always used. The accounts server
    /// takes no secrets: there UdapEd is a public client, or signs with a key an administrator makes on the
    /// page "Sign-in provider". When UdapEd has such a key the secret is not sent with it.
    /// </summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// The Secret Manager secret that holds the private half of the key UdapEd signs in to the provider
    /// with, one version per key: <c>projects/{project}/secrets/{name}</c>, or the name alone when it is in
    /// the same project as the Sigyll key's secret. Left out, it is <c>udaped-accounts-client-key</c> there.
    /// </summary>
    public string? KeySecret { get; set; }

    /// <summary>
    /// Whether UdapEd makes its accounts key itself the first time it starts with none. An administrator
    /// then copies its public half from the page "Sign-in provider" to the provider. Off, a key exists
    /// only once an administrator makes one.
    /// </summary>
    public bool MakeFirstKey { get; set; }

    /// <summary>The provider's page for creating an account, under <see cref="Authority"/>.</summary>
    public string SignUpPath { get; set; } = "Account/Register";

    /// <summary>The provider's own administration pages (accounts and apps), under <see cref="Authority"/>.</summary>
    public string AdminPath { get; set; } = "Admin";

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

            // The handler drops "iss" from the ID token by default. A person's profile and certificates are kept
            // under the provider and the person together, so the session keeps it.
            oidc.ClaimActions.Remove("iss");
            oidc.TokenValidationParameters.NameClaimType = "name";
            oidc.TokenValidationParameters.RoleClaimType = "role";

            oidc.Events.OnTokenValidated = context =>
            {
                // Only the ID token is kept, for signing out at the provider.
                var idToken = context.TokenEndpointResponse?.IdToken ?? context.ProtocolMessage.IdToken;
                context.Properties!.StoreTokens(string.IsNullOrEmpty(idToken)
                    ? []
                    : [new AuthenticationToken { Name = "id_token", Value = idToken }]);
                context.HttpContext.RecordActivity(context.Principal, ActivityKinds.SignIn, true);
                return Task.CompletedTask;
            };
        });

        // With a database there can be a key to sign with at the provider's token endpoint. Without one
        // nothing is put between the sign-in handler and the provider.
        if (UdapEdDatabase.IsConfigured(builder.Configuration))
        {
            builder.Services.AddOptions<OpenIdConnectOptions>(ProviderScheme).Configure<IServiceProvider>((oidc, services) =>
                oidc.BackchannelHttpHandler = SignedRequests(services));

            builder.Services.AddHttpClient(SignInProviderVerifier.HttpClientName).CallsOperatorChosenAddress();
            builder.Services.AddSingleton(services => new SignInProviderVerifier(
                options.Authority!, options.ClientId!, Keys(services), Provider(services), services.GetRequiredService<IHttpClientFactory>()));

            if (options.MakeFirstKey)
            {
                builder.Services.AddHostedService<FirstAccountsKey>();
            }
        }

        // Behind the load balancer the request arrives as http. The provider must be given the https address.
        builder.Services.Configure<ForwardedHeadersOptions>(forwarded =>
        {
            forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedProto;
            forwarded.KnownIPNetworks.Clear();
            forwarded.KnownProxies.Clear();
        });

        return true;
    }

    /// <summary>
    /// What signs UdapEd's requests to the provider's token endpoint with the accounts key, when there is one.
    /// The keys are read each time, so a key confirmed on one instance is used by every instance at once.
    /// </summary>
    private static SignedTokenRequests SignedRequests(IServiceProvider services) => new(
        Keys(services), Provider(services), services.GetRequiredService<ILoggerFactory>().CreateLogger<SignedTokenRequests>())
    {
        InnerHandler = new HttpClientHandler()
    };

    /// <summary>The keys UdapEd may sign with at the provider: a waiting key first, then the one in use.</summary>
    private static Func<CancellationToken, Task<IReadOnlyList<ClientSigningKey>>> Keys(IServiceProvider services) =>
        async token => [.. (await services.GetRequiredService<ApiClientKeyService>().SigningKeysAsync(ApiClientKeyService.Accounts, token))
            .Select(key => new ClientSigningKey(key.KeyId, key.Pem))];

    /// <summary>The provider as its discovery document describes it, or null when that names no issuer.</summary>
    private static Func<CancellationToken, Task<ProviderEndpoints?>> Provider(IServiceProvider services) =>
        async token =>
        {
            // The same discovery document the sign-in handler reads; it is kept after the first read.
            var oidc = services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(ProviderScheme);

            if (oidc.ConfigurationManager == null)
            {
                return null;
            }

            var configuration = await oidc.ConfigurationManager.GetConfigurationAsync(token);
            var endpoints = new[] { configuration.TokenEndpoint, configuration.PushedAuthorizationRequestEndpoint };

            return string.IsNullOrEmpty(configuration.Issuer)
                ? null
                : new ProviderEndpoints(configuration.Issuer, [.. endpoints.Where(e => !string.IsNullOrEmpty(e)).Select(e => new Uri(e).AbsoluteUri)])
                {
                    TokenEndpoint = string.IsNullOrEmpty(configuration.TokenEndpoint) ? null : new Uri(configuration.TokenEndpoint).AbsoluteUri
                };
        };
}
