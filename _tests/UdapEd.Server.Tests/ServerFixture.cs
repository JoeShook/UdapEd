#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace UdapEd.Server.Tests;

/// <summary>
/// UdapEd's server, started in memory. A request is signed in by naming a person in the header
/// <see cref="TestSignIn.Header"/> (<c>subject</c> or <c>subject;role</c>); without the header it is a visitor.
/// </summary>
public static class ServerFactory
{
    public static WebApplicationFactory<Program> Create(string? connectionString = null, bool accounts = false) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");

            // Development would allow loopback and private addresses. The tests run as the public deployment
            // does, with the outbound address guard on; a test that needs a server on this machine says so.
            builder.UseSetting("Outbound:AllowPrivateAddresses", "false");

            if (connectionString != null)
            {
                builder.UseSetting("ConnectionStrings:UdapEd", connectionString);
            }

            if (accounts)
            {
                builder.UseSetting("Accounts:Authority", "https://accounts.example");
                builder.UseSetting("Accounts:ClientId", "udaped-test");
            }

            builder.ConfigureServices(services =>
            {
                services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, TestSignIn>(TestSignIn.Scheme, _ => { });
                services.PostConfigure<AuthenticationOptions>(options => options.DefaultAuthenticateScheme = TestSignIn.Scheme);

                if (connectionString == null)
                {
                    // Without a database the server keeps its data protection keys in /var/keys, which a test
                    // machine may not let it write to. Keys that live only in memory are enough here.
                    services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
                }
            });
        });

    public static HttpClient Visitor(this WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, BaseAddress = new Uri("https://localhost") });

    public static HttpClient SignedIn(this WebApplicationFactory<Program> factory, string subject, string? role = null)
    {
        var client = factory.Visitor();
        client.DefaultRequestHeaders.Add(TestSignIn.Header, role == null ? subject : $"{subject};{role}");
        return client;
    }
}

public sealed class TestSignIn(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string Scheme = "test";
    public const string Header = "X-Test-Person";
    public const string Issuer = "https://accounts.example/";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(Header, out var value) || string.IsNullOrEmpty(value))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var parts = value.ToString().Split(';');
        var claims = new List<Claim> { new("iss", Issuer), new("sub", parts[0]), new("name", "Test Person"), new("email", $"{parts[0]}@example.org") };

        if (parts.Length > 1)
        {
            claims.Add(new Claim("role", parts[1]));
        }

        var identity = new ClaimsIdentity(claims, Scheme, "name", "role");

        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme)));
    }
}
