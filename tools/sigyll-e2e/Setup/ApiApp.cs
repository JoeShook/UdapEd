#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services.ApiAccess;

namespace SigyllE2E.Setup;

/// <summary>
/// Registers an app of the portal's certificate API: what its owner and then the portal's staff do on its pages,
/// done with the portal's own services over the database of the running portal. The app proves itself with its
/// key; there is no secret.
/// </summary>
internal static class ApiApp
{
    /// <returns>The client id the portal gave the app.</returns>
    public static async Task<string> RegisterAsync(LabSettings settings, LabDescription lab, string publicKey)
    {
        // The portal reads its settings while it registers its services, so they go in as its process got them.
        foreach (var (name, value) in settings.PortalEnvironment)
        {
            Environment.SetEnvironmentVariable(name, value);
        }

        await using var portal = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(host => host.UseContentRoot(Path.Combine(settings.SigyllRepo, "Sigyll.Portal")));
        await using var scope = portal.Services.CreateAsyncScope();

        // An account may register ten apps, so every app gets an owner of its own.
        var email = $"udaped-{Guid.NewGuid():N}@example.test";
        var owner = new PortalUser { UserName = email, Email = email, EmailConfirmed = true };
        var created = await scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>().CreateAsync(owner);

        if (!created.Succeeded)
        {
            throw new InvalidOperationException(string.Join(" ", created.Errors.Select(error => error.Description)));
        }

        var staff = Principal("udaped-e2e-staff", "udaped-e2e-staff", "RA");
        var apps = scope.ServiceProvider.GetRequiredService<ApiClientService>();
        var app = await apps.RegisterAsync(Principal(owner.Id, email), "UdapEd E2E", publicKey);
        await apps.ApproveAsync(staff, app.Id);
        await apps.GrantAsync(staff, app.Id, lab.TrustDomainId, lab.ProfileId);
        await apps.GrantRecipeAsync(staff, app.Id, lab.TrustDomainId, lab.RecipeId);

        return app.ClientId;
    }

    private static ClaimsPrincipal Principal(string id, string name, params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, id), new Claim(ClaimTypes.Name, name), .. roles.Select(role => new Claim(ClaimTypes.Role, role))],
        "setup", ClaimTypes.Name, ClaimTypes.Role));
}
