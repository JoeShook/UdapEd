#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text;
using Shouldly;
using UdapEd.Server.Admin;

namespace UdapEd.Server.Tests;

/// <summary>
/// The vault that keeps private keys in Secret Manager, against a stand-in that answers as Secret Manager
/// does: a secret named by the project's id comes back named by the project's number.
/// </summary>
public class SecretManagerKeyVaultTests
{
    private const string Secret = "projects/my-project/secrets/udaped-accounts-client-key";
    private const string AsStored = "projects/123456789/secrets/udaped-accounts-client-key/versions/3";

    private sealed class StandIn : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.AbsoluteUri;

            if (url.StartsWith("http://metadata.google.internal/", StringComparison.Ordinal))
            {
                return Json("""{"access_token":"t","expires_in":3000,"token_type":"Bearer"}""");
            }

            Asked.Add($"{request.Method} {url}");

            return url.EndsWith(":addVersion", StringComparison.Ordinal) ? Json($$"""{"name":"{{AsStored}}"}""")
                : url.EndsWith(":access", StringComparison.Ordinal) ? Json("{\"payload\":{\"data\":\"" + Convert.ToBase64String(Encoding.UTF8.GetBytes("the-pem")) + "\"}}")
                : Json("{}");
        }

        private static Task<HttpResponseMessage> Json(string body) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
    }

    [Fact]
    public async Task AKeyStoredUnderTheProjectsIdIsReadAndDisabledByTheReferenceThatNamesItsNumber()
    {
        var secretManager = new StandIn();
        var vault = new SecretManagerKeyVault(new HttpClient(secretManager), Secret);

        var reference = await vault.StoreAsync("the-pem");
        reference.ShouldBe(AsStored);

        (await vault.ReadAsync(reference)).ShouldBe("the-pem");
        await vault.DisableAsync(reference);
        await vault.EnableAsync(reference);
        await vault.DestroyAsync(reference);

        // Always under the secret this vault was given; only the version comes from the reference.
        secretManager.Asked.ShouldBe([
            $"POST https://secretmanager.googleapis.com/v1/{Secret}:addVersion",
            $"GET https://secretmanager.googleapis.com/v1/{Secret}/versions/3:access",
            $"POST https://secretmanager.googleapis.com/v1/{Secret}/versions/3:disable",
            $"POST https://secretmanager.googleapis.com/v1/{Secret}/versions/3:enable",
            $"POST https://secretmanager.googleapis.com/v1/{Secret}/versions/3:destroy"
        ]);
    }

    [Theory]
    [InlineData("projects/123456789/secrets/another-secret/versions/3")]
    [InlineData("projects/123456789/secrets/udaped-accounts-client-key/versions/3/../../other")]
    [InlineData("projects/123456789/secrets/udaped-accounts-client-key/versions/")]
    [InlineData("projects/123456789/secrets/udaped-accounts-client-key/versions/3:destroy")]
    [InlineData("projects/123456789/secrets/udaped-accounts-client-key")]
    [InlineData("dev-file:abc.pem")]
    public async Task AReferenceToAnythingElseIsRefusedAndNothingIsAsked(string reference)
    {
        var secretManager = new StandIn();
        var vault = new SecretManagerKeyVault(new HttpClient(secretManager), Secret);

        (await Should.ThrowAsync<InvalidOperationException>(() => vault.ReadAsync(reference))).Message.ShouldBe("The key reference does not belong to this vault.");
        await Should.ThrowAsync<InvalidOperationException>(() => vault.DisableAsync(reference));
        await Should.ThrowAsync<InvalidOperationException>(() => vault.EnableAsync(reference));
        await Should.ThrowAsync<InvalidOperationException>(() => vault.DestroyAsync(reference));
        secretManager.Asked.ShouldBeEmpty();
    }
}
