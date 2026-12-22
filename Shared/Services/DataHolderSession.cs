#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using Duende.IdentityModel.Client;
using Udap.Model.Registration;

namespace UdapEd.Shared.Services;

/// <summary>
/// Ending the user's login session at the data holder's authorization server with OpenID Connect RP-Initiated
/// Logout: the browser goes to the server's end session endpoint with the identity token as a hint, and the
/// server sends it back to an address the client registered.
/// </summary>
public static class DataHolderSession
{
    /// <summary>Client metadata from OpenID Connect RP-Initiated Logout 1.0, section 3.1.</summary>
    public const string PostLogoutRedirectUris = "post_logout_redirect_uris";

    /// <summary>
    /// Names where the server may send the browser after a sign-out: the same addresses as redirect_uris, since
    /// the page that receives the authorization code is the page that asks for the sign-out.
    /// </summary>
    public static void AddPostLogoutRedirectUris(
        UdapDynamicClientRegistrationDocument document,
        IEnumerable<string>? redirectUris)
    {
        var uris = redirectUris?.Where(uri => !string.IsNullOrWhiteSpace(uri)).ToList();

        if (uris is { Count: > 0 })
        {
            document[PostLogoutRedirectUris] = uris;
        }
    }

    /// <summary>
    /// The <c>iss</c> of an identity token, read without validating the token: it only says which server to ask.
    /// </summary>
    public static string? ReadIssuer(string? identityToken)
    {
        if (string.IsNullOrWhiteSpace(identityToken))
        {
            return null;
        }

        try
        {
            var issuer = new JwtSecurityToken(identityToken).Issuer;

            return string.IsNullOrWhiteSpace(issuer) ? null : issuer;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public static bool IsWebAddress(string? address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);

    /// <summary>The page's address without query or fragment: what the client registered as a redirect URI.</summary>
    public static string ReturnAddress(string pageAddress)
    {
        var end = pageAddress.IndexOfAny(['?', '#']);

        return end < 0 ? pageAddress : pageAddress[..end];
    }

    /// <summary>
    /// The address to send the browser to. No <c>state</c> is sent: the pages read query parameters on return as
    /// an authorization response.
    /// </summary>
    public static string BuildUrl(string endSessionEndpoint, string identityToken, string postLogoutRedirectUri) =>
        new Duende.IdentityModel.Client.RequestUrl(endSessionEndpoint).CreateEndSessionUrl(
            idTokenHint: identityToken,
            postLogoutRedirectUri: postLogoutRedirectUri);
}
