#region (c) 2024 Joseph Shook. All rights reserved.

// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */

#endregion

using Udap.Client.Messages;
using UdapEd.Shared.Model;

namespace UdapEd.Shared.Services;

public interface IAccessService
{
    Task<AccessCodeRequestResult?> Get(string authorizeQuery, AuthorizeHttpMethod method = AuthorizeHttpMethod.Get);

    Task<UdapAuthorizationCodeTokenRequestModel?> BuildRequestAccessTokenForAuthCode(
        AuthorizationCodeTokenRequestModel tokenRequestModel,
        string signingAlgorithm);

    Task<UdapClientCredentialsTokenRequestModel?> BuildRequestAccessTokenForClientCredentials(
        ClientCredentialsTokenRequestModel tokenRequestModel,
        string signingAlgorithm);

    Task<TokenResponseModel?> RequestAccessTokenForClientCredentials(UdapClientCredentialsTokenRequestModel request);
    Task<TokenResponseModel?> RequestAccessTokenForAuthorizationCode(UdapAuthorizationCodeTokenRequestModel request);
    Task<bool> DeleteAccessToken();

    /// <summary>
    /// Builds a Pushed Authorization Request (RFC 9126): the authorization request parameters plus a signed
    /// client assertion carrying the Authorization Extension Objects.
    /// </summary>
    Task<PushedAuthorizationRequestModel?> BuildPushedAuthorizationRequest(
        PushedAuthorizationBuildModel model,
        string signingAlgorithm);

    /// <summary>
    /// Validates the UDAP metadata at <paramref name="metadataUrl"/>, then posts the request to the PAR endpoint
    /// that metadata signed and returns the server's answer.
    /// </summary>
    Task<PushedAuthorizationResult?> PushAuthorizationRequest(
        PushedAuthorizationRequestModel request,
        string? metadataUrl,
        string? community);
}