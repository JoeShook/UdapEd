#region (c) 2023 Joseph Shook. All rights reserved.

// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */

#endregion

using Udap.Model.Registration;

namespace UdapEd.Shared.Model;

public class ClientRegistrations
{
    private ClientRegistration? _clientRegistration;

    public ClientRegistration? SelectedRegistration { get; set; } 

    public Dictionary<string, ClientRegistration?> Registrations { get; set; } = new();
    
    public ClientRegistration? SetRegistration(RegistrationDocument resultModelResult, UdapDynamicClientRegistrationDocument? registrationDocument, Oauth2FlowEnum oauth2Flow, string resourceServer, string thumbprint, bool dpopEnabled = false)
    {
        if (registrationDocument is { Issuer: not null, Audience: not null })
        {
            _clientRegistration = new ClientRegistration
            {
                ClientId = resultModelResult.ClientId,
                GrantType = registrationDocument.GrantTypes?.FirstOrDefault(),
                SubjAltName = registrationDocument.Issuer,
                Thumbprint = thumbprint,
                UserFlowSelected = oauth2Flow.ToString(),
                AuthServer = registrationDocument.Audience,
                ResourceServer = resourceServer,
                RedirectUri = registrationDocument.RedirectUris,
                Scope = resultModelResult.Scope,
                RegistrationUrl = registrationDocument.Audience,
                DPoPEnabled = dpopEnabled
            };

            Registrations[resultModelResult.ClientId] = _clientRegistration;
            CleanUpRegistration(_clientRegistration);

            return _clientRegistration;
        }

        return null;
    }

    private void CleanUpRegistration(ClientRegistration registration)
    {
        var clientId = Registrations.Where(r =>
            r.Value != null &&
            r.Value.SubjAltName == registration.SubjAltName &&
            r.Value.Thumbprint == registration.Thumbprint &&
            r.Value.AuthServer == registration.AuthServer &&
            r.Value.ResourceServer == registration.ResourceServer &&
            r.Value.UserFlowSelected == registration.UserFlowSelected &&
            r.Value.ClientId != registration.ClientId)
            .Select(r => r.Key)
            .ToList();

        if (clientId.Any())
        {
            foreach (var id in clientId)
            {
                Registrations.Remove(id);
            }
        }
    }

    /// <summary>
    /// Makes a kept client the selected one: the client the app acts as.
    /// </summary>
    /// <returns>True when the selection changed; false when the client is not kept or is already selected.</returns>
    public bool Select(string clientId)
    {
        if (!Registrations.TryGetValue(clientId, out var registration) ||
            registration == null ||
            SelectedRegistration?.ClientId == clientId)
        {
            return false;
        }

        SelectedRegistration = registration;

        return true;
    }

    /// <summary>
    /// Forgets every client kept for a name at a server, after that server accepted a cancellation. The name and
    /// the server come from the statement that was sent: the server's answer need not repeat them.
    /// </summary>
    /// <returns>How many registrations were forgotten.</returns>
    public int CancelRegistration(UdapDynamicClientRegistrationDocument? cancelled)
    {
        if (cancelled is not { Issuer: not null, Audience: not null })
        {
            return 0;
        }

        var clients = Registrations
            .Where(r => r.Value != null && r.Value.SubjAltName == cancelled.Issuer && r.Value.AuthServer == cancelled.Audience)
            .Select(r => r.Key)
            .ToList();

        foreach (var client in clients)
        {
            Registrations.Remove(client);
        }

        if (SelectedRegistration != null && clients.Contains(SelectedRegistration.ClientId))
        {
            SelectedRegistration = null;
        }

        return clients.Count;
    }
}

public class ClientRegistration
{
    public string ClientId { get; set; } = string.Empty;
    public string UserFlowSelected { get; set; } = string.Empty;
    public string? GrantType { get; set; } = string.Empty;
    public string SubjAltName { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string AuthServer { get; set; } = string.Empty;
    public string ResourceServer { get; set; } = string.Empty;
    public ICollection<string>? RedirectUri { get; set; }
    public string? Scope { get; set; }
    public string? IdPBaseUrl { get; set; }
    public string? RegistrationUrl { get; set; }
    public bool DPoPEnabled { get; set; }
}