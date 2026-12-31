#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Serialization;

namespace UdapEd.Shared.Model;
public class TokenResponseModel
{
    public bool IsError { get; set; }

    public string? Error { get; set; }

    public string? ErrorDescription { get; set; }

    public string? AccessToken { get; set; }

    public string? IdentityToken { get; set; }

    public string? RefreshToken { get; set; }

    public DateTime ExpiresAt { get; set; }

    public string? Scope { get; set; }

    public string? TokenType { get; set; }

    public string? Raw { get; set; }

    public string? Headers { get; set; }

    /// <summary>
    /// SMART launch context: the patient the authorization server chose for this access token, read from the
    /// token response's <c>patient</c> parameter. The app never chooses it.
    /// See https://hl7.org/fhir/smart-app-launch/scopes-and-launch-context.html
    /// </summary>
    [JsonIgnore]
    public string? Patient => _patientOf == Raw ? _patient : ReadPatient();

    private string? _patientOf;
    private string? _patient;

    private string? ReadPatient()
    {
        _patientOf = Raw;
        _patient = null;

        if (Raw == null || !Raw.Contains("\"patient\"", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            using var response = JsonDocument.Parse(Raw);

            if (response.RootElement.ValueKind == JsonValueKind.Object &&
                response.RootElement.TryGetProperty("patient", out var patient) &&
                patient.ValueKind == JsonValueKind.String)
            {
                _patient = patient.GetString();
            }
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            // Raw holds whatever the server answered; an answer that is not JSON names no patient.
        }

        return _patient;
    }
}
