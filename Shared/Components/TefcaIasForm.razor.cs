#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Shared.Services.Fhir;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Microsoft.AspNetCore.Components;
using Microsoft.JSInterop;
using MudBlazor;
using System.Text.Json;
using Udap.Tefca.Model;
using UdapEd.Shared.Model.AuthExtObjects;
using Task = System.Threading.Tasks.Task;

namespace UdapEd.Shared.Components;
public partial class TefcaIasForm : ComponentBase
{
    [Inject] private NavigationManager NavigationManager { get; set; } = null!;
    [Inject] private IJSRuntime JsRuntime { get; set; } = null!;
    [CascadingParameter] public CascadingAppState AppState { get; set; } = null!;
    [Parameter] public EventCallback OnUpdateEditor { get; set; }
    [Parameter] public AuthExtObjectOperationType OperationType { get; set; }

    private MudForm _form = null!;
    private TEFCAIASAuthorizationExtension _hl7B2BModel = new TEFCAIASAuthorizationExtension();
    private MarkupString? _jsonRelatedPerson;
    private MarkupString? _jsonPatient;
    private string? _selectedConsentPolicy;
    private string? _selectedConsentReference;
    private string? _idTokenString;
    private string? _newConsentPolicy;
    private string? _newConsentReference;
    private bool _isOneself;
    private MudMenu relatedPersonMenuRef;
    private MudMenu patientMenuRef;

    private JsonSerializerOptions _jsonSerializerOptions = new JsonSerializerOptions
    {
        WriteIndented = true
    };

    protected override void OnInitialized()
    {
        var authExtObj =
            AppState.AuthorizationExtObjects.SingleOrDefault(a =>
                a.Key == TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS);

        if (authExtObj.Key != null && authExtObj.Value != null && !string.IsNullOrEmpty(authExtObj.Value.Json))
        {
            _hl7B2BModel = JsonSerializer.Deserialize<TEFCAIASAuthorizationExtension>(authExtObj.Value.Json) ??
                           new TEFCAIASAuthorizationExtension();
        }
        else
        {
            _hl7B2BModel = new TEFCAIASAuthorizationExtension();
        }

        if (_hl7B2BModel?.IdToken != null)
        {
            _idTokenString = _hl7B2BModel.IdToken.Value.ToString();
        }

        if (_hl7B2BModel?.UserInformation != null)
        {
            try
            {
                if (_hl7B2BModel.UserInformation.Value.ValueKind == JsonValueKind.String &&
                    _hl7B2BModel.UserInformation.Value.GetString() == "ONESELF")
                {
                    _isOneself = true;
                    _jsonRelatedPerson = new MarkupString("ONESELF");
                }
                else
                {
                    var person = FhirJson.Parse<RelatedPerson>(_hl7B2BModel.UserInformation.Value.ToString());
                    _isOneself = false;
                    SetRelatedPersonPresentation(person);
                }
            }
            catch (Exception e)
            {
                Console.WriteLine(e);
            }
        }

        if (_hl7B2BModel?.PatientInformation != null)
        {
            try
            {
                var patient = FhirJson.Parse<Patient>(_hl7B2BModel?.PatientInformation.ToString());
                SetPatientPresentation(patient);
            }
            catch (Exception e)
            {
                Console.WriteLine(e);
            }
        }
    }

    private Task CreateOneselfRelatedPerson()
    {
        _isOneself = true;
        _hl7B2BModel.UserInformation = JsonDocument.Parse("\"ONESELF\"").RootElement;
        _jsonRelatedPerson = new MarkupString("ONESELF");
        return Task.CompletedTask;
    }

    protected override Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
        {
            return _form.ValidateAsync();
        }

        return Task.CompletedTask;
    }
    
    public void Update()
    {
        var authExtObj = AppState.AuthorizationExtObjects.SingleOrDefault(a => a.Key == TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS);

        if (authExtObj.Key != null && authExtObj.Value != null && !string.IsNullOrEmpty(authExtObj.Value.Json))
        {
            _hl7B2BModel = JsonSerializer.Deserialize<TEFCAIASAuthorizationExtension>(authExtObj.Value.Json) ??
                          new TEFCAIASAuthorizationExtension();
        }
    }

    private void AddConsentPolicy()
    {
        if (!string.IsNullOrWhiteSpace(_newConsentPolicy) && _hl7B2BModel.ConsentPolicy != null && !_hl7B2BModel.ConsentPolicy.Contains(_newConsentPolicy))
        {
            _hl7B2BModel.ConsentPolicy.Add(_newConsentPolicy);
            _newConsentPolicy = string.Empty;
        }
    }

    private async Task RemoveConsentPolicy(string policy)
    {
        var remove = _hl7B2BModel.ConsentPolicy?.Remove(policy);
        Console.WriteLine("Removed: " + remove);
        await UpdateAppState(TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS, _hl7B2BModel, true);
        StateHasChanged();
        await Task.Delay(100);
    }

    private void AddConsentReference()
    {
        if (!string.IsNullOrWhiteSpace(_newConsentReference) &&
            _hl7B2BModel.ConsentReference != null &&
            !_hl7B2BModel.ConsentReference.Contains(_newConsentReference))
        {
            _hl7B2BModel.ConsentReference.Add(_newConsentReference);
            _newConsentReference = string.Empty;
        }
    }

    private async Task RemoveConsentReference(string reference)
    {
        _hl7B2BModel.ConsentReference?.Remove(reference);
        await UpdateAppState(TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS, _hl7B2BModel, true);
        StateHasChanged();
    }

    private async Task HandleInclude()
    {
        SyncIdToken();
        await UpdateAppState(TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS, _hl7B2BModel, true);
        await OnUpdateEditor.InvokeAsync();
    }

    private void SyncIdToken()
    {
        if (!string.IsNullOrWhiteSpace(_idTokenString))
        {
            try
            {
                _hl7B2BModel.IdToken = JsonDocument.Parse($"\"{_idTokenString}\"").RootElement;
            }
            catch
            {
                _hl7B2BModel.IdToken = null;
            }
        }
        else
        {
            _hl7B2BModel.IdToken = null;
        }
    }

    private async Task HandleRemove()
    {
        await UpdateAppState(TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS, _hl7B2BModel, false);
        await OnUpdateEditor.InvokeAsync();
    }

    private Task UpdateAppState(string key, TEFCAIASAuthorizationExtension model, bool use)
    {
        var jsonString = JsonSerializer.Serialize(model, _jsonSerializerOptions);

        if (AppState.AuthorizationExtObjects.ContainsKey(key))
        {
            AppState.AuthorizationExtObjects[key].Json = jsonString;
            if (OperationType == AuthExtObjectOperationType.Auth)
            {
                AppState.AuthorizationExtObjects[key].UseInAuth = use;
            }
            else if (OperationType == AuthExtObjectOperationType.Register)
            {
                AppState.AuthorizationExtObjects[key].UseInRegister = use;
            }
        }
        else
        {
            var newAuthExtModel = new AuthExtModel
            {
                Json = jsonString
            };

            if (OperationType == AuthExtObjectOperationType.Auth)
            {
                newAuthExtModel.UseInAuth = use;
            }
            else if (OperationType == AuthExtObjectOperationType.Register)
            {
                newAuthExtModel.UseInRegister = use;
            }

            AppState.AuthorizationExtObjects.Add(key, newAuthExtModel);
        }

        return AppState.SetPropertyAsync(this, nameof(AppState.AuthorizationExtObjects), AppState.AuthorizationExtObjects);
    }

    private async Task GoToTefcaFacilitateFhirSOP()
    {
        await JsRuntime.InvokeVoidAsync("open", "https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf#page=16", "_blank");
    }

    private string? ValidateJsonRelatedPerson(string? input)
    {
        var result = _hl7B2BModel.UserInformation == null ? "Invalid Person Resource" : null;
        return result;
    }
    

    private void SetRelatedPersonPresentation(RelatedPerson person)
    {
        _jsonRelatedPerson = new MarkupString(string.Join("<br/> ",
            person.Name.Select(hn => $"{hn.Given.First()}, {hn.Family}")));
    }

    private void UseRelatedPersonContext()
    {
        if (AppState.FhirContext.CurrentRelatedPerson != null)
        {
            var person = AppState.FhirContext.CurrentRelatedPerson;
            _isOneself = false;
            var jsonString = new FhirJsonSerializer().SerializeToString(person);
            _hl7B2BModel.UserInformation = JsonDocument.Parse(jsonString).RootElement;
            SetRelatedPersonPresentation(person);
        }
    }

    private async Task EmptyRelatedPersonContext()
    {
        var relatedPerson = new RelatedPerson()
        {
            Name =
            [
                new HumanName()
                {
                    Family = "Newman",
                    Given = new List<string>() { "Alice", "Jones" }
                }
            ]
        };

        _isOneself = false;

        var jsonString = await new FhirJsonSerializer().SerializeToStringAsync(relatedPerson);
        _hl7B2BModel.UserInformation = JsonDocument.Parse(jsonString).RootElement;
        SetRelatedPersonPresentation(relatedPerson);
    }

    private void SearchForRelatedPerson()
    {
        NavigationManager.NavigateTo("/patientSearch");
    }

    private void ClearRelatedPersonContext()
    {
        AppState.FhirContext.CurrentRelatedPerson = null;
        _jsonRelatedPerson = null;
    }



    private void SetPatientPresentation(Patient patient)
    {
        _jsonPatient = new MarkupString(string.Join("<br/> ",
            patient.Name.Select(hn => $"{hn.Given.First()}, {hn.Family}")));
    }

    private void UsePatientContext()
    {
        if (AppState.FhirContext.CurrentPatient != null)
        {
            var jsonString = new FhirJsonSerializer().SerializeToString(AppState.FhirContext.CurrentPatient);
            _hl7B2BModel.PatientInformation = JsonDocument.Parse(jsonString).RootElement;
            SetPatientPresentation(AppState.FhirContext.CurrentPatient);
        }
    }

    private async Task EmptyPatientContext()
    {
        var person = new Patient()
        {
            Name =
            [
                new HumanName()
                {
                    Family = "Newman",
                    Given = new List<string>() { "Alice", "Jones" }
                }
            ]
        };

        var jsonString = await new FhirJsonSerializer().SerializeToStringAsync(person);
        _hl7B2BModel.PatientInformation = JsonDocument.Parse(jsonString).RootElement;
        SetPatientPresentation(person);
    }

    private void SearchForPatient()
    {
        NavigationManager.NavigateTo("/patientSearch");
    }

    private void ClearPatientContext()
    {
        AppState.FhirContext.CurrentPatient = null;
        _jsonRelatedPerson = null;
    }

    private async Task OpenRelatedPersonMenu(EventArgs e)
    {
        await relatedPersonMenuRef.ToggleMenuAsync(e);
    }

    private async Task OpenPatientMenu(EventArgs e)
    {
        await patientMenuRef.ToggleMenuAsync(e);
    }
}
