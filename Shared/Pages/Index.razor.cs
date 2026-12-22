#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace UdapEd.Shared.Pages;

public partial class Index
{
    private ErrorBoundary? ErrorBoundary { get; set; }
    private string _fhirLabsCommunityList = string.Empty;

    protected override async Task OnInitializedAsync()
    {
        await GetCommunities();
    }

    protected override void OnParametersSet()
    {
        ErrorBoundary?.Recover();
    }

    private async Task GetCommunities()
    {
        var html = await DiscoveryService.GetFhirLabsCommunityList();
        _fhirLabsCommunityList = System.Text.RegularExpressions.Regex.Replace(html, @"<style[\s\S]*?</style>", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }
}
