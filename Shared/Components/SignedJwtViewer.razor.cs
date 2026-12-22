#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.IdentityModel.Tokens;
using MudBlazor;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;
using UdapEd.Shared.Services;

namespace UdapEd.Shared.Components;

public partial class SignedJwtViewer : ComponentBase
{
    /// <summary>
    /// A Signed JWT
    /// </summary>
    [Parameter]
    public string? SignedSoftwareStatement { get; set; }

    [Parameter]
    public string? Title { get; set; }

    [Parameter]
    public bool HighlightScopes { get; set; }

    /// <summary>
    /// What a validation of this JWT found about its signature, when the page has one (Discovery does).
    /// </summary>
    [Parameter]
    public SignatureStatus? SignatureStatus { get; set; }

    [Inject]
    public IDiscoveryService MetadataService { get; set; } = null!;

    private string? _decodedJwt;
    private string? _previousInput;

    public string? DecodedJwt => _decodedJwt;

    /// <summary>
    /// Method invoked when the component has received parameters from its parent in
    /// the render tree, and the incoming values have been assigned to properties.
    /// </summary>
    /// <returns>A <see cref="T:System.Threading.Tasks.Task" /> representing any asynchronous operation.</returns>
    protected override async Task OnParametersSetAsync()
    {
        if (_previousInput != null && SignedSoftwareStatement != _previousInput)
        {
            _decodedJwt = string.Empty;
            StateHasChanged();
            await Task.Delay(200);
        }
        _previousInput = SignedSoftwareStatement;

        await BuildAccessTokenRequestVisualForClientCredentials(default);
        await base.OnParametersSetAsync();
    }

    public async Task BuildAccessTokenRequestVisualForClientCredentials(CancellationToken token)
    {
        await Task.Delay(1, token);
        if (SignedSoftwareStatement == null)
        {
            _decodedJwt = string.Empty;
            return;
        }

        try
        {
            var jwt = new JwtSecurityToken(SignedSoftwareStatement);
            using var jsonDocument = JsonDocument.Parse(jwt.Payload.SerializeToJson());
            var formattedStatement = JsonSerializer.Serialize(
                jsonDocument,
                new JsonSerializerOptions { WriteIndented = true }
            );

            var formattedHeader = UdapEd.Shared.JsonExtensions.FormatJson(Base64UrlEncoder.Decode(jwt.EncodedHeader));

            var sb = new StringBuilder();
            sb.AppendLine("<p class=\"text-line\">HEADER: <span>Algorithm & TOKEN TYPE</span></p>");

            sb.AppendLine(formattedHeader);
            sb.AppendLine("<p class=\"text-line\">PAYLOAD: <span>DATA</span></p>");
            if (HighlightScopes)
            {
                sb.AppendLine(formattedStatement.HighlightScope());
            }
            else
            {
                sb.AppendLine(formattedStatement);
            }

            _decodedJwt = CollapseX5cCerts(AddEpochTooltips(sb.ToString())) + SignatureSection();
        }
        catch (Exception ex)
        {
            _decodedJwt = SignedSoftwareStatement;
        }
    }

    /// <summary>
    /// The signature: algorithm and length, any problem with the length, the validation result when there is one,
    /// and the value itself, shortened until clicked.
    /// </summary>
    private string SignatureSection()
    {
        var signature = JwtSignature.Read(SignedSoftwareStatement);
        if (signature == null)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        sb.Append("<p class=\"text-line\">SIGNATURE: <span>")
            .Append(WebUtility.HtmlEncode($"{signature.Algorithm ?? "no alg"} · {signature.Summary}"))
            .AppendLine("</span></p>");

        if (SignatureStatus is { } status)
        {
            var (css, mark) = status.Check switch
            {
                SignatureCheck.Verified => ("jwt-sig-verified", "✓"),
                SignatureCheck.Failed => ("jwt-sig-failed", "✗"),
                _ => ("jwt-sig-unchecked", "–")
            };
            sb.Append($"<div class=\"jwt-sig-note {css}\" data-testid=\"jwt-signature-status\">{mark} Signature ")
                .Append(WebUtility.HtmlEncode(status.Message))
                .AppendLine("</div>");
        }

        if (signature.Warning != null)
        {
            sb.Append("<div class=\"jwt-sig-note jwt-sig-failed\" data-testid=\"jwt-signature-warning\">⚠ ")
                .Append(WebUtility.HtmlEncode(signature.Warning))
                .AppendLine("</div>");
        }

        var value = signature.Signature;
        if (value.Length > 40)
        {
            sb.Append("<details class=\"x5c-collapsible\" data-testid=\"jwt-signature\"><summary title=\"Show the whole signature\">")
                .Append($"<span class=\"x5c-short\">{value[..20]}...{value[^10..]}</span>")
                .Append($"<span class=\"x5c-full\">{value}</span>")
                .AppendLine("</summary></details>");
        }
        else
        {
            sb.Append("<span data-testid=\"jwt-signature\">").Append(WebUtility.HtmlEncode(value)).AppendLine("</span>");
        }

        return sb.ToString();
    }

    private static readonly Regex X5cArrayRegex = new(
        @"(""x5c"":\s*\[)(.*?)(\])",
        RegexOptions.Compiled | RegexOptions.Singleline);

    private static readonly Regex X5cCertRegex = new(
        @"""([A-Za-z0-9+/=]{60,})""",
        RegexOptions.Compiled);

    private static string CollapseX5cCerts(string html)
    {
        return X5cArrayRegex.Replace(html, arrayMatch =>
        {
            var prefix = arrayMatch.Groups[1].Value;
            var content = arrayMatch.Groups[2].Value;
            var suffix = arrayMatch.Groups[3].Value;

            var replaced = X5cCertRegex.Replace(content, certMatch =>
            {
                var cert = certMatch.Groups[1].Value;
                var truncated = $"{cert[..20]}...{cert[^10..]}";
                return "<details class=\"x5c-collapsible\">" +
                       "<summary>" +
                       $"<span class=\"x5c-short\">\"{truncated}\"</span>" +
                       $"<span class=\"x5c-full\">\"{cert}\"</span>" +
                       "</summary></details>";
            });

            return $"{prefix}{replaced}{suffix}";
        });
    }

    private static readonly Regex EpochClaimRegex = new(
        @"(""(nbf|iat|exp)"":\s*)(\d+)",
        RegexOptions.Compiled);

    private static string ClaimFullName(string claim) => claim switch
    {
        "nbf" => "Not Before",
        "iat" => "Issued At",
        "exp" => "Expiration Time",
        _ => claim
    };

    /// <summary>
    /// Wraps each nbf, iat and exp number in <paramref name="html"/> so that hovering shows it as a date, in UTC
    /// and local time. An exp in the past is marked expired.
    /// </summary>
    internal static string AddEpochTooltips(string html)
    {
        return EpochClaimRegex.Replace(html, match =>
        {
            var prefix = match.Groups[1].Value;
            var claimName = match.Groups[2].Value;
            var epochStr = match.Groups[3].Value;

            if (!long.TryParse(epochStr, out var epoch))
                return match.Value;

            var utc = DateTimeOffset.FromUnixTimeSeconds(epoch);
            var local = utc.ToLocalTime();
            var expired = claimName == "exp" && utc < DateTimeOffset.UtcNow;
            var cssClass = expired ? "epoch-tooltip epoch-expired" : "epoch-tooltip";

            return $"{prefix}<span class=\"{cssClass}\">{epochStr}<span class=\"epoch-tooltip-text\">{ClaimFullName(claimName)}<br/>{utc:yyyy-MM-dd HH:mm:ss} UTC<br/>{local:yyyy-MM-dd h:mm:ss tt} local</span></span>";
        });
    }
}
