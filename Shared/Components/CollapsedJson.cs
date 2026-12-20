#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Rendering;

namespace UdapEd.Shared.Components;

/// <summary>
/// JSON text, such as a token response, with each long string value (an access token, an ID token) shortened
/// until clicked, the same way <see cref="CollapsedParameter"/> shortens a long form value. The member names
/// stay in view. Meant to sit inside a &lt;pre&gt;.
/// </summary>
public partial class CollapsedJson : ComponentBase
{
    [GeneratedRegex("(\"[^\"\\\\]+\"\\s*:\\s*\")([^\"\\\\]{81,})(\"[^\r\n]*)")]
    private static partial Regex LongValue();

    [Parameter, EditorRequired] public string? Text { get; set; }

    /// <summary>
    /// The text cut into plain stretches (Value null) and long values: Text is the name that leads up to the value,
    /// Tail the rest of its line. The tail is drawn with the value, because a browser breaks the line after it.
    /// </summary>
    public static IReadOnlyList<(string Text, string? Value, string Tail)> Split(string? text)
    {
        var parts = new List<(string, string?, string)>();
        var from = 0;
        text ??= string.Empty;

        foreach (Match match in LongValue().Matches(text))
        {
            parts.Add((text[from..match.Index], null, string.Empty));
            parts.Add((match.Groups[1].Value, match.Groups[2].Value, match.Groups[3].Value));
            from = match.Index + match.Length;
        }

        parts.Add((text[from..], null, string.Empty));

        return parts;
    }

    protected override void BuildRenderTree(RenderTreeBuilder builder)
    {
        foreach (var (text, value, tail) in Split(Text))
        {
            if (value == null)
            {
                builder.AddContent(0, text);
                continue;
            }

            builder.OpenElement(1, "details");
            builder.AddAttribute(2, "class", "x5c-collapsible");
            builder.OpenElement(3, "summary");
            builder.AddAttribute(4, "title", "Show the whole value");
            builder.AddContent(5, text);
            builder.OpenElement(6, "span");
            builder.AddAttribute(7, "class", "x5c-short");
            builder.AddContent(8, $"{value[..20]}...{value[^10..]}");
            builder.CloseElement();
            builder.OpenElement(9, "span");
            builder.AddAttribute(10, "class", "x5c-full");
            builder.AddContent(11, value);
            builder.CloseElement();
            builder.AddContent(12, tail);
            builder.CloseElement();
            builder.CloseElement();
        }
    }
}
