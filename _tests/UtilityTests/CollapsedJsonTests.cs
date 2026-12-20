#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Shared.Components;

namespace UtilityTests;

public class CollapsedJsonTests
{
    [Fact]
    public void LongValues_AreSetApart_AndTheTextIsUnchanged()
    {
        var token = new string('a', 300);
        var json = $"{{\n  \"access_token\": \"{token}\",\n  \"expires_in\": 3600,\n  \"token_type\": \"Bearer\",\n  \"id_token\": \"{token}\"\n}}";

        var parts = CollapsedJson.Split(json);

        parts.Count(p => p.Value != null).ShouldBe(2);
        parts.First(p => p.Value != null).Text.ShouldBe("\"access_token\": \"");
        parts.First(p => p.Value != null).Tail.ShouldBe("\",");
        string.Concat(parts.Select(p => p.Text + p.Value + p.Tail)).ShouldBe(json);
    }

    [Fact]
    public void ShortValues_AreLeftAlone()
    {
        var parts = CollapsedJson.Split("{\"token_type\":\"Bearer\",\"scope\":\"openid\"}");

        parts.ShouldHaveSingleItem().Value.ShouldBeNull();
    }
}
