#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace UdapEd.E2E;

/// <summary>
/// The emails the accounts server sends, where a test can read them. One implementation per place the mail can
/// be read from; <see cref="E2ESettings.AccountMailbox"/> picks the one the environment offers.
/// </summary>
public interface IAccountMailbox
{
    /// <summary>
    /// The link whose address contains <paramref name="pageName"/> (for example <c>ConfirmEmail</c>) in the newest
    /// email to <paramref name="email"/>, waiting until that person has more than <paramref name="alreadyRead"/> emails.
    /// </summary>
    Task<string> LinkAsync(string email, string pageName, int alreadyRead);
}

/// <summary>Mailpit, the inbox a local accounts server sends to. Nothing it holds ever left the machine.</summary>
public sealed class MailpitMailbox(string inboxUrl) : IAccountMailbox
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(500);

    public async Task<string> LinkAsync(string email, string pageName, int alreadyRead)
    {
        var search = $"{inboxUrl}/api/v1/search?query={Uri.EscapeDataString("to:" + email)}";
        var link = new Regex(@"https?://\S*" + Regex.Escape(pageName) + @"\S*");
        var deadline = DateTime.UtcNow + Patience;

        while (DateTime.UtcNow < deadline)
        {
            // Newest first.
            var messages = (await Http.GetFromJsonAsync<JsonElement>(search)).GetProperty("messages");

            if (messages.GetArrayLength() > alreadyRead)
            {
                var message = await Http.GetFromJsonAsync<JsonElement>($"{inboxUrl}/api/v1/message/{messages[0].GetProperty("ID").GetString()}");

                if (link.Match(message.GetProperty("Text").GetString() ?? "") is { Success: true } found)
                {
                    return found.Value.TrimEnd('.', ')', '>');
                }
            }

            await Task.Delay(Pause);
        }

        throw new TimeoutException($"No email with a {pageName} link arrived for {email} at {inboxUrl} within {Patience.TotalSeconds:0} seconds.");
    }
}
