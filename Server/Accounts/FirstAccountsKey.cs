#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;
using UdapEd.Server.Admin;

namespace UdapEd.Server.Accounts;

/// <summary>
/// Makes the key UdapEd signs in to the provider with, once, when UdapEd starts and has none. Making a key
/// on the administrator's page needs a sign-in, and a provider that accepts only apps with a key gives no
/// sign-in before the key is registered; this is what breaks that circle. The key is put in use at once:
/// there is no key before it to keep working, and until the provider knows it sign-in goes on as it did.
/// Runs beside start-up, never in its way: UdapEd answers whether or not the key could be made.
/// </summary>
public sealed class FirstAccountsKey(ApiClientKeyService keys, ILogger<FirstAccountsKey> logger) : BackgroundService
{
    public const string MadeBy = "UdapEd, at first start";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        const string purpose = ApiClientKeyService.Accounts;

        try
        {
            if (keys.ProblemFor(purpose) is { } problem)
            {
                logger.LogWarning("No accounts key was made at first start: {Problem}", problem);
                return;
            }

            if (await keys.AnyAsync(purpose, stoppingToken))
            {
                return;
            }

            var key = await keys.CreateAsync(purpose, MadeBy, stoppingToken);
            await keys.ConfirmAsync(purpose, key.KeyId, stoppingToken);
            logger.LogInformation("Made the accounts key {KeyId} at first start. It is published at /{Path}.", key.KeyId, AccountSetup.KeysPath);
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            // Another instance started at the same moment and made the key.
        }
        catch (Exception exception) when (
            exception is NpgsqlException or InvalidOperationException or HttpRequestException or IOException
            || (exception is OperationCanceledException && !stoppingToken.IsCancellationRequested))
        {
            // The message names what the database or the vault answered, never the key.
            logger.LogWarning("No accounts key could be made at first start: {Reason}", exception.Message);
        }
    }
}
