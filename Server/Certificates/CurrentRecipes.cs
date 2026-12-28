#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using UdapEd.Server.Sigyll;

namespace UdapEd.Server.Certificates;

/// <summary>
/// The recipes as Sigyll has them, read at most once in <see cref="KeptFor"/>: a list of certificates is shown
/// far more often than a recipe is edited. They say whether a certificate's recipe changed since it was made,
/// so whoever makes a certificate from a recipe calls <see cref="Forget"/>: the recipes read before it may be
/// older than the one it was made from.
/// </summary>
public sealed class CurrentRecipes(ISigyllRecipes sigyll, ILogger<CurrentRecipes> logger, TimeProvider? clock = null)
{
    /// <summary>How long one read is kept.</summary>
    public static readonly TimeSpan KeptFor = TimeSpan.FromMinutes(2);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    // Replaced whole, so a reader sees one read or the next and never half of each.
    private Read? _kept;

    private sealed record Read(DateTimeOffset At, IReadOnlyList<SigyllRecipe> Recipes);

    /// <summary>The recipes, from the last read when that is recent enough. Null when Sigyll cannot be asked.</summary>
    public async Task<IReadOnlyList<SigyllRecipe>?> GetAsync(CancellationToken token = default)
    {
        var now = _clock.GetUtcNow();

        if (_kept is { } kept && now - kept.At < KeptFor)
        {
            return kept.Recipes;
        }

        try
        {
            var recipes = await sigyll.GetRecipesAsync(token);
            _kept = new Read(now, recipes);

            return recipes;
        }
        catch (SigyllException ex)
        {
            logger.LogInformation("Whether a recipe changed was not checked, as Sigyll could not be asked: {Reason}", ex.Message);

            return null;
        }
    }

    /// <summary>Drops what was read, so the next question goes to Sigyll.</summary>
    public void Forget() => _kept = null;
}
