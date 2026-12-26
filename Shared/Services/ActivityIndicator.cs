#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;

namespace UdapEd.Shared.Services;

/// <summary>
/// What the app is waiting for, so that one place on the screen can say so: calls to the server that have not
/// answered yet, and a page of another server that has been asked for and has not arrived.
/// </summary>
/// <remarks>
/// A server that has been idle can take many seconds to answer its first request. Without a sign that the click
/// was taken, a person clicks again or gives up.
/// </remarks>
public sealed class ActivityIndicator
{
    /// <summary>
    /// How long the notice of leaving stays. The page is normally replaced long before; this ends the notice when
    /// the other server never answers, or when the browser brings this page back as it was left.
    /// </summary>
    private static readonly TimeSpan LeavingShown = TimeSpan.FromSeconds(60);

    private int _calls;
    private CancellationTokenSource? _leaving;

    /// <summary>Raised when <see cref="Busy"/> or <see cref="Message"/> changes. It may be raised on any thread.</summary>
    public event Action? Changed;

    public bool Busy => Volatile.Read(ref _calls) > 0 || Message != null;

    /// <summary>What is being waited for, in words, when there is more to say than "working".</summary>
    public string? Message { get; private set; }

    /// <summary>A call has started. Dispose what is returned when it has answered or failed.</summary>
    public IDisposable Begin()
    {
        if (Interlocked.Increment(ref _calls) == 1)
        {
            Changed?.Invoke();
        }

        return new Call(this);
    }

    /// <summary>The browser has been sent to another page and this one stays until that page answers.</summary>
    public void Leaving(string message)
    {
        _leaving?.Cancel();
        var leaving = _leaving = new CancellationTokenSource();
        Message = message;
        Changed?.Invoke();
        _ = EndLeavingAsync(leaving.Token);
    }

    private async Task EndLeavingAsync(CancellationToken token)
    {
        try
        {
            await Task.Delay(LeavingShown, token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        Message = null;
        Changed?.Invoke();
    }

    private void End()
    {
        if (Interlocked.Decrement(ref _calls) == 0)
        {
            Changed?.Invoke();
        }
    }

    private sealed class Call(ActivityIndicator indicator) : IDisposable
    {
        private int _ended;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _ended, 1) == 0)
            {
                indicator.End();
            }
        }
    }
}

public static class ActivityNavigation
{
    private const string ServerMayBeWaking = "A server that has been idle can take a few seconds to answer.";

    /// <summary>
    /// Leaves the app for an address the server answers, saying so until that page arrives: the page behind the
    /// address may be on a server that has to wake first.
    /// </summary>
    /// <param name="doing">What is happening, as a sentence: "Opening sign-in."</param>
    public static void LeaveTo(this NavigationManager navigation, ActivityIndicator activity, string address, string doing)
    {
        activity.Leaving($"{doing} {ServerMayBeWaking}");
        navigation.NavigateTo(address, forceLoad: true);
    }
}
