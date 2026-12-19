#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace UdapEd.Shared.Model;

/// <summary>Who takes part in an authorization code flow, left to right in the diagram.</summary>
public enum FlowLane
{
    Browser = 0,
    Client = 1,
    Server = 2,

    /// <summary>An identity service the user signs in at first. Drawn between the client and the server, in flows that use one.</summary>
    IdentityService = 3
}

public enum FlowChannel
{
    /// <summary>Client to server directly, over TLS, with the client authenticated.</summary>
    Back,

    /// <summary>Through the user's browser: readable and changeable there, and not signed.</summary>
    Front,

    /// <summary>The user and the server talking to each other: login and consent.</summary>
    User
}

public enum FlowStatus
{
    /// <summary>Not reached yet.</summary>
    Pending,

    /// <summary>Built and waiting to be sent.</summary>
    Ready,

    Done,

    Error
}

/// <summary>One thing a message carries.</summary>
/// <param name="Name">The parameter or claim name.</param>
/// <param name="Protected">True when the value is signed or travels only on the back channel.</param>
/// <param name="Hint">Shown on hover, e.g. the value or why it matters.</param>
public sealed record FlowItem(string Name, bool Protected = false, string? Hint = null);

/// <summary>One message in the flow.</summary>
public sealed record FlowLeg(FlowLane From, FlowLane To, FlowChannel Channel, string Title, string Text)
{
    /// <summary>A lane the message passes through on its way, e.g. the browser for a redirect.</summary>
    public FlowLane? Via { get; init; }

    /// <summary>The words on the arrow. Defaults to <see cref="Title"/>. With <see cref="Via"/> it names the second arrow.</summary>
    public string? Label { get; init; }

    /// <summary>With <see cref="Via"/>: the words on the first arrow, to the lane passed through.</summary>
    public string? ViaLabel { get; init; }

    public IReadOnlyList<FlowItem> Carries { get; init; } = [];

    public FlowStatus Status { get; init; }

    /// <summary>A live value worth showing once the leg has run, e.g. the request_uri.</summary>
    public string? Result { get; init; }

    /// <summary>The numbered panel of the page that runs this leg, e.g. "Panel 4 below". Not the leg's own number in the diagram.</summary>
    public string? Step { get; init; }
}
