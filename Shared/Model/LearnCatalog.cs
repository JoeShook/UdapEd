#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Serialization;

namespace UdapEd.Shared.Model;

/// <summary>
/// The videos the Learn page offers. The list is a JSON file kept beside the videos in a public bucket, so a
/// video can be replaced, or a new one added, without a new build of UdapEd.
/// </summary>
public sealed class LearnCatalog
{
    /// <summary>Where the list is published.</summary>
    public const string Url = "https://storage.googleapis.com/udaped-media/learn/catalog.json";

    [JsonPropertyName("videos")]
    public List<LearnVideo> Videos { get; set; } = [];

    public static LearnCatalog? Parse(string json) =>
        JsonSerializer.Deserialize<LearnCatalog>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
}

public sealed class LearnVideo
{
    /// <summary>Short and stable: it names the video in a link to the page (learn?v=id).</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("summary")]
    public string? Summary { get; set; }

    [JsonPropertyName("url")]
    public string Url { get; set; } = string.Empty;

    /// <summary>A still shown before the video plays.</summary>
    [JsonPropertyName("poster")]
    public string? Poster { get; set; }

    /// <summary>Captions as WebVTT. The viewer turns them on in the player.</summary>
    [JsonPropertyName("captions")]
    public string? Captions { get; set; }

    [JsonPropertyName("seconds")]
    public int Seconds { get; set; }

    /// <summary>The day this cut of the video was published, e.g. 2026-12-20.</summary>
    [JsonPropertyName("updated")]
    public string? Updated { get; set; }

    [JsonPropertyName("chapters")]
    public List<LearnChapter> Chapters { get; set; } = [];

    /// <summary>Pages of UdapEd where the viewer can try what the video shows.</summary>
    [JsonPropertyName("links")]
    public List<LearnLink> Links { get; set; } = [];

    public string Length => Clock(Seconds);

    public static string Clock(int seconds) =>
        seconds >= 3600 ? $"{seconds / 3600}:{seconds / 60 % 60:00}:{seconds % 60:00}" : $"{seconds / 60}:{seconds % 60:00}";
}

/// <param name="Start">Seconds from the start of the video.</param>
public sealed record LearnChapter(
    [property: JsonPropertyName("start")] int Start,
    [property: JsonPropertyName("title")] string Title);

/// <param name="Href">A page of UdapEd (udapConsumer) or a full address.</param>
public sealed record LearnLink(
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("href")] string Href);
