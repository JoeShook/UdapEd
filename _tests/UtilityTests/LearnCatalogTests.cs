#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Shared.Model;

namespace UtilityTests;

public class LearnCatalogTests
{
    [Fact]
    public void Parses_TheListAsItIsPublished()
    {
        var catalog = LearnCatalog.Parse("""
            { "videos": [ {
                "id": "par-identity-token", "title": "One sign-in", "url": "https://media.example/v.mp4",
                "captions": "https://media.example/v.vtt", "seconds": 834, "updated": "2026-12-20",
                "chapters": [ { "start": 0, "title": "The problem" }, { "start": 245, "title": "Discovery" } ],
                "links": [ { "text": "Consumer", "href": "udapConsumer" } ]
            } ] }
            """)!;

        var video = catalog.Videos.ShouldHaveSingleItem();
        video.Id.ShouldBe("par-identity-token");
        video.Length.ShouldBe("13:54");
        video.Chapters[1].ShouldBe(new LearnChapter(245, "Discovery"));
        video.Links.ShouldHaveSingleItem().Href.ShouldBe("udapConsumer");
    }

    [Fact]
    public void AVideoWithNoAddress_IsPlanned_AndTheFeaturedOneComesFirst()
    {
        var videos = LearnCatalog.Parse("""
            { "videos": [
                { "id": "planned-featured", "title": "Not made yet", "featured": true },
                { "id": "first", "title": "First", "url": "https://media.example/1.mp4" },
                { "id": "planned", "title": "Planned" },
                { "id": "featured", "title": "Featured", "url": "https://media.example/2.mp4", "featured": true }
            ] }
            """)!.InOrder();

        videos.Select(video => video.Id).ShouldBe(["featured", "planned-featured", "first", "planned"]);
        videos.Where(video => video.Ready).Select(video => video.Id).ShouldBe(["featured", "first"]);
    }

    [Theory]
    [InlineData(59, "0:59")]
    [InlineData(600, "10:00")]
    [InlineData(3725, "1:02:05")]
    public void Clock_ReadsLikeAPlayer(int seconds, string expected) => LearnVideo.Clock(seconds).ShouldBe(expected);
}
