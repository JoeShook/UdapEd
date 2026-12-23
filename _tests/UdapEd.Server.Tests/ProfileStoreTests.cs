#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Xml.Linq;
using Npgsql;
using Shouldly;
using UdapEd.Server.Data;

namespace UdapEd.Server.Tests;

[Collection(DatabaseCollection.Name)]
[Trait("Category", "Database")]
public class ProfileStoreTests(DatabaseFixture fixture)
{
    private const string Issuer = "https://accounts.example/";
    private readonly ProfileStore _store = new(fixture.Database);

    private static string Subject() => Guid.NewGuid().ToString("N");

    [Fact]
    public void FlywayAppliedTheScripts() =>
        fixture.FlywayOutput.ShouldContain("Successfully applied");

    [Fact]
    public async Task NothingIsReturnedForSomeoneWithNoProfile() =>
        (await _store.GetAsync(Issuer, Subject())).ShouldBeNull();

    [Fact]
    public async Task FirstSaveIsRevisionOneAndReadsBack()
    {
        var subject = Subject();

        (await _store.SaveAsync(Issuer, subject, """{"theme":"dark"}""", 0)).ShouldBe(1);

        var stored = await _store.GetAsync(Issuer, subject);
        stored.ShouldNotBeNull();
        stored.Revision.ShouldBe(1);
        stored.Json.ShouldContain("dark");
    }

    [Fact]
    public async Task SaveFromTheCurrentRevisionMovesItOn()
    {
        var subject = Subject();
        await _store.SaveAsync(Issuer, subject, """{"n":1}""", 0);

        (await _store.SaveAsync(Issuer, subject, """{"n":2}""", 1)).ShouldBe(2);
        (await _store.GetAsync(Issuer, subject))!.Json.ShouldContain("2");
    }

    [Fact]
    public async Task SaveFromAnOldRevisionIsRefusedAndChangesNothing()
    {
        var subject = Subject();
        await _store.SaveAsync(Issuer, subject, """{"n":1}""", 0);
        await _store.SaveAsync(Issuer, subject, """{"n":2}""", 1);

        (await _store.SaveAsync(Issuer, subject, """{"n":3}""", 1)).ShouldBeNull();
        (await _store.GetAsync(Issuer, subject))!.Json.ShouldContain("2");
    }

    [Fact]
    public async Task SecondFirstSaveIsRefused()
    {
        var subject = Subject();
        await _store.SaveAsync(Issuer, subject, """{"n":1}""", 0);

        (await _store.SaveAsync(Issuer, subject, """{"n":9}""", 0)).ShouldBeNull();
        (await _store.GetAsync(Issuer, subject))!.Json.ShouldContain("1");
    }

    [Fact]
    public async Task SameSubjectFromAnotherIssuerIsAnotherPerson()
    {
        var subject = Subject();
        await _store.SaveAsync(Issuer, subject, """{"n":1}""", 0);

        (await _store.GetAsync("https://other.example/", subject)).ShouldBeNull();
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[1,2]")]
    [InlineData("\"text\"")]
    public async Task OnlyAJsonObjectIsAccepted(string json) =>
        await Should.ThrowAsync<ArgumentException>(() => _store.SaveAsync(Issuer, Subject(), json, 0));

    [Fact]
    public async Task AProfileThatIsTooLargeIsRefused()
    {
        var json = $$"""{"big":"{{new string('x', ProfileStore.MaxBytes)}}"}""";

        await Should.ThrowAsync<ArgumentException>(() => _store.SaveAsync(Issuer, Subject(), json, 0));
    }

    [Fact]
    public async Task DeleteRemovesTheProfile()
    {
        var subject = Subject();
        await _store.SaveAsync(Issuer, subject, """{"n":1}""", 0);

        (await _store.DeleteAsync(Issuer, subject)).ShouldBeTrue();
        (await _store.GetAsync(Issuer, subject)).ShouldBeNull();
        (await _store.DeleteAsync(Issuer, subject)).ShouldBeFalse();
    }

    [Fact]
    public void DataProtectionKeysAreKeptAndReplacedByName()
    {
        var repository = new PostgresXmlRepository(fixture.Database);
        var name = "key-" + Guid.NewGuid().ToString("N");

        repository.StoreElement(new XElement("key", new XAttribute("id", "1")), name);
        repository.StoreElement(new XElement("key", new XAttribute("id", "2")), name);

        repository.GetAllElements().Count(e => e.Attribute("id")?.Value is "1" or "2").ShouldBe(1);
        repository.GetAllElements().ShouldContain(e => e.Attribute("id")!.Value == "2");
    }

    [Fact]
    public async Task TheServersLoginCannotChangeTables()
    {
        await using var command = fixture.Database.Source.CreateCommand("DROP TABLE udaped.user_profile");

        var error = await Should.ThrowAsync<PostgresException>(() => command.ExecuteNonQueryAsync());
        error.SqlState.ShouldBe(PostgresErrorCodes.InsufficientPrivilege);
    }
}
