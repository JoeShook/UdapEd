#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Model.Registration;
using UdapEd.Shared.Model;

namespace UtilityTests;

public class ClientRegistrationsTests
{
    private const string Server = "https://as.example/connect/register";
    private const string Name = "https://app.example/client";

    private static ClientRegistrations Kept(params (string ClientId, string Name, string Server)[] clients)
    {
        var kept = new ClientRegistrations();

        foreach (var client in clients)
        {
            kept.Registrations[client.ClientId] = new ClientRegistration
            {
                ClientId = client.ClientId, SubjAltName = client.Name, AuthServer = client.Server
            };
        }

        return kept;
    }

    private static UdapDynamicClientRegistrationDocument Statement(string? issuer, string? audience) =>
        new() { Issuer = issuer, Audience = audience };

    [Fact]
    public void Cancelling_ForgetsEveryClientOfThatNameAtThatServer_AndNoOther()
    {
        var kept = Kept(("a", Name, Server), ("b", Name, Server), ("other-name", Name + "/2", Server), ("other-server", Name, "https://else.example/register"));
        kept.SelectedRegistration = kept.Registrations["a"];

        kept.CancelRegistration(Statement(Name, Server)).ShouldBe(2);

        kept.Registrations.Keys.ShouldBe(["other-name", "other-server"], ignoreOrder: true);
        kept.SelectedRegistration.ShouldBeNull();
    }

    [Fact]
    public void Cancelling_LeavesTheSelectedClientAlone_WhenItIsNotTheOneCancelled()
    {
        var kept = Kept(("a", Name, Server), ("other-name", Name + "/2", Server));
        kept.SelectedRegistration = kept.Registrations["other-name"];

        kept.CancelRegistration(Statement(Name, Server)).ShouldBe(1);

        kept.SelectedRegistration.ShouldBe(kept.Registrations["other-name"]);
    }

    [Theory]
    [InlineData(null, Server)]
    [InlineData(Name, null)]
    public void AStatementWithoutANameOrAServer_ForgetsNothing(string? issuer, string? audience)
    {
        var kept = Kept(("a", Name, Server));

        kept.CancelRegistration(Statement(issuer, audience)).ShouldBe(0);
        kept.CancelRegistration(null).ShouldBe(0);

        kept.Registrations.Count.ShouldBe(1);
    }

    [Fact]
    public void Selecting_MakesTheKeptClientTheSelectedOne()
    {
        var kept = Kept(("a", Name, Server), ("b", Name + "/2", Server));

        kept.Select("b").ShouldBeTrue();

        kept.SelectedRegistration.ShouldNotBeNull();
        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["b"]);
    }

    [Fact]
    public void Selecting_ChangesNothing_WhenTheClientIsAlreadySelected()
    {
        var kept = Kept(("a", Name, Server), ("b", Name + "/2", Server));
        kept.SelectedRegistration = kept.Registrations["a"];

        kept.Select("a").ShouldBeFalse();

        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["a"]);
    }

    [Fact]
    public void Selecting_KnowsTheSelectedClientByItsId_WhenItIsAnotherInstance()
    {
        // Deserializing the saved registrations gives the selected client an instance of its own.
        var kept = Kept(("a", Name, Server));
        var selected = new ClientRegistration { ClientId = "a", SubjAltName = Name, AuthServer = Server };
        kept.SelectedRegistration = selected;

        kept.Select("a").ShouldBeFalse();

        kept.SelectedRegistration.ShouldBeSameAs(selected);
    }

    [Fact]
    public void Selecting_LeavesTheSelectedClientAlone_WhenTheClientIsNotKept()
    {
        var kept = Kept(("a", Name, Server));
        kept.SelectedRegistration = kept.Registrations["a"];

        kept.Select("unknown").ShouldBeFalse();

        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["a"]);
    }

    [Fact]
    public void Selecting_LeavesTheSelectedClientAlone_WhenNothingIsKeptUnderTheId()
    {
        var kept = Kept(("a", Name, Server));
        kept.Registrations["empty"] = null;
        kept.SelectedRegistration = kept.Registrations["a"];

        kept.Select("empty").ShouldBeFalse();

        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["a"]);
    }

    [Fact]
    public void Selecting_SwitchesBackAndForth_BetweenClientsOfTheSameCertificateAtTheSameServer()
    {
        var kept = Kept(("a", Name, Server), ("b", Name, Server));
        kept.Registrations["a"]!.Thumbprint = "same-certificate";
        kept.Registrations["b"]!.Thumbprint = "same-certificate";
        kept.SelectedRegistration = kept.Registrations["a"];

        kept.Select("b").ShouldBeTrue();
        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["b"]);

        kept.Select("a").ShouldBeTrue();
        kept.SelectedRegistration.ShouldBeSameAs(kept.Registrations["a"]);

        kept.Registrations.Keys.ShouldBe(["a", "b"], ignoreOrder: true);
    }
}
