#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using UdapEd.Shared.Extensions;
using UdapEd.Shared.Model;

namespace UdapEd.Server.Tests;

/// <summary>The signing algorithms every page that signs offers for the certificate that is loaded.</summary>
public class SigningAlgorithmChoicesTests
{
    [Theory]
    [InlineData("RS", "RS256", new[] { "RS256", "RS384" })]
    [InlineData("RS", null, new[] { "RS256", "RS384" })]
    [InlineData("ES", "ES384", new[] { "ES256", "ES384" })]
    [InlineData("ES", null, new[] { "ES256", "ES384" })]
    // An ML-DSA key signs with its own parameter set only; when that is not known, there is nothing to offer.
    [InlineData(CertificateExtensions.MlDsa, "ML-DSA-44", new[] { "ML-DSA-44" })]
    [InlineData(CertificateExtensions.MlDsa, "ML-DSA-65", new[] { "ML-DSA-65" })]
    [InlineData(CertificateExtensions.MlDsa, "ML-DSA-87", new[] { "ML-DSA-87" })]
    [InlineData(CertificateExtensions.MlDsa, null, new string[0])]
    [InlineData(CertificateExtensions.MlDsa, "", new string[0])]
    [InlineData("", null, new string[0])]
    [InlineData(null, null, new string[0])]
    public void WhatIsOfferedFitsTheKeyOfTheCertificate(string? key, string? signsWith, string[] offered) =>
        SigningAlgorithmChoices.For(new CertificateStatusViewModel { PublicKeyAlgorithm = key, SigningAlgorithm = signsWith }).ShouldBe(offered);

    [Fact]
    public void NothingIsOfferedWhenNoCertificateIsLoaded() => SigningAlgorithmChoices.For(null).ShouldBeEmpty();
}
