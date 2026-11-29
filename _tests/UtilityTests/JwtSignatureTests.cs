#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Udap.Model;
using UdapEd.Shared.Model;
using UdapEd.Shared.Model.Discovery;

namespace UtilityTests;

public class JwtSignatureTests
{
    private static string Segment(string json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json));

    private static string Jws(string alg, Func<byte[], byte[]> sign)
    {
        var input = $"{Segment($"{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}")}.{Segment("{\"iss\":\"https://example.com/fhir\"}")}";
        return $"{input}.{Base64UrlEncoder.Encode(sign(Encoding.ASCII.GetBytes(input)))}";
    }

    [Fact]
    public void Rsa_Signature_Length_Gives_The_Key_Size()
    {
        using var rsa = RSA.Create(2048);
        var sig = JwtSignature.Read(Jws("RS256", d => rsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)))!;

        sig.Algorithm.ShouldBe("RS256");
        sig.Length.ShouldBe(256);
        sig.Summary.ShouldBe("256 bytes, a 2048-bit RSA key");
        sig.Warning.ShouldBeNull();
    }

    [Fact]
    public void Small_Rsa_Key_Is_Flagged()
    {
        using var rsa = RSA.Create(1024);
        JwtSignature.Read(Jws("RS256", d => rsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)))!
            .Warning.ShouldNotBeNull().ShouldContain("2048");
    }

    [Theory]
    [InlineData("ES256", 256, 64)]
    [InlineData("ES384", 384, 96)]
    public void Ecdsa_Signature_Is_Raw_R_And_S(string alg, int bits, int expected)
    {
        using var ec = ECDsa.Create(bits == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
        var hash = bits == 256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
        var sig = JwtSignature.Read(Jws(alg, d => ec.SignData(d, hash)))!;

        sig.Length.ShouldBe(expected);
        sig.Summary.ShouldBe($"{expected} bytes, R‖S {expected / 2} + {expected / 2}");
        sig.Warning.ShouldBeNull();
    }

    [Fact]
    public void Der_Encoded_Ecdsa_Signature_Is_Called_Out()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var sig = JwtSignature.Read(Jws("ES384",
            d => ec.SignData(d, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence)))!;

        sig.Length.ShouldNotBe(96);
        sig.Warning.ShouldNotBeNull().ShouldContain("DER");
    }

    [Fact]
    public void Curve_That_Does_Not_Match_The_Alg_Is_Called_Out()
    {
        // ES256 in the header, signed with a P-384 key.
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var sig = JwtSignature.Read(Jws("ES256", d => ec.SignData(d, HashAlgorithmName.SHA256)))!;

        sig.Length.ShouldBe(96);
        sig.Warning.ShouldNotBeNull().ShouldContain("P-384");
    }

    [Fact]
    public void Unsigned_Token_Is_Flagged()
    {
        var sig = JwtSignature.Read($"{Segment("{\"alg\":\"none\"}")}.{Segment("{}")}.")!;
        sig.Summary.ShouldBe("unsigned");
        sig.Warning.ShouldNotBeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-jwt")]
    [InlineData("a.b")]
    [InlineData("!!.@@.##")]
    public void Not_A_Jws_Reads_As_Null(string? input)
    {
        JwtSignature.Read(input).ShouldBeNull();
    }

    [Fact]
    public void Discovery_Without_Metadata_Has_No_Status()
    {
        JwtSignature.FromDiscovery(null, true).ShouldBeNull();
        JwtSignature.FromDiscovery(new MetadataVerificationModel(), true).ShouldBeNull();
    }

    [Fact]
    public void Discovery_Without_An_Anchor_Did_Not_Check()
    {
        JwtSignature.FromDiscovery(Model(), false)!.Check.ShouldBe(SignatureCheck.NotChecked);
    }

    [Theory]
    [InlineData(null, SignatureCheck.Verified)]
    // These checks run after the signature passed.
    [InlineData("TokenError: JWT iss does not match baseUrl. iss: a  baseUrl: b", SignatureCheck.Verified)]
    [InlineData("TokenError: IDX10223: Lifetime validation failed. The token is expired.", SignatureCheck.Verified)]
    [InlineData("TokenError: IDX10503: Signature validation failed. Token does not have a kid.", SignatureCheck.Failed)]
    [InlineData("TokenError: IDX10511: Signature validation failed. Keys tried: ...", SignatureCheck.Failed)]
    [InlineData("TokenError: IDX10696: The algorithm 'RS512' is not in the user-defined accepted list", SignatureCheck.Failed)]
    [InlineData("TokenError: Software statement is missing the x5c header.", SignatureCheck.NotChecked)]
    public void Discovery_Token_Errors_Say_How_The_Signature_Went(string? tokenError, SignatureCheck expected)
    {
        var status = JwtSignature.FromDiscovery(Model(tokenError), true)!;
        status.Check.ShouldBe(expected);
        status.Message.ShouldNotStartWith("TokenError");
    }

    [Fact]
    public void An_Untrusted_Certificate_Does_Not_Fail_The_Signature()
    {
        var model = Model();
        model.Untrusted.Add("Untrusted: CN=someone");
        JwtSignature.FromDiscovery(model, true)!.Check.ShouldBe(SignatureCheck.Verified);
    }

    private static MetadataVerificationModel Model(string? tokenError = null)
    {
        var model = new MetadataVerificationModel { UdapServerMetaData = new UdapMetadata { SignedMetadata = "h.p.s" } };
        if (tokenError != null)
        {
            model.TokenErrors.Add(tokenError);
        }

        return model;
    }
}
