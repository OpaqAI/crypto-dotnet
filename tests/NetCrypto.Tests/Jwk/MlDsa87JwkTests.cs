using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;

namespace NetCrypto.Tests.Jwk;

/// <summary>
/// FR-26 and FR-8 — the JWK form of an ML-DSA-87 key (RFC 9964), and the RFC's own example.
/// Crypto/Vectors/rfc9964-ml-dsa-87.md records where the example comes from.
/// </summary>
public class MlDsa87JwkTests
{
    private static readonly DefaultKeyGenerator Generator = new();
    private static readonly DefaultCryptoProvider Crypto = new();

    // ------------------------------------------------------------ RFC 9964, appendix A

    private static readonly string ExamplePath =
        Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "rfc9964-ml-dsa-87.json");

    private static readonly JsonElement Example = JsonDocument.Parse(File.ReadAllText(ExamplePath)).RootElement;

    private static string ExampleText(string member) => Example.GetProperty(member).GetString()!;

    [Fact]
    public void TheExampleFile_IsTheOneWhoseSourceIsRecorded()
    {
        var text = File.ReadAllText(ExamplePath).ReplaceLineEndings("\n");

        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(text)))
            .Should().Be("a1ca4234a4393ff18f28858adcb9ee4b238a88fbe8e7f58961ddf33dff9288c6");
    }

    [Fact]
    public void TheExamplesPrivateKey_GivesItsPublicKeyAndItsJwk()
    {
        var published = Example.GetProperty("jwk");
        using var pair = Generator.FromPrivateKey(KeyType.MlDsa87, Convert.FromHexString(ExampleText("priv")));

        pair.PublicKey.Should().Equal(Convert.FromHexString(ExampleText("raw_public_key")));
        var jwk = JwkConverter.ToPrivateJwk(pair);
        jwk.Kty.Should().Be(published.GetProperty("kty").GetString());
        jwk.Alg.Should().Be(published.GetProperty("alg").GetString());
        jwk.Pub.Should().Be(published.GetProperty("pub").GetString());
        jwk.Priv.Should().Be(published.GetProperty("priv").GetString());
    }

    [Fact]
    public void TheExamplesJwk_ParsedFromJson_IsRead_AndItsJwsVerifies()
    {
        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(new JsonWebKey(Example.GetProperty("jwk").GetRawText()));
        keyType.Should().Be(KeyType.MlDsa87);
        publicKey.Should().Equal(Convert.FromHexString(ExampleText("raw_public_key")));

        var jws = ExampleText("jws");
        var signed = Encoding.ASCII.GetBytes(jws[..jws.LastIndexOf('.')]);
        signed.Should().Equal(Convert.FromHexString(ExampleText("raw_to_be_signed")));
        var signature = NetCrypto.Base64Url.Decode(jws.AsSpan(jws.LastIndexOf('.') + 1));
        signature.Should().Equal(Convert.FromHexString(ExampleText("raw_signature")));

        Crypto.Verify(keyType, publicKey, signed, signature).Should().BeTrue();
        signed[0] ^= 1;
        Crypto.Verify(keyType, publicKey, signed, signature).Should().BeFalse();
    }

    // ------------------------------------------------------------ what is written

    [Fact]
    public void ThePublicJwk_HasKtyAlgAndPub_AndNothingElse()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);

        foreach (var jwk in new[]
                 {
                     pair.ToPublicJwk(), JwkConverter.ToPublicJwk(pair), JwkConverter.ToPublicJwk(KeyType.MlDsa87, pair.PublicKey),
                 })
        {
            jwk.Pub.Should().HaveLength(3456);
            Members(jwk).Should().BeEquivalentTo(new Dictionary<string, string>
            {
                ["kty"] = "AKP", ["alg"] = "ML-DSA-87", ["pub"] = NetCrypto.Base64Url.Encode(pair.PublicKey),
            });
        }
    }

    [Fact]
    public void ThePrivateJwk_AddsTheSeedAsPriv_AndNothingElse()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);

        foreach (var jwk in new[] { pair.ToPrivateJwk(), JwkConverter.ToPrivateJwk(pair) })
        {
            jwk.Priv.Should().HaveLength(43);
            Members(jwk).Should().BeEquivalentTo(new Dictionary<string, string>
            {
                ["kty"] = "AKP", ["alg"] = "ML-DSA-87", ["pub"] = NetCrypto.Base64Url.Encode(pair.PublicKey),
                ["priv"] = NetCrypto.Base64Url.Encode(pair.PrivateKey),
            });

            // The way back to a key pair.
            using var restored = Generator.FromPrivateKey(KeyType.MlDsa87, NetCrypto.Base64Url.Decode(jwk.Priv));
            restored.PublicKey.Should().Equal(pair.PublicKey);
        }
    }

    // The string members of the JSON a JWK is sent as, which is where a surplus one would do harm.
    private static Dictionary<string, string> Members(JsonWebKey jwk) =>
        JsonDocument.Parse(JsonSerializer.Serialize(jwk)).RootElement.EnumerateObject()
            .Where(member => member.Value.ValueKind == JsonValueKind.String)
            .ToDictionary(member => member.Name, member => member.Value.GetString()!);

    [Theory]
    [InlineData(0)]
    [InlineData(2591)]
    [InlineData(2593)]
    public void APublicKeyOfAnotherLength_HasNoJwk(int length)
    {
        using var pair = new KeyPair { KeyType = KeyType.MlDsa87, PublicKey = new byte[length], PrivateKey = new byte[32] };

        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(KeyType.MlDsa87, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => JwkConverter.ToPrivateJwk(pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(4896)] // the expanded private key
    public void APrivateKeyOfAnotherLength_HasNoPrivateJwk(int length)
    {
        using var real = Generator.Generate(KeyType.MlDsa87);
        using var pair = new KeyPair { KeyType = KeyType.MlDsa87, PublicKey = real.PublicKey, PrivateKey = new byte[length] };

        FluentActions.Invoking(() => JwkConverter.ToPrivateJwk(pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Fact]
    public void APairWhoseHalvesDoNotMatch_HasNoPrivateJwk()
    {
        // RFC 9964 §7.4: using mismatched parameters can expose the private key.
        using var one = Generator.Generate(KeyType.MlDsa87);
        using var two = Generator.Generate(KeyType.MlDsa87);
        var oneBitOff = one.PublicKey;
        oneBitOff[^1] ^= 1;

        foreach (var publicKey in new[] { two.PublicKey, oneBitOff })
        {
            using var mixed = new KeyPair { KeyType = KeyType.MlDsa87, PublicKey = publicKey, PrivateKey = one.PrivateKey };

            foreach (var convert in new[] { () => JwkConverter.ToPrivateJwk(mixed), mixed.ToPrivateJwk })
            {
                var thrown = convert.Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey").Which;
                thrown.Message.Should().NotContain(NetCrypto.Base64Url.Encode(one.PrivateKey)[..8]);
            }
        }
    }

    // ------------------------------------------------------------ what is read

    private static JsonWebKey Accepted()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        var jwk = JwkConverter.ToPublicJwk(pair);
        JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(pair.PublicKey, "the control");
        return jwk;
    }

    private static ArgumentException Refused(JsonWebKey jwk, string because) =>
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>(because).WithParameterName("jwk").Which;

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-KEM-1024")]
    [InlineData("ml-dsa-87")]
    [InlineData("ML-DSA-87 ")]
    [InlineData("EdDSA")]
    public void AnAkpJwk_WithAnyOtherAlg_IsRefused(string? alg)
    {
        var jwk = Accepted();
        jwk.Alg = alg;

        Refused(jwk, "alg alone says what kind of key pub holds");
    }

    [Theory]
    [InlineData("OKP")]
    [InlineData("EC")]
    [InlineData("akp")]
    [InlineData("AKP ")]
    public void AnMlDsaJwk_UnderAnyOtherKty_IsRefused(string kty)
    {
        var jwk = Accepted();
        jwk.Kty = kty;

        Refused(jwk, kty);
    }

    [Fact]
    public void AnAkpJwk_WithoutAPub_IsRefusedAsMissing()
    {
        var jwk = Accepted();
        jwk.Pub = null;

        Refused(jwk, "missing").Message.Should().StartWith("JWK is missing the required 'pub' member.");
    }

    [Fact]
    public void AnAkpJwk_WithAPubOfAnotherWidth_IsRefusedByItsWidth()
    {
        var pub = Accepted().Pub;
        pub.Should().HaveLength(3456);
        var bad = new Dictionary<string, string>
        {
            ["empty"] = "",
            ["2591 bytes"] = NetCrypto.Base64Url.Encode(new byte[2591]),
            ["2593 bytes"] = NetCrypto.Base64Url.Encode(new byte[2593]),
            ["ML-DSA-65's 1952 bytes"] = NetCrypto.Base64Url.Encode(new byte[1952]),
            ["one character short"] = pub[..^1],
            ["padded"] = pub + "=",
            ["padded with two"] = pub + "==",
            ["a space added inside"] = pub[..100] + " " + pub[100..],
            ["a line break added at the end"] = pub + "\n",
            ["the Multikey prefix"] = "u" + pub,
        };

        foreach (var (what, value) in bad)
        {
            var jwk = Accepted();
            jwk.Pub = value;
            var refusal = Refused(jwk, what);

            refusal.Message.Should().Be($"JWK 'pub' member is {value.Length} characters; "
                + "an ML-DSA-87 public key is 3456 characters of base64url. (Parameter 'jwk')", what);
            refusal.InnerException.Should().BeNull("nothing was decoded");
        }
    }

    [Fact]
    public void AnAkpJwk_WithMalformedTextOfTheRightWidth_IsRefusedByTheDecoder()
    {
        var pub = Accepted().Pub;
        var bad = new Dictionary<string, string>
        {
            ["a plus sign"] = "+" + pub[1..],
            ["a slash in the middle"] = pub[..1700] + "/" + pub[1701..],
            ["padding as the last character"] = pub[..^1] + "=",
            ["padding as the last two"] = pub[..^2] + "==",
            ["a space"] = pub[..100] + " " + pub[101..],
            ["a line break at the end"] = pub[..^1] + "\n",
            ["a NUL"] = pub[..^1] + "\0",
            ["a letter outside ASCII"] = "é" + pub[1..],
            ["a surrogate pair"] = "\U0001F511" + pub[2..],
            ["the Multikey prefix and a character lost"] = "u" + pub[..^2] + "!",
        };

        foreach (var (what, value) in bad)
        {
            value.Should().HaveLength(3456, what);
            var jwk = Accepted();
            jwk.Pub = value;

            Refused(jwk, what).Message.Should().Be("JWK 'pub' member is not valid base64url. (Parameter 'jwk')", what);
        }
    }

    [Fact]
    public void RefusingAnOversizedPub_DoesNotCopyIt()
    {
        // The sender chooses how long pub is. Decoding copies the text first, two bytes a character, so a
        // refusal after that would allocate two megabytes here.
        var jwk = Accepted();
        jwk.Pub = new string('A', 1 << 20);
        Refused(jwk, "1,048,576 characters");

        Allocated.ByRefusing(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().BeLessThan(16 * 1024, "an exception and its message, and no copy of the text");
    }

    [Fact]
    public void AKeyInTheWrongMember_IsNotFound()
    {
        // x is where the classical types keep it.
        var jwk = Accepted();
        (jwk.X, jwk.Pub) = (jwk.Pub, null);

        Refused(jwk, "an AKP key is in pub");
    }

    [Fact]
    public void ThePrivateMember_IsIgnored_EvenWhenItIsNotThisKeys()
    {
        // ExtractPublicKey reads public keys: the documentation says it does not check the private half.
        foreach (var priv in new[] { "not base64url!", NetCrypto.Base64Url.Encode(new byte[32]) })
        {
            var jwk = Accepted();
            jwk.Priv = priv;

            JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(NetCrypto.Base64Url.Decode(jwk.Pub));
        }
    }
}
