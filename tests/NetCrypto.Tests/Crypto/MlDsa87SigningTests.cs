using System.Security.Cryptography;
using FluentAssertions;
using NetCid;
using NetCrypto.Tests.KeyStore;
using Org.BouncyCastle.Crypto.Digests;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-26 — ML-DSA-87 through the public API: the key generator, the provider, <see cref="KeyPairSigner"/>, the
/// reference key store and <see cref="KeyInstanceSigner"/>. <see cref="MlDsa87Tests"/> covers the internal
/// operations, and <see cref="WycheproofMlDsa87Tests"/> the published verification cases.
/// </summary>
public class MlDsa87SigningTests
{
    private static readonly DefaultKeyGenerator Generator = CapableStoreTestSupport.KeyGenerator;
    private static readonly DefaultCryptoProvider Crypto = CapableStoreTestSupport.CryptoProvider;
    private static readonly byte[] Message = "a statement to sign"u8.ToArray();

    // ------------------------------------------------------------ keys

    [Fact]
    public void AKey_IsA2592BytePublicKeyAndA32ByteSeed_HoweverItIsMade()
    {
        using var generated = Generator.Generate(KeyType.MlDsa87);
        generated.PublicKey.Should().HaveCount(2592);
        generated.PrivateKey.Should().HaveCount(32);

        using var restored = Generator.FromPrivateKey(KeyType.MlDsa87, generated.PrivateKey);
        restored.KeyType.Should().Be(KeyType.MlDsa87);
        restored.PublicKey.Should().Equal(generated.PublicKey, "the seed is the whole key");
        restored.PrivateKey.Should().Equal(generated.PrivateKey);

        var reference = Generator.FromPublicKey(KeyType.MlDsa87, generated.PublicKey);
        reference.KeyType.Should().Be(KeyType.MlDsa87);
        reference.PublicKey.Should().Equal(generated.PublicKey);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    [InlineData(4896)] // the expanded private key
    public void APrivateKeyOfAnotherLength_IsRefused_NamingPrivateKey(int length)
    {
        var privateKey = RandomNumberGenerator.GetBytes(length);

        FluentActions.Invoking(() => Generator.FromPrivateKey(KeyType.MlDsa87, privateKey))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        foreach (var sign in SignOverloads())
            FluentActions.Invoking(() => sign(privateKey, Message))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1952)] // ML-DSA-65
    [InlineData(2591)]
    [InlineData(2593)]
    public void APublicKeyOfAnotherLength_IsRefused_NamingPublicKey_NeverReportedAsABadSignature(int length)
    {
        // FIPS 204 §3.6.2 would return false. NetCrypto throws, as it does for Ed25519 (FR-26).
        var publicKey = RandomNumberGenerator.GetBytes(length);

        FluentActions.Invoking(() => Generator.FromPublicKey(KeyType.MlDsa87, publicKey))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        foreach (var signature in new[] { new byte[4627], new byte[4626], [] })
        {
            foreach (var verify in VerifyOverloads())
                FluentActions.Invoking(() => verify(publicKey, Message, signature))
                    .Should().ThrowExactly<ArgumentException>($"{signature.Length}-byte signature").WithParameterName("publicKey");
        }
    }

    // ------------------------------------------------------------ signatures

    [Fact]
    public async Task EverySigningPath_MakesA4627ByteSignature_ThatVerifies_AndIsNewEachTime()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        using var pairSigner = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.ImportPairAsync("k", pair);
        var storeSigner = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.MlDsa87);

        var signatures = new List<byte[]>();
        for (var i = 0; i < 2; i++)
        {
            foreach (var sign in SignOverloads())
                signatures.Add(sign(pair.PrivateKey, Message));
            signatures.Add(await pairSigner.SignAsync(Message));
            signatures.Add(await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.MlDsa87, Message)));
            signatures.Add(await storeSigner.SignAsync(Message));
        }

        signatures.Should().HaveCount(12);
        signatures.Select(Convert.ToHexString).Should().OnlyHaveUniqueItems("fresh random bytes go into each signature");
        foreach (var signature in signatures)
        {
            signature.Should().HaveCount(4627);
            foreach (var verify in VerifyOverloads())
                verify(pair.PublicKey, Message, signature).Should().BeTrue();
        }
    }

    [Fact]
    public void ASignatureBelongsToItsKeyAndItsMessage()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        using var other = Generator.Generate(KeyType.MlDsa87);
        var signature = Crypto.Sign(KeyType.MlDsa87, pair.PrivateKey, Message);

        foreach (var verify in VerifyOverloads())
        {
            verify(pair.PublicKey, Message, signature).Should().BeTrue("the control");
            verify(other.PublicKey, Message, signature).Should().BeFalse();
            verify(pair.PublicKey, [.. Message, 0], signature).Should().BeFalse();
            verify(pair.PublicKey, [], signature).Should().BeFalse();

            // c̃ is the first 64 bytes, z the next 4480, and the hint the last 83.
            foreach (var position in new[] { 0, 64, 4543, 4544, 4626 })
            {
                var changed = (byte[])signature.Clone();
                changed[position] ^= 1;
                verify(pair.PublicKey, Message, changed).Should().BeFalse($"byte {position} changed");
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(64)]   // Ed25519
    [InlineData(3309)] // ML-DSA-65
    [InlineData(4626)]
    [InlineData(4628)]
    public void ASignatureOfAnotherLength_IsFalse_NotAnException(int length)
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        var signature = Crypto.Sign(KeyType.MlDsa87, pair.PrivateKey, Message);
        Array.Resize(ref signature, length);

        foreach (var verify in VerifyOverloads())
            verify(pair.PublicKey, Message, signature).Should().BeFalse();
    }

    [Fact]
    public void TheContextIsEmpty_SoASignatureMadeWithOneIsRefused_AndOneMadeWithoutOneIsPlainMlDsa()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        var withContext = MlDsa87.Default.Sign(pair.PrivateKey, Message, "a context"u8);
        MlDsa87.Default.Verify(pair.PublicKey, Message, "a context"u8, withContext).Should().BeTrue("the control");

        foreach (var verify in VerifyOverloads())
            verify(pair.PublicKey, Message, withContext).Should().BeFalse();
        foreach (var sign in SignOverloads())
            MlDsa87.Default.Verify(pair.PublicKey, Message, [], sign(pair.PrivateKey, Message)).Should().BeTrue();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024 * 1024)]
    public async Task AMessageOfAnyLengthUpToTheStoresBound_IsSignedAndVerified(int length)
    {
        var data = RandomNumberGenerator.GetBytes(length);
        using var store = CapableStoreTestSupport.NewStore();
        (await store.GetCapabilitiesAsync()).Find(KeyType.MlDsa87, KeyStoreOperation.Sign, KeyStoreAlgorithms.MlDsa87)!
            .MaxInputBytes.Should().Be(1024 * 1024, "the bound is on the data, not on the signature");
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.MlDsa87);

        var signature = await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.MlDsa87, data));

        var publicKey = (await store.GetInfoAsync(alias, instanceId))!.PublicKey;
        Crypto.Verify(KeyType.MlDsa87, publicKey, data, signature).Should().BeTrue();
    }

    // ------------------------------------------------------------ the store's check, and the signer's

    /// <summary>What a provider or a store returns instead of a signature, and whether its length is right.</summary>
    public static TheoryData<string> UnusableSignatures() =>
        ["null", "empty", "one byte short", "one byte long", "all zero", "another key", "another message", "with a context"];

    private static byte[]? Unusable(string what, KeyPair pair)
    {
        using var other = Generator.Generate(KeyType.MlDsa87);
        byte[] honest = Crypto.Sign(KeyType.MlDsa87, pair.PrivateKey, Message);
        return what switch
        {
            "null" => null,
            "empty" => [],
            "one byte short" => honest[..^1],
            "one byte long" => [.. honest, 0],
            "all zero" => new byte[4627],
            "another key" => Crypto.Sign(KeyType.MlDsa87, other.PrivateKey, Message),
            "another message" => Crypto.Sign(KeyType.MlDsa87, pair.PrivateKey, [.. Message, 1]),
            "with a context" => MlDsa87.Default.Sign(pair.PrivateKey, Message, "a context"u8),
            _ => throw new ArgumentOutOfRangeException(nameof(what)),
        };
    }

    [Theory]
    [MemberData(nameof(UnusableSignatures))]
    public async Task TheStore_RefusesAProvidersUnusableSignature_AsUnavailable(string what)
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        var returned = Unusable(what, pair);
        var crypto = new HostileCryptoProvider { SignReturns = () => returned! };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.ImportPairAsync("k", pair);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.MlDsa87, Message));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        crypto.SignCalls.Should().Be(1, "the refusal is of what the provider returned");
    }

    [Theory]
    [MemberData(nameof(UnusableSignatures))]
    public async Task AnInstanceSigner_RefusesAStoresUnusableSignature(string what)
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);
        var returned = Unusable(what, pair);
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.ImportPairAsync("k", pair);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var capability = (await inner.GetCapabilitiesAsync())
            .Find(KeyType.MlDsa87, KeyStoreOperation.Sign, KeyStoreAlgorithms.MlDsa87)!;
        var signer = new KeyInstanceSigner(
            new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult(returned!) }, info, capability);

        await FluentActions.Awaiting(() => signer.SignAsync(Message)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    [Theory]
    [InlineData(2591)]
    [InlineData(2593)]
    public async Task AnInstanceSigner_RefusesAnInfoWhosePublicKeyHasAnotherLength(int length)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.MlDsa87);
        var info = (await store.GetInfoAsync(alias, instanceId))! with { PublicKey = new byte[length] };
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.MlDsa87, KeyStoreOperation.Sign, KeyStoreAlgorithms.MlDsa87)!;

        FluentActions.Invoking(() => new KeyInstanceSigner(store, info, capability))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("info");
    }

    // ------------------------------------------------------------ a key anyone can sign for

    [Fact]
    public void AKeyOfZeros_IsAPublicKey_AndVerifiesASignatureMadeWithoutAnyPrivateKey()
    {
        // FIPS 204 accepts both, and so does Wycheproof (ZeroPublicKey). FR-26 rule 5 and the docs of FromPublicKey
        // tell callers, and this shows that what they say is true. With t1 = 0 the signature equation has the
        // solution z = 0 and no hints, for which w1 is zero.
        var key = new byte[2592];
        Generator.FromPublicKey(KeyType.MlDsa87, key).PublicKey.Should().Equal(key);
        JwkConverter.ExtractPublicKey(JwkConverter.ToPublicJwk(KeyType.MlDsa87, key)).PublicKey.Should().Equal(key);
        KeyType.MlDsa87.IsValidEcPoint(key).Should().BeTrue();

        var mu = Shake256(Shake256(key), [0, 0], Message);
        var signature = new byte[4627];
        Shake256(mu, new byte[1024]).CopyTo(signature, 0);
        for (var i = 64; i < 64 + 7 * 640; i += 5)      // z = 0: two 20-bit fields of 2^19 in every 5 bytes
            (signature[i + 2], signature[i + 4]) = (0x08, 0x80);

        Crypto.Verify(KeyType.MlDsa87, key, Message, signature).Should().BeTrue();
        using var real = Generator.Generate(KeyType.MlDsa87);
        Crypto.Verify(KeyType.MlDsa87, real.PublicKey, Message, signature).Should().BeFalse("it is made for the other key");
    }

    private static byte[] Shake256(params byte[][] parts)
    {
        var shake = new ShakeDigest(256);
        foreach (var part in parts)
            shake.BlockUpdate(part, 0, part.Length);
        var output = new byte[64];
        shake.OutputFinal(output, 0, output.Length);
        return output;
    }

    // ------------------------------------------------------------ Multikey

    [Fact]
    public void MultibasePublicKey_IsBase64Url_TheOnlyBaseTheDecoderTakesForThisType()
    {
        using var pair = Generator.Generate(KeyType.MlDsa87);

        var text = pair.MultibasePublicKey;

        text.Should().HaveLength(3460).And.StartWith("u");
        text.Should().Be(Multikey.Encode(Multicodec.MlDsa87Pub, pair.PublicKey));
        Multikey.TryDecode(text, out var codec, out var decoded).Should().BeTrue();
        KeyTypeExtensions.FromMulticodec(codec).Should().Be(KeyType.MlDsa87);
        decoded.Should().Equal(pair.PublicKey);

        // The same bytes as z…, which is how every other key type is written.
        var base58 = Multibase.Encode(
            Multicodec.Prefix(Multicodec.MlDsa87Pub, pair.PublicKey), MultibaseEncoding.Base58Btc);
        base58.Should().StartWith("z");
        Multibase.Decode(base58).Should().Equal(Multibase.Decode(text));
        Multikey.TryDecode(base58, out _, out _).Should().BeFalse("one key has one string");
    }

    // ------------------------------------------------------------ both overloads

    private delegate byte[] SignCall(byte[] privateKey, byte[] data);

    private delegate bool VerifyCall(byte[] publicKey, byte[] data, byte[] signature);

    // The format belongs to ECDSA, so all of these must do the same thing.
    private static SignCall[] SignOverloads() =>
    [
        (privateKey, data) => Crypto.Sign(KeyType.MlDsa87, privateKey, data),
        (privateKey, data) => Crypto.Sign(KeyType.MlDsa87, privateKey, data, EcdsaSignatureFormat.Der),
        (privateKey, data) => Crypto.Sign(KeyType.MlDsa87, privateKey, data, EcdsaSignatureFormat.IeeeP1363),
    ];

    private static VerifyCall[] VerifyOverloads() =>
    [
        (publicKey, data, signature) => Crypto.Verify(KeyType.MlDsa87, publicKey, data, signature),
        (publicKey, data, signature) => Crypto.Verify(KeyType.MlDsa87, publicKey, data, signature, EcdsaSignatureFormat.Der),
        (publicKey, data, signature) => Crypto.Verify(KeyType.MlDsa87, publicKey, data, signature, EcdsaSignatureFormat.IeeeP1363),
    ];
}
