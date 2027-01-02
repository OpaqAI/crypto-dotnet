using System.Security.Cryptography;
using System.Text.Json;
using FluentAssertions;
using NetCrypto.Tests.NonFunctional;
using Org.BouncyCastle.Crypto.Digests;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-25 — <see cref="DefaultKemProvider"/>, <see cref="KemEncapsulation"/> and what the key model does
/// with <see cref="KeyType.MlKem1024"/>. Published vectors are in <see cref="NistAcvpPostQuantumTests"/> and
/// <see cref="WycheproofMlKem1024Tests"/>.
/// </summary>
public class KemProviderTests
{
    private static readonly DefaultKemProvider Kem = new();
    private static readonly DefaultKeyGenerator Generator = new();
    private static readonly KeyPair Recipient = Generator.Generate(KeyType.MlKem1024);

    // ── The operations ──

    [Fact]
    public void Decapsulate_RecoversTheEncapsulatedSecret_AndEachEncapsulationIsFresh()
    {
        var first = Kem.Encapsulate(KeyType.MlKem1024, Recipient.PublicKey);
        var second = Kem.Encapsulate(KeyType.MlKem1024, Recipient.PublicKey);

        first.Ciphertext.Should().HaveCount(1568);
        first.GetSharedSecret().Should().HaveCount(32).And.NotEqual(new byte[32]);
        Decapsulate(first.Ciphertext).Should().Equal(first.GetSharedSecret());
        Decapsulate(second.Ciphertext).Should().Equal(second.GetSharedSecret());

        second.Ciphertext.Should().NotEqual(first.Ciphertext);
        second.GetSharedSecret().Should().NotEqual(first.GetSharedSecret());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(800)]
    [InlineData(1567)]
    public void AChangedCiphertext_GivesTheImplicitRejectionSecret_AndNoError(int position)
    {
        var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, Recipient.PublicKey);
        var ciphertext = (byte[])encapsulation.Ciphertext.Clone();
        ciphertext[position] ^= 1;

        var secret = Decapsulate(ciphertext);

        secret.Should().Equal(NistAcvpPostQuantumTests.ImplicitRejectionSecret(Recipient.PrivateKey.AsSpan(32), ciphertext));
        secret.Should().NotEqual(encapsulation.GetSharedSecret());
        Decapsulate(ciphertext).Should().Equal(secret, "the same ciphertext always gives the same secret");
    }

    [Fact]
    public void APublicKeyPassedAsTheCiphertext_GivesASecret_AsTheDocsWarn()
    {
        var publicKey = Recipient.PublicKey;
        var expected = NistAcvpPostQuantumTests.ImplicitRejectionSecret(Recipient.PrivateKey.AsSpan(32), publicKey);

        Decapsulate(publicKey).Should().Equal(expected);
        Decapsulate(publicKey).Should().Equal(expected, "the same input always gives the same secret");
    }

    [Fact]
    public void AKeyOfZeros_IsAPublicKey_AndTheCiphertextAloneGivesItsSecret()
    {
        // FIPS 203 accepts the key. FR-25 rule 2 and the docs of Encapsulate tell callers, and this shows that what
        // they say is true. With a zero key, the last 160 bytes of the ciphertext hold the message m and a little
        // noise: 256 numbers of 5 bits, near 16 for a one and near 0 (or 32) for a zero. The secret is G(m ‖ H(key)).
        var key = new byte[1568];
        Generator.FromPublicKey(KeyType.MlKem1024, key).PublicKey.Should().Equal(key);
        KeyType.MlKem1024.IsValidEcPoint(key).Should().BeTrue();

        var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, key);

        var noisy = encapsulation.Ciphertext.AsSpan(1408);
        var message = new byte[32];
        for (var i = 0; i < 256; i++)
        {
            var number = 0;
            for (var bit = 0; bit < 5; bit++)
                number |= (noisy[(5 * i + bit) / 8] >> ((5 * i + bit) % 8) & 1) << bit;
            if (number is > 8 and < 24)
                message[i / 8] |= (byte)(1 << (i % 8));
        }

        Sha3(512, message, Sha3(256, key)).Take(32).Should().Equal(encapsulation.GetSharedSecret());
    }

    private static byte[] Sha3(int bits, params byte[][] parts)
    {
        var digest = new Sha3Digest(bits);
        foreach (var part in parts)
            digest.BlockUpdate(part, 0, part.Length);
        var output = new byte[bits / 8];
        digest.DoFinal(output, 0);
        return output;
    }

    [Fact]
    public void Decapsulate_GivesEachCallerItsOwnArray()
    {
        var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, Recipient.PublicKey);

        var first = Decapsulate(encapsulation.Ciphertext);
        CryptographicOperations.ZeroMemory(first);

        Decapsulate(encapsulation.Ciphertext).Should().Equal(encapsulation.GetSharedSecret());
    }

    // ── What is refused, and which parameter the exception names ──

    [Theory]
    [InlineData(0)]
    [InlineData(32)]   // an X25519 key
    [InlineData(1184)] // ML-KEM-768
    [InlineData(1567)]
    [InlineData(1569)]
    [InlineData(1665)] // a SecP384r1MLKEM1024 key share
    public void Encapsulate_APublicKeyOfAnotherLength_NamesPublicKey(int length)
    {
        FluentActions.Invoking(() => Kem.Encapsulate(KeyType.MlKem1024, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]   // d without z
    [InlineData(63)]
    [InlineData(65)]
    [InlineData(3168)] // the expanded decapsulation key
    public void APrivateKeyOfAnotherLength_NamesPrivateKey(int length)
    {
        FluentActions.Invoking(() => Kem.Decapsulate(KeyType.MlKem1024, new byte[length], new byte[1568]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => Generator.FromPrivateKey(KeyType.MlKem1024, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1088)] // ML-KEM-768
    [InlineData(1567)]
    [InlineData(1569)]
    public void Decapsulate_ACiphertextOfAnotherLength_NamesCiphertext(int length)
    {
        FluentActions.Invoking(() => Kem.Decapsulate(KeyType.MlKem1024, Recipient.PrivateKey, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("ciphertext");
    }

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.P384)]
    [InlineData((KeyType)7)]
    public void AKeyTypeThatIsNotAKem_IsRefusedFirst_NamingKeyType(KeyType keyType)
    {
        // Every other argument is at fault too: the key type is checked before any of them.
        const string message = "is not a key encapsulation (KEM) type. Supported: ML-KEM-1024. (Parameter 'keyType')";

        FluentActions.Invoking(() => Kem.Encapsulate(keyType, []))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType").WithMessage($"Key type {keyType} {message}");
        FluentActions.Invoking(() => Kem.Decapsulate(keyType, [], []))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType").WithMessage($"Key type {keyType} {message}");
    }

    [Theory]
    [InlineData(0, 3328, true)]    // the largest coefficient below the modulus
    [InlineData(0, 3329, false)]
    [InlineData(0, 4095, false)]
    [InlineData(1, 3329, false)]   // the second coefficient shares a byte with the first
    [InlineData(1023, 3328, true)] // the last coefficient
    [InlineData(1023, 3329, false)]
    public void APublicKeyWithACoefficientThatIsTooLarge_IsRefusedByEveryMemberThatTakesOne(int index, int value, bool valid)
    {
        // The right length, and bytes that are a valid key but for one coefficient (FIPS 203 §7.2).
        var publicKey = Recipient.PublicKey;
        SetCoefficient(publicKey, index, value);

        KeyType.MlKem1024.IsValidEcPoint(publicKey).Should().Be(valid);
        Action[] uses =
        [
            () => Kem.Encapsulate(KeyType.MlKem1024, publicKey),
            () => Generator.FromPublicKey(KeyType.MlKem1024, publicKey),
        ];
        foreach (var use in uses)
        {
            if (valid)
                use.Should().NotThrow();
            else
                use.Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey").WithMessage("*FIPS 203 modulus check*");
        }
    }

    // ── KemEncapsulation ──

    [Fact]
    public void AnEncapsulation_HoldsTheArraysItWasGiven_SoClearingTheSecretClearsItEverywhere()
    {
        byte[] ciphertext = [1, 2, 3];
        byte[] secret = [4, 5, 6];
        var encapsulation = new KemEncapsulation(ciphertext, secret);

        encapsulation.Ciphertext.Should().BeSameAs(ciphertext);
        encapsulation.GetSharedSecret().Should().BeSameAs(secret).And.BeSameAs(encapsulation.GetSharedSecret());

        CryptographicOperations.ZeroMemory(encapsulation.GetSharedSecret());
        encapsulation.GetSharedSecret().Should().Equal(0, 0, 0);

        FluentActions.Invoking(() => new KemEncapsulation(null!, secret))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("ciphertext");
        FluentActions.Invoking(() => new KemEncapsulation(ciphertext, null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("sharedSecret");
    }

    [Fact]
    public void SerializingOrPrintingAnEncapsulation_DoesNotWriteTheSecret()
    {
        var encapsulation = new KemEncapsulation([1, 2, 3], [0xA5, 0xA5, 0xA5]);

        JsonSerializer.Serialize(encapsulation).Should().Be("""{"Ciphertext":"AQID"}""");
        JsonSerializer.Serialize(encapsulation, new JsonSerializerOptions { IncludeFields = true })
            .Should().Be("""{"Ciphertext":"AQID"}""");
        encapsulation.ToString().Should().Be("NetCrypto.KemEncapsulation");
        typeof(KemEncapsulation).GetProperties().Select(property => property.Name).Should().Equal("Ciphertext");
    }

    // ── The key model ──

    [Fact]
    public void TheKeyTypeKeepsItsNumber_ClearOfTheTwoRemovedOnes()
    {
        ((int)KeyType.MlKem1024).Should().Be(8);
        Enum.IsDefined((KeyType)6).Should().BeFalse();
        Enum.IsDefined((KeyType)7).Should().BeFalse();
    }

    [Fact]
    public void AGeneratedKey_IsTheSeedAndItsPublicKey()
    {
        using var pair = Generator.Generate(KeyType.MlKem1024);

        pair.PrivateKey.Should().HaveCount(64);
        pair.PublicKey.Should().HaveCount(1568);
        using var restored = Generator.FromPrivateKey(KeyType.MlKem1024, pair.PrivateKey);
        restored.PublicKey.Should().Equal(pair.PublicKey);
    }

    [Fact]
    public void TheProvider_OnlyPassesTheSecretOn_SoNoCopyIsLeftThatTheCallerCannotClear()
    {
        // A copy the provider made would stay in memory after the caller cleared the secret, and no output
        // shows it. So this reads the compiled code: each method may use these members and no others.
        ReferencedBy(nameof(DefaultKemProvider.Encapsulate)).Should().Equal(
            "DefaultKemProvider.RequireKemKeyType", "MlKem1024.Default", "MlKem1024.Encapsulate",
            "ValueTuple`2.Item1", "ValueTuple`2.Item2", "KemEncapsulation..ctor");
        ReferencedBy(nameof(DefaultKemProvider.Decapsulate)).Should().Equal(
            "DefaultKemProvider.RequireKemKeyType", "MlKem1024.Default", "MlKem1024.Decapsulate");

        static IEnumerable<string> ReferencedBy(string method) =>
            RandomSourceWiringTests.Instructions(typeof(DefaultKemProvider).GetMethod(method)!)
                .Where(instruction => instruction.Member is not null)
                .Select(instruction => $"{instruction.Member!.DeclaringType!.Name}.{instruction.Member.Name}");
    }

    [Fact]
    public void TheMultikeyString_IsBase58OfTheRegisteredCodecAndTheKey()
    {
        // 0x120D as an unsigned varint is 8D 24 (multicodec table: mlkem-1024-pub).
        var decoded = NetCid.Multibase.Decode(Recipient.MultibasePublicKey, out var encoding);

        encoding.Should().Be(NetCid.MultibaseEncoding.Base58Btc);
        decoded.Should().Equal([0x8D, 0x24, .. Recipient.PublicKey]);
        Recipient.MultibasePublicKey.Should().HaveLength(2145).And.StartWith("z");
    }

    [Fact]
    public void AnMlKemKey_HasNoJwk_AndTheRefusalSaysSo()
    {
        const string message = "NetCrypto has no JWK form for ML-KEM-1024 keys. (Parameter 'keyType')";
        Action[] conversions =
        [
            () => JwkConverter.ToPublicJwk(KeyType.MlKem1024, Recipient.PublicKey),
            () => JwkConverter.ToPublicJwk(Recipient),
            () => JwkConverter.ToPrivateJwk(Recipient),
            () => Recipient.ToPublicJwk(),
            () => Recipient.ToPrivateJwk(),
        ];

        foreach (var conversion in conversions)
            conversion.Should().ThrowExactly<ArgumentException>().WithParameterName("keyType").WithMessage(message);
    }

    [Fact]
    public void Verify_WithAnMlKemKey_SaysWhatTheKeyIsFor()
    {
        FluentActions.Invoking(() => new DefaultCryptoProvider().Verify(KeyType.MlKem1024, Recipient.PublicKey, [1], new byte[64]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType")
            .WithMessage("ML-KEM-1024 is a key encapsulation algorithm, not a verification algorithm.*");
    }

    private static byte[] Decapsulate(byte[] ciphertext) =>
        Recipient.WithPrivateKey(seed => Kem.Decapsulate(KeyType.MlKem1024, seed, ciphertext));

    // Two 12-bit coefficients in three bytes, low bits first (FIPS 203 ByteEncode12).
    private static void SetCoefficient(byte[] publicKey, int index, int value)
    {
        var at = index / 2 * 3;
        if (index % 2 == 0)
        {
            publicKey[at] = (byte)value;
            publicKey[at + 1] = (byte)(publicKey[at + 1] & 0xF0 | value >> 8);
        }
        else
        {
            publicKey[at + 1] = (byte)(publicKey[at + 1] & 0x0F | (value & 0x0F) << 4);
            publicKey[at + 2] = (byte)(value >> 4);
        }
    }
}
