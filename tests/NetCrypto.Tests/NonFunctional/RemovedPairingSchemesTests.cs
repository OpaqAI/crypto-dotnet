using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// Issue #151: 3.0.0 removed plain BLS12-381 signatures and every BBS scheme. A BLS12-381 key from
/// outside (a multicodec, a Multikey, a JWK, raw bytes, a number that used to be its key type, an
/// algorithm id) gets the error any unsupported key gets, on every path that takes a key in.
/// </summary>
/// <remarks>
/// The inputs are literals, not names from the library or from NetCid, so the tests keep asking
/// the same question whatever those packages rename. The keys are genuine: version 2.0.0 accepted
/// them (private scalar 0x01..0x20), so nothing but the key type is wrong with them.
/// </remarks>
public class RemovedPairingSchemesTests
{
    private const ulong G1Codec = 0xEA;
    private const ulong G2Codec = 0xEB;

    private const string G1PublicKeyHex =
        "96A20BB9485FF6D8950955A629E8043A43775968AC133EB7B19C5F0389A2253676ABDD6C86C7B68D38A1B7F6AF8650E7";

    private const string G2PublicKeyHex =
        "8107AAD1D722B74D1955F000F764B907AEBC9FD0003CDC0DB16CE57028E0417257ABC93CDBD29BBEAE81D85C29DF2C42" +
        "00C75B6ACD7E2AD2ED48092947C7659D3FD7C5DAE9340F1ED804B73417AAAF06F6BF985C8FF49C103482B606BF57042F";

    private const string G1Multikey = "z3tEFRqdN18CK1YLvPtiJhLMx27hC2hAsby95eo5Lo2TP9DdiTAsmRxTXH9PKRTo1du57U";

    private const string G2Multikey =
        "zUC71HWXKCaok2SPibjvT65oPv5wq1VRbLfnBUHEURqMPDcYWEs1xPKCAjRsJr5YdJ1S2vbRZKmmBJpE8v2sijqpoENLPUKg" +
        "ATAXtkohkpTxmcF4SW6vhiuQj7Ke9xP8yYKDbVp";

    private static readonly DefaultKeyGenerator Generator = CapableStoreTestSupport.KeyGenerator;
    private static readonly DefaultCryptoProvider Crypto = CapableStoreTestSupport.CryptoProvider;

    private static byte[] Scalar() => Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    // ------------------------------------------------------------------ multicodec and Multikey

    [Theory]
    [InlineData(G1Codec, "Unknown multicodec: 0xEA (Parameter 'codec')")]
    [InlineData(G2Codec, "Unknown multicodec: 0xEB (Parameter 'codec')")]
    [InlineData(0xFFFFUL, "Unknown multicodec: 0xFFFF (Parameter 'codec')")] // control: a code nobody supports
    public void FromMulticodec_RefusesTheRemovedCodes_AsItRefusesAnyUnknownCode(ulong codec, string message)
    {
        FluentActions.Invoking(() => KeyTypeExtensions.FromMulticodec(codec))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("codec")
            .Which.Message.Should().Be(message);
    }

    [Theory]
    [InlineData(G1Multikey, G1Codec, G1PublicKeyHex)]
    [InlineData(G2Multikey, G2Codec, G2PublicKeyHex)]
    public void AMultikeyOfARemovedType_DecodesInNetCid_AndIsRefusedByNetCrypto(string multikey, ulong codec, string publicKeyHex)
    {
        // NetCid still decodes both strings, so a caller reaches NetCrypto with a well-formed key
        // and the refusal has to come from here.
        Multikey.TryDecode(multikey, out var decodedCodec, out var publicKey).Should().BeTrue();
        decodedCodec.Should().Be(codec);
        Convert.ToHexString(publicKey!).Should().Be(publicKeyHex);

        FluentActions.Invoking(() => KeyTypeExtensions.FromMulticodec(decodedCodec))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("codec");
    }

    // ------------------------------------------------------------------ JWK

    public static TheoryData<string, string, bool> JwkSpellings()
    {
        var data = new TheoryData<string, string, bool>();
        foreach (var kty in new[] { "OKP", "EC" })
            foreach (var crv in new[] { "BLS12381G1", "BLS12381G2", "Bls12381G1", "Bls12381G2", "bls12381g1", "BLS12-381", "BLS12381_G1", "BLS12381_G2" })
                foreach (var withPrivateKey in new[] { false, true })
                    data.Add(kty, crv, withPrivateKey);
        return data;
    }

    [Theory]
    [MemberData(nameof(JwkSpellings))]
    public void ExtractPublicKey_RefusesEverySpellingOfTheRemovedCurves_AsItRefusesAnyUnsupportedCurve(
        string kty, string crv, bool withPrivateKey)
    {
        // The key is genuine for its curve (G1 or G2), so a converter that still knew the curve
        // would return it. "no-such-curve" shows what an unsupported curve gets.
        var refused = Refuse(crv);
        var control = Refuse("no-such-curve");

        refused.ParamName.Should().Be("jwk");
        refused.InnerException.Should().BeNull();
        refused.Message.Should().Be(control.Message).And.NotContainEquivalentOf("12381", "no message repeats the JWK's text or offers the curve");

        ArgumentException Refuse(string curve)
        {
            var publicKey = Convert.FromHexString(crv.EndsWith('2') ? G2PublicKeyHex : G1PublicKeyHex);
            var jwk = new JsonWebKey
            {
                Kty = kty,
                Crv = curve,
                X = Base64Url(publicKey),
                Y = kty == "EC" ? Base64Url(publicKey) : null,
                D = withPrivateKey ? Base64Url(Scalar()) : null,
            };
            return FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
                .Should().ThrowExactly<ArgumentException>($"{kty}/{curve}").Which;
        }
    }

    private static string Base64Url(byte[] bytes) =>
        Multibase.Encode(bytes, MultibaseEncoding.Base64Url, includePrefix: false);

    // ------------------------------------------------------------------ the numbers the key types had

    /// <summary>
    /// 6 was the G2 key type and is undefined now. 7 was P-521, and is undefined because the removal
    /// moved P-521 to 5: a key persisted under either number is refused rather than read as another
    /// type.
    /// </summary>
    public static TheoryData<int, string> RetiredNumbersOnEveryEntryPoint()
    {
        var data = new TheoryData<int, string>();
        foreach (var number in new[] { 6, 7 })
            foreach (var name in EntryPoints.Keys)
                data.Add(number, name);
        return data;
    }

    // Every public path that takes a key type, with key material or to ask for a key. The material is
    // the genuine G2 key, which is what a 2.0.0 caller would have passed with 6. A store import is not
    // listed because it takes a TransferableKeyMaterial, and the two ways to build one are. The other
    // method that takes a key type, KeyStoreCapabilitySet.Find, answers null and has its own test.
    private static readonly IReadOnlyDictionary<string, Func<KeyType, Task>> EntryPoints = new Dictionary<string, Func<KeyType, Task>>
    {
        ["GetMulticodec"] = t => Run(() => t.GetMulticodec()),
        ["IsValidKeyLength"] = t => Run(() => t.IsValidKeyLength(96)),
        ["IsValidEcPoint"] = t => Run(() => t.IsValidEcPoint(G2())),
        ["NormalizeToCompressed"] = t => Run(() => t.NormalizeToCompressed(G2())),
        ["ToUncompressed"] = t => Run(() => t.ToUncompressed(G2())),
        ["Generate"] = t => Run(() => Generator.Generate(t)),
        ["FromPrivateKey"] = t => Run(() => Generator.FromPrivateKey(t, Scalar())),
        ["FromPublicKey"] = t => Run(() => Generator.FromPublicKey(t, G2())),
        ["Sign"] = t => Run(() => Crypto.Sign(t, Scalar(), [1])),
        ["Sign with a format"] = t => Run(() => Crypto.Sign(t, Scalar(), [1], EcdsaSignatureFormat.IeeeP1363)),
        ["Verify"] = t => Run(() => Crypto.Verify(t, G2(), [1], new byte[48])),
        ["Verify with a format"] = t => Run(() => Crypto.Verify(t, G2(), [1], new byte[48], EcdsaSignatureFormat.IeeeP1363)),
        ["DeriveSharedSecret"] = t => Run(() => Crypto.DeriveSharedSecret(t, Scalar(), G2())),
        ["ToPublicJwk"] = t => Run(() => JwkConverter.ToPublicJwk(t, G2())),
        ["ToPublicJwk of a pair"] = t => Run(() => JwkConverter.ToPublicJwk(PairOf(t))),
        ["ToPrivateJwk"] = t => Run(() => JwkConverter.ToPrivateJwk(PairOf(t))),
        ["TransferableKeyMaterial.FromRawKey"] = t => Run(() => TransferableKeyMaterial.FromRawKey(t, G2(), Scalar())),
        ["TransferableKeyMaterial.FromKeyPair"] = t => Run(() => TransferableKeyMaterial.FromKeyPair(PairOf(t))),
        ["KeyPair.MultibasePublicKey"] = t => Run(() => PairOf(t).MultibasePublicKey),
        ["PublicKeyReference.MultibasePublicKey"] = t => Run(() => new PublicKeyReference { KeyType = t, PublicKey = G2() }.MultibasePublicKey),
        ["StoredKeyInfo.MultibasePublicKey"] = t => Run(() => InfoOf(t, G2()).MultibasePublicKey),
        ["EcPointValidator.EnsureOnCurve"] = t => Run(() => { EcPointValidator.EnsureOnCurve(t, G2()[..48], G2()[48..]); return null; }),
        ["KeyPairSigner.SignAsync"] = async t =>
        {
            using var signer = new KeyPairSigner(PairOf(t), Crypto);
            await signer.SignAsync(new byte[] { 1 });
        },
        ["KeyInstanceSigner"] = t => Run(() =>
        {
            using var store = CapableStoreTestSupport.NewStore();
            return new KeyInstanceSigner(store, InfoOf(t, G2()),
                new KeyStoreCapability(KeyType.P521, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es512P1363, 1024));
        }),
        ["KeyStoreCapability"] = t => Run(() => new KeyStoreCapability(t, KeyStoreOperation.Generate, null, 1)),
        ["KeyStoreCapability.KeyType"] = t => Run(() =>
            new KeyStoreCapability(KeyType.P521, KeyStoreOperation.Generate, null, 1) with { KeyType = t }),
        ["KeyGenerateRequest"] = t => Run(() => new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", t)),
        ["ICapableKeyStore.GenerateAsync"] = async t =>
        {
            using var store = CapableStoreTestSupport.NewStore();
            await store.GenerateAsync(CapableStoreTestSupport.GenerateRequestBypassingValidation("k", t));
        },
    };

    private static byte[] G2() => Convert.FromHexString(G2PublicKeyHex);

    private static StoredKeyInfo InfoOf(KeyType keyType, byte[] publicKey) =>
        new() { Alias = "k", InstanceId = new KeyInstanceId("i"), KeyType = keyType, PublicKey = publicKey };

    private static KeyPair PairOf(KeyType keyType) => new() { KeyType = keyType, PublicKey = G2(), PrivateKey = Scalar() };

    private static Task Run(Func<object?> call)
    {
        call();
        return Task.CompletedTask;
    }

    [Theory]
    [MemberData(nameof(RetiredNumbersOnEveryEntryPoint))]
    public async Task ARetiredKeyTypeNumber_GetsTheErrorOfAnyUndefinedKeyType(int number, string entryPoint)
    {
        Enum.IsDefined((KeyType)number).Should().BeFalse();

        var refused = await Refuse((KeyType)number);
        var control = await Refuse((KeyType)4321); // never a key type

        refused.GetType().Should().Be(typeof(ArgumentException));
        refused.ParamName.Should().NotBeNullOrEmpty().And.Be(control.ParamName);
        refused.InnerException.Should().BeNull();
        refused.Message.Should().Be(control.Message.Replace("4321", number.ToString()));

        async Task<ArgumentException> Refuse(KeyType keyType) =>
            (await FluentActions.Awaiting(() => EntryPoints[entryPoint](keyType))
                .Should().ThrowAsync<ArgumentException>($"{entryPoint} with {(int)keyType}")).Which;
    }

    [Fact]
    public void ANumberThatWasTheG1KeyType_IsP521Now_AndRefusesAG1Key()
    {
        // 5 is the one number that changed meaning instead of becoming undefined. A G1 key
        // persisted as 5 must be refused on its length wherever the key is used or imported.
        const KeyType five = (KeyType)5;
        five.Should().Be(KeyType.P521);
        var publicKey = Convert.FromHexString(G1PublicKeyHex);

        Refused(() => Generator.FromPublicKey(five, publicKey), "publicKey");
        Refused(() => Generator.FromPrivateKey(five, Scalar()), "privateKey");
        Refused(() => TransferableKeyMaterial.FromRawKey(five, publicKey, Scalar()), "publicKey");
        Refused(() => JwkConverter.ToPublicJwk(five, publicKey), "publicKey");
        Refused(() => Crypto.Sign(five, Scalar(), [1]), "privateKey");
        Refused(() => Crypto.Verify(five, publicKey, [1], new byte[96]), "publicKey");
        Refused(() => Crypto.DeriveSharedSecret(five, Scalar(), publicKey), "privateKey");
        using var store = CapableStoreTestSupport.NewStore();
        Refused(() => new KeyInstanceSigner(store, InfoOf(five, publicKey),
            new KeyStoreCapability(five, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es512P1363, 1024)), "info");

        static void Refused(Func<object?> call, string parameterName) =>
            FluentActions.Invoking(call).Should().ThrowExactly<ArgumentException>().WithParameterName(parameterName);
    }

    [Fact]
    public void AG1KeyReadBackAsP521_IsEncodedAsHeld_AndTheResultIsNotAMultikey()
    {
        // MultibasePublicKey encodes the key an object holds without checking it, as its
        // documentation says, so this one path does not refuse. The string it gives names P-521 over
        // 48 bytes. What a reader of that string relies on is that it decodes to no key at all.
        const KeyType five = (KeyType)5;
        var publicKey = Convert.FromHexString(G1PublicKeyHex);
        using var pair = new KeyPair { KeyType = five, PublicKey = publicKey, PrivateKey = Scalar() };

        string[] encoded =
        [
            pair.MultibasePublicKey,
            new PublicKeyReference { KeyType = five, PublicKey = publicKey }.MultibasePublicKey,
            InfoOf(five, publicKey).MultibasePublicKey,
        ];

        encoded.Distinct().Should().ContainSingle().Which.Should().NotBe(G1Multikey);
        Multikey.TryDecode(encoded[0], out _, out _).Should().BeFalse();
    }

    // What the published 2.0.0 package writes, with System.Text.Json's defaults, for a request to
    // generate a G1 key.
    private const string G1GenerateRequestFrom2x = """{"OperationId":{"Value":"test"},"Alias":"test","KeyType":5}""";

    // What 2.0.0 writes for the capability to sign a digest with a secp256k1 key.
    private const string SignDigestCapabilityFrom2x = """{"KeyType":4,"Operation":5,"Algorithm":null,"MaxInputBytes":32}""";

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // the default string converter writes names and still accepts numbers
    public async Task AG1GenerateRequestFrom2x_ReadWithALenientReader_CreatesAP521Key(bool stringConverter)
    {
        // A generate request holds no key, so there is no length to refuse: the one place where the
        // number 5 turns into a working key of another type. The changelog warns about it. If this
        // test starts to fail, that warning has to change too.
        var options = new JsonSerializerOptions();
        if (stringConverter)
            options.Converters.Add(new JsonStringEnumConverter());

        var request = JsonSerializer.Deserialize<KeyGenerateRequest>(G1GenerateRequestFrom2x, options)!;

        request.KeyType.Should().Be(KeyType.P521);
        using var store = CapableStoreTestSupport.NewStore();
        (await store.GenerateAsync(request)).Info.KeyType.Should().Be(KeyType.P521);
    }

    [Fact]
    public void TheReaderTheChangelogRecommends_RefusesOldNumbers_AndReadsConvertedData()
    {
        // One set of options for everything a migrating caller reads. A converter for every enum
        // would also refuse the number in the capability's Operation, which needs no conversion.
        var options = new JsonSerializerOptions
        {
            Converters = { new JsonStringEnumConverter<KeyType>(allowIntegerValues: false) },
        };

        // Left over from 2.x: refused, also when the number is written as text.
        Refused<KeyGenerateRequest>(G1GenerateRequestFrom2x, "$.KeyType");
        Refused<KeyGenerateRequest>(G1GenerateRequestFrom2x.Replace(":5}", ":\"5\"}"), "$.KeyType");
        Refused<KeyStoreCapability>(SignDigestCapabilityFrom2x, "$.KeyType");

        // Converted with the 2.x numbers, as the changelog says: 4 is Secp256k1.
        var converted = SignDigestCapabilityFrom2x.Replace("\"KeyType\":4", "\"KeyType\":\"Secp256k1\"");
        JsonSerializer.Deserialize<KeyStoreCapability>(converted, options).Should().Be(
            new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.SignDigest, null, 32));

        // Written by 3.0.0 with the same options: a name, which reads back.
        var named = JsonSerializer.Serialize(
            new KeyGenerateRequest(new KeyOperationId("test"), "test", KeyType.P521), options);
        named.Should().Contain("\"KeyType\":\"P521\"");
        JsonSerializer.Deserialize<KeyGenerateRequest>(named, options)!.KeyType.Should().Be(KeyType.P521);

        void Refused<T>(string json, string path) =>
            FluentActions.Invoking(() => JsonSerializer.Deserialize<T>(json, options))
                .Should().ThrowExactly<JsonException>().Which.Path.Should().Be(path);
    }

    // ------------------------------------------------------------------ the key store

    [Fact]
    public void ASignDigestCapabilityFrom2x_KeepsItsMeaning()
    {
        // secp256k1 users never touched the removed operations, so their stored capabilities must
        // still load.
        JsonSerializer.Deserialize<KeyStoreCapability>(SignDigestCapabilityFrom2x).Should().Be(
            new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.SignDigest, null, 32));
    }

    [Theory]
    [InlineData(4)] // was the plain multi-message signing operation
    [InlineData(6)] // was the blind-signing operation
    [InlineData(7)] // was the pseudonym-signing operation
    public void ARetiredOperationNumber_GetsTheErrorOfAnyUndefinedOperation(int number)
    {
        const KeyStoreOperation never = (KeyStoreOperation)4321;
        var valid = new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.Generate, null, 32);

        Same(operation => new KeyStoreCapability(KeyType.Secp256k1, operation, null, 32));
        Same(operation => valid with { Operation = operation });
        new KeyStoreCapabilitySet("r", [valid]).Find(KeyType.Secp256k1, (KeyStoreOperation)number).Should().BeNull();

        void Same(Func<KeyStoreOperation, object> call)
        {
            var refused = Refuse((KeyStoreOperation)number);
            var control = Refuse(never);
            refused.ParamName.Should().Be("Operation").And.Be(control.ParamName);
            refused.Message.Should().Be(control.Message.Replace("4321", number.ToString()));

            ArgumentException Refuse(KeyStoreOperation operation) => FluentActions.Invoking(() => call(operation))
                .Should().ThrowExactly<ArgumentException>($"operation {(int)operation}").Which;
        }
    }

    [Theory]
    [InlineData(6)]
    [InlineData(7)]
    public async Task FindingARetiredKeyTypeNumber_FindsNothing(int number)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = await store.GetCapabilitiesAsync();

        foreach (var capability in capabilities.Capabilities)
            capabilities.Find((KeyType)number, capability.Operation, capability.Algorithm).Should().BeNull();
    }

    public static TheoryData<string> RemovedAlgorithmIds() => new(
        "bls12381g1-basic", "bls12381g2-basic", "bbs-bls12381-sha256",
        "bbs-blind-bls12381-sha256-draft05", "bbs-nym-bls12381-sha256-draft05");

    [Theory]
    [MemberData(nameof(RemovedAlgorithmIds))]
    public async Task TheStore_NeitherAdvertisesNorAcceptsARemovedAlgorithmId(string id)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var algorithm = new KeyStoreAlgorithmId(id);

        (await store.GetCapabilitiesAsync()).Capabilities.Should().NotContain(c => c.Algorithm == algorithm);

        foreach (var keyType in Enum.GetValues<KeyType>())
        {
            var (alias, instanceId) = await store.SeedAsync($"k-{keyType}", keyType);

            await ShouldBeUnsupported(() => store.SignAsync(new KeySignRequest(alias, instanceId, algorithm, new byte[] { 1 })));
            await ShouldBeUnsupported(() => store.CreateSignerAsync(alias, instanceId, algorithm));
            await ShouldBeUnsupported(() => store.DeriveSharedSecretAsync(new KeyAgreementRequest(alias, instanceId, algorithm, new byte[32])));
        }

        static async Task ShouldBeUnsupported(Func<Task> call) =>
            (await call.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    // ------------------------------------------------------------------ the built assembly

    [Fact]
    public void TheBuiltAssembly_HasNoPairingType_NoPairingBackend_AndNoNativeImport()
    {
        // By name, against the compiled assembly, so a type or member that came back under any of
        // these names fails here, public or internal.
        var assembly = typeof(KeyType).Assembly;
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance
            | BindingFlags.Static | BindingFlags.DeclaredOnly;
        string[] removed = ["bls", "bbs", "pseudonym", "holderbinding", "pairing"];

        var names = assembly.GetTypes()
            .SelectMany(type => type.GetMembers(all).Select(member => $"{type.FullName}.{member.Name}").Append(type.FullName!))
            .ToArray();
        names.Should().Contain("NetCrypto.KeyType.P521", "precondition: the sweep sees members");
        names.Where(name => removed.Any(word => name.Contains(word, StringComparison.OrdinalIgnoreCase)))
            .Should().BeEmpty();

        assembly.GetReferencedAssemblies().Select(reference => reference.Name).Should()
            .Contain("NSec.Cryptography", "precondition: references are listed")
            .And.NotContain(name => name!.StartsWith("Nethermind", StringComparison.Ordinal));

        assembly.GetTypes().SelectMany(type => type.GetMethods(all))
            .Where(method => method.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
            .Should().BeEmpty("NetCrypto itself imports no native library");
    }
}
