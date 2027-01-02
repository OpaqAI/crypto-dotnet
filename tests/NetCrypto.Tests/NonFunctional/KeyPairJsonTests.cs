using System.Buffers;
using System.ComponentModel;
using System.Reflection;
using System.Reflection.Emit;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-1, issue #165: System.Text.Json refuses a <see cref="KeyPair"/> in both directions, also inside another object.
/// Before 3.0.0 it wrote the private key in base64. The source generator is covered in
/// NetCrypto.ExternalStore.Tests, which sees only the public API, as a consumer does.
/// </summary>
public class KeyPairJsonTests
{
    private const string WriteRefusal =
        "A KeyPair cannot be written as JSON, because the JSON would contain the private key. For the public key, use " +
        "ToPublicJwk() or PublicKey. To export the private key on purpose, use ToPrivateJwk() or WithPrivateKey. " +
        "An ML-KEM-1024 key has no JWK form.";

    private const string ReadRefusal =
        "A KeyPair cannot be read from JSON. Pass the key type and the private key bytes to " +
        "IKeyGenerator.FromPrivateKey. For JSON that a version before 3.0.0 wrote, follow the 3.0.0 changelog, because " +
        "some key type numbers have changed.";

    private static readonly DefaultKeyGenerator Generator = new();

    private sealed record Holder(int Before, KeyPair? Key);

    private sealed record ObjectHolder(int Before, object Key);

    private sealed class FieldHolder
    {
        public KeyPair? Key;
    }

    // Each entry puts a key pair somewhere else in what is written.
    private static readonly Dictionary<string, Func<KeyPair, object>> WrittenAs = new()
    {
        ["the key pair itself"] = pair => pair,
        ["a property of a record"] = pair => new Holder(1, pair),
        ["a property of type object"] = pair => new ObjectHolder(1, pair),
        ["a property of an anonymous type"] = pair => new { Before = 1, Key = pair },
        ["a record inside a record"] = pair => new ObjectHolder(1, new Holder(1, pair)),
        ["a list"] = pair => new List<KeyPair> { pair },
        ["an array of object"] = pair => new object[] { 1, pair },
        ["a lazy sequence"] = pair => Enumerable.Repeat(pair, 1),
        ["a dictionary value"] = pair => new Dictionary<string, KeyPair> { ["a"] = pair },
        ["a dictionary value of type object"] = pair => new Dictionary<string, object> { ["a"] = pair },
        ["a JsonNode"] = pair => new JsonObject { ["Key"] = JsonValue.Create(pair) },
        ["a public field"] = pair => new FieldHolder { Key = pair },
        ["a tuple"] = pair => (1, pair),
    };

    private static readonly Dictionary<string, Func<JsonSerializerOptions>> Options = new()
    {
        ["fields included"] = () => new() { IncludeFields = true },
        ["web defaults"] = () => new(JsonSerializerDefaults.Web) { IncludeFields = true },
        ["references preserved"] = () => new() { IncludeFields = true, ReferenceHandler = ReferenceHandler.Preserve },
        ["an enum converter"] = () => new() { IncludeFields = true, Converters = { new JsonStringEnumConverter() } },
        ["a resolver modifier"] = () => new()
        {
            IncludeFields = true,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { KeepEveryProperty } },
        },
    };

    // What an application's modifier typically does: it changes how each property is written.
    private static void KeepEveryProperty(JsonTypeInfo type)
    {
        foreach (var property in type.Properties)
            property.ShouldSerialize = static (_, _) => true;
    }

    public static TheoryData<KeyType, string> EveryKeyTypeAndShape()
    {
        var data = new TheoryData<KeyType, string>();
        foreach (var keyType in Enum.GetValues<KeyType>())
            foreach (var shape in WrittenAs.Keys)
                data.Add(keyType, shape);
        return data;
    }

    public static TheoryData<KeyType> EveryKeyType() => new(Enum.GetValues<KeyType>());

    // ------------------------------------------------------------------ the converter itself

    [Theory]
    [InlineData(nameof(KeyPairJsonConverter.Read), ReadRefusal)]
    [InlineData(nameof(KeyPairJsonConverter.Write), WriteRefusal)]
    public void TheCompiledConverter_DoesNothingButThrowAFixedText(string method, string text)
    {
        // Read from the assembly, so it holds for every key pair, every option and every JSON value. The
        // converter does not touch the pair, the writer, the reader or the exception it throws.
        var body = typeof(KeyPairJsonConverter).GetMethod(method)!;
        var instructions = RandomSourceWiringTests.Instructions(body).Where(i => i.OpCode != OpCodes.Nop).ToList();

        instructions.Select(i => i.OpCode).Should().Equal(OpCodes.Ldstr, OpCodes.Newobj, OpCodes.Throw);
        instructions[1].Member.Should().Be(typeof(NotSupportedException).GetConstructor([typeof(string)]));
        var token = BitConverter.ToInt32(body.GetMethodBody()!.GetILAsByteArray()!, instructions[0].Offset + 1);
        body.Module.ResolveString(token).Should().Be(text);

        typeof(KeyPairJsonConverter).GetMembers(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance
                | BindingFlags.Static | BindingFlags.DeclaredOnly).Select(member => member.Name)
            .Should().BeEquivalentTo("Read", "Write", ".ctor");
    }

    // Pairs that no generator makes, which an object initializer allows.
    private static readonly Dictionary<string, Func<KeyPair>> OddPairs = new()
    {
        ["empty keys"] = () => new() { KeyType = KeyType.Ed25519, PublicKey = [], PrivateKey = [] },
        ["a private key of the wrong length"] = () => new()
        {
            KeyType = KeyType.Ed25519, PublicKey = new byte[32], PrivateKey = [.. Enumerable.Range(1, 33).Select(i => (byte)i)],
        },
        ["a key type outside the enum"] = () => new()
        {
            KeyType = (KeyType)6, PublicKey = new byte[32], PrivateKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)],
        },
        ["a disposed pair"] = () => { var pair = Generator.Generate(KeyType.Ed25519); pair.Dispose(); return pair; },
    };

    public static TheoryData<string> EveryPair() =>
        new(Enum.GetNames<KeyType>().Concat(OddPairs.Keys));

    [Theory]
    [MemberData(nameof(EveryPair))]
    public void AnyKeyPair_IsRefusedWithOnlyTheMessage_AndNothingIsWritten(string name)
    {
        using var pair = OddPairs.TryGetValue(name, out var create) ? create() : Generator.Generate(Enum.Parse<KeyType>(name));
        using var writer = new Utf8JsonWriter(new ArrayBufferWriter<byte>());

        HoldsOnly(WriteRefusal, () => new KeyPairJsonConverter().Write(writer, pair, JsonSerializerOptions.Default));

        (writer.BytesPending + writer.BytesCommitted).Should().Be(0);
        FluentActions.Invoking(() => JsonSerializer.Serialize(pair)).Should().ThrowExactly<NotSupportedException>()
            .Which.Message.Should().StartWith(WriteRefusal);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"KeyType":4}""")]
    [InlineData("""{"KeyType":0,"PublicKey":"AQID","PrivateKey":"BAUG"}""")]
    [InlineData("""{"KeyType":0,"PublicKey":null,"PrivateKey":null}""")]
    [InlineData("[]")]
    [InlineData("1")]
    [InlineData("\"some text\"")]
    public void AnyJsonButNull_IsRefusedWithOnlyTheMessage(string json)
    {
        HoldsOnly(ReadRefusal, () =>
        {
            var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(json));
            reader.Read();
            new KeyPairJsonConverter().Read(ref reader, typeof(KeyPair), JsonSerializerOptions.Default);
        });
        FluentActions.Invoking(() => JsonSerializer.Deserialize<KeyPair>(json)).Should().ThrowExactly<NotSupportedException>()
            .Which.Message.Should().StartWith(ReadRefusal);
    }

    private static void HoldsOnly(string message, Action call)
    {
        var error = FluentActions.Invoking(call).Should().ThrowExactly<NotSupportedException>().Which;
        error.Message.Should().Be(message);
        error.InnerException.Should().BeNull();
        error.Data.Count.Should().Be(0);
    }

    [Fact]
    public void KeyPair_NamesTheConverter_WhichIsSealedAndHiddenFromCompletion()
    {
        typeof(KeyPair).GetCustomAttribute<JsonConverterAttribute>()!.ConverterType.Should().Be(typeof(KeyPairJsonConverter));
        typeof(KeyPairJsonConverter).Should().BeSealed()
            .And.BeDecoratedWith<EditorBrowsableAttribute>(hidden => hidden.State == EditorBrowsableState.Never);
    }

    // ------------------------------------------------------------------ writing

    [Theory]
    [MemberData(nameof(EveryKeyTypeAndShape))]
    public void WritingAKeyPair_Throws_AndNoKeyReachesTheOutput(KeyType keyType, string shape)
    {
        using var pair = Generator.Generate(keyType);
        using var other = Generator.Generate(keyType);

        foreach (var (name, create) in Options)
        {
            var (error, written) = Write(WrittenAs[shape](pair), create());

            error.Should().BeOfType<NotSupportedException>($"{shape}, {name}");
            error!.Message.Should().StartWith(WriteRefusal);
            written.Should().NotContain("PrivateKey").And.NotContain("privateKey");
            AssertHoldsNoSecret(written, pair);

            // Equal messages for two different keys, so nothing in the message comes from the key.
            Write(WrittenAs[shape](other), create()).Error!.Message.Should().Be(error.Message);
        }

        static (Exception? Error, string Written) Write(object value, JsonSerializerOptions options)
        {
            var output = new ArrayBufferWriter<byte>();
            using var writer = new Utf8JsonWriter(output);
            var error = Record.Exception(() => JsonSerializer.Serialize(writer, value, options));
            writer.Flush();
            return (error, Encoding.UTF8.GetString(output.WrittenSpan));
        }
    }

    [Theory]
    [MemberData(nameof(EveryKeyType))]
    public async Task EveryWayToWriteAKeyPair_Throws(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);

        Refused(() => JsonSerializer.Serialize(pair));
        Refused(() => JsonSerializer.Serialize(pair, typeof(KeyPair)));
        Refused(() => JsonSerializer.Serialize<object>(pair));
        Refused(() => JsonSerializer.SerializeToUtf8Bytes(pair));
        Refused(() => JsonSerializer.SerializeToNode(pair));
        Refused(() => JsonSerializer.SerializeToElement(pair));
        Refused(() => JsonSerializer.SerializeToDocument(pair));
        using var stream = new MemoryStream();
        (await FluentActions.Awaiting(() => JsonSerializer.SerializeAsync(stream, new Holder(1, pair)))
            .Should().ThrowExactlyAsync<NotSupportedException>()).Which.Message.Should().StartWith(WriteRefusal);
        AssertHoldsNoSecret(Encoding.UTF8.GetString(stream.ToArray()), pair);

        static void Refused(Func<object?> call) =>
            FluentActions.Invoking(call).Should().ThrowExactly<NotSupportedException>()
                .Which.Message.Should().StartWith(WriteRefusal);
    }

    // ------------------------------------------------------------------ reading

    [Theory]
    [MemberData(nameof(EveryKeyType))]
    public void ReadingAKeyPair_Throws_WithTheSameMessageForEveryKey(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);
        using var other = Generator.Generate(keyType);
        string json = JsonBefore3(pair), otherJson = JsonBefore3(other);

        foreach (var (name, create) in Options)
        {
            var options = create();
            Refused<KeyPair>("{0}");
            Refused<Holder>("""{{"Before":1,"Key":{0}}}""");
            Refused<FieldHolder>("""{{"Key":{0}}}""");
            Refused<List<KeyPair>>("[{0}]");
            Refused<KeyPair[]>("[{0}]");
            Refused<Dictionary<string, KeyPair>>("""{{"a":{0}}}""");

            void Refused<T>(string format)
            {
                var error = Read(json);
                error.Should().BeOfType<NotSupportedException>($"{typeof(T)}, {name}");
                error!.Message.Should().StartWith(ReadRefusal);
                Read(otherJson)!.Message.Should().Be(error.Message);

                Exception? Read(string pairJson) => Record.Exception(
                    () => JsonSerializer.Deserialize<T>(string.Format(null, format, pairJson), options));
            }
        }

        FluentActions.Invoking(() => JsonNode.Parse(json).Deserialize<KeyPair>())
            .Should().ThrowExactly<NotSupportedException>().Which.Message.Should().StartWith(ReadRefusal);
    }

    // ------------------------------------------------------------------ where System.Text.Json does not ask

    [Theory]
    [MemberData(nameof(EveryKeyType))]
    public void AKeyPairAsADictionaryKey_IsRefusedBySystemTextJsonItself(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);
        var error = FluentActions.Invoking(() => JsonSerializer.Serialize(new Dictionary<KeyPair, int> { [pair] = 1 }))
            .Should().ThrowExactly<NotSupportedException>().Which;
        AssertHoldsNoSecret(error.ToString(), pair);
        FluentActions.Invoking(() => JsonSerializer.Deserialize<Dictionary<KeyPair, int>>("""{"a":1}"""))
            .Should().ThrowExactly<NotSupportedException>();
    }

    [Fact]
    public void DeclaredAsIDisposable_OrInAFieldThatIsNotIncluded_TheKeyPairIsLeftOut()
    {
        // System.Text.Json goes by the declared type, and by default ignores fields, which a tuple has too. So it
        // never calls the converter here. There is no error, and no key either.
        using var pair = Generator.Generate(KeyType.Ed25519);

        JsonSerializer.Serialize<IDisposable>(pair).Should().Be("{}");
        JsonSerializer.Serialize(new List<IDisposable> { pair }).Should().Be("[{}]");
        JsonSerializer.Serialize((1, pair)).Should().Be("{}");
        JsonSerializer.Serialize(new FieldHolder { Key = pair }).Should().Be("{}");
    }

    private sealed class GetOnlyHolder
    {
        public KeyPair Key { get; } = Generator.Generate(KeyType.Ed25519);
    }

    private sealed class ConstructorHolder(KeyPair key)
    {
        public KeyPair Key { get; } = key;
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"KeyType":4,"PublicKey":"AQID","PrivateKey":"BAUG"}""")]
    public void ReadingAGetOnlyProperty_ThatNothingFills_IsSkipped_AndTheObjectKeepsItsOwnKeyPair(string pairJson)
    {
        var holder = JsonSerializer.Deserialize<GetOnlyHolder>($$"""{"Key":{{pairJson}}}""")!;

        using var own = holder.Key;
        own.KeyType.Should().Be(KeyType.Ed25519);
        own.PublicKey.Should().HaveCount(32);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"KeyType":4,"PublicKey":"AQID","PrivateKey":"BAUG"}""")]
    public void ReadingAGetOnlyProperty_ThatAConstructorParameterFills_IsRefused(string pairJson)
    {
        // The property has no setter here either, but System.Text.Json reads the value for the constructor.
        FluentActions.Invoking(() => JsonSerializer.Deserialize<ConstructorHolder>($$"""{"Key":{{pairJson}}}"""))
            .Should().ThrowExactly<NotSupportedException>()
            .Which.Message.Should().StartWith(ReadRefusal).And.Contain("Path: $.Key |");
    }

    // ------------------------------------------------------------------ what still works

    [Fact]
    public void AMissingKeyPair_IsStillWrittenAndReadAsNull()
    {
        // System.Text.Json does not call the converter for null, and there is no key to protect.
        JsonSerializer.Serialize(new Holder(1, null)).Should().Be("""{"Before":1,"Key":null}""");
        JsonSerializer.Deserialize<Holder>("""{"Before":1,"Key":null}""").Should().Be(new Holder(1, null));
        JsonSerializer.Deserialize<KeyPair>("null").Should().BeNull();
    }

    [Fact]
    public void AnApplicationsOwnConverter_ComesFirst_AsTheDocsSay()
    {
        using var pair = Generator.Generate(KeyType.Ed25519);
        var options = new JsonSerializerOptions { Converters = { new PublicHalfConverter() } };

        JsonSerializer.Serialize(new Holder(1, pair), options)
            .Should().Be($$"""{"Before":1,"Key":"{{pair.MultibasePublicKey}}"}""");
        JsonSerializer.Serialize(new HolderWithItsOwnConverter { Key = pair })
            .Should().Be($$"""{"Key":"{{pair.MultibasePublicKey}}"}""");
    }

    private sealed class HolderWithItsOwnConverter
    {
        [JsonConverter(typeof(PublicHalfConverter))]
        public required KeyPair Key { get; init; }
    }

    private sealed class PublicHalfConverter : JsonConverter<KeyPair>
    {
        public override KeyPair Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException();

        public override void Write(Utf8JsonWriter writer, KeyPair value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.MultibasePublicKey);
    }

    // ------------------------------------------------------------------ the other types that hold a secret

    [Theory]
    [MemberData(nameof(EveryKeyType))]
    public async Task NoOtherTypeThatHoldsAPrivateKey_WritesIt(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("test"), Generator, new DefaultCryptoProvider());
        var operation = new KeyOperationId("import");
        var imported = await store.ImportAsync(
            new KeyImportRequest(operation, "alias", TransferableKeyMaterial.FromKeyPair(pair)));
        using var material = TransferableKeyMaterial.FromKeyPair(pair);

        List<object> holders =
        [
            new KeyPairSigner(pair, new DefaultCryptoProvider(), ownsKeyPair: false),
            material,
            new KeyImportRequest(operation, "alias", material),
            store,
            backend,
            imported,
            (await store.GetMutationOutcomeAsync(KeyMutationKind.Import, operation))!,
        ];
        var signing = (await store.GetCapabilitiesAsync()).Capabilities
            .FirstOrDefault(c => c.KeyType == keyType && c.Operation == KeyStoreOperation.Sign);
        if (signing?.Algorithm is { } algorithm)
            holders.Add(await store.CreateSignerAsync("alias", imported.Info.InstanceId, algorithm));

        // Control: the search finds the key when it is there.
        FluentActions.Invoking(() => AssertHoldsNoSecret(JsonBefore3(pair), pair)).Should().Throw<Exception>();

        foreach (var holder in holders)
        {
            var json = JsonSerializer.Serialize(holder, new JsonSerializerOptions { IncludeFields = true });
            AssertHoldsNoSecret(json, pair);
        }
    }

    [Fact]
    public void KeyPairPrivateKey_IsTheOnlyPublicPropertyThatReturnsASecret()
    {
        // System.Text.Json writes what public properties return. If this fails for a new property, decide
        // whether its bytes are secret. If they are, put them behind a method, as KemEncapsulation does.
        string[] bytes =
            [.. from type in typeof(KeyPair).Assembly.GetExportedTypes()
                from property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                where property.PropertyType == typeof(byte[]) || property.PropertyType == typeof(JsonWebKey)
                    || property.PropertyType.IsGenericType
                        && property.PropertyType.GetGenericArguments().Contains(typeof(byte))
                select $"{type.Name}.{property.Name}"];

        bytes.Should().BeEquivalentTo(
            "KeyPair.PrivateKey",
            // Public keys.
            "KeyPair.PublicKey", "KeyPairSigner.PublicKey", "KeyInstanceSigner.PublicKey", "ISigner.PublicKey",
            "IRecoverableDigestSigner.PublicKey", "PublicKeyReference.PublicKey", "StoredKeyInfo.PublicKey",
            "TransferableKeyMaterial.PublicKey", "KeyAgreementRequest.PeerPublicKey",
            // What the caller asked to have signed or decapsulated, and results that are meant to be sent.
            "KeySignRequest.Data", "KeySignDigestRequest.Digest32", "KeyDecapsulateRequest.Ciphertext",
            "KemEncapsulation.Ciphertext", "RecoverableSignature.Signature64");

        // The types that hold a secret, with every property they have, so that one which returns it as text is
        // noticed too.
        Properties<KeyPair>().Should().BeEquivalentTo("KeyType", "PublicKey", "PrivateKey", "MultibasePublicKey");
        Properties<KeyPairSigner>().Should().BeEquivalentTo("KeyType", "PublicKey", "MultibasePublicKey");
        Properties<TransferableKeyMaterial>().Should().BeEquivalentTo("KeyType", "PublicKey", "IsConsumed");
        Properties<KemEncapsulation>().Should().BeEquivalentTo("Ciphertext");
        Properties<InMemoryKeyStoreBackend>().Should().BeEmpty();
        Properties<CapableInMemoryKeyStore>().Should().BeEquivalentTo("NamespaceId");

        static IEnumerable<string> Properties<T>() => typeof(T).GetProperties().Select(property => property.Name);
    }

    // ------------------------------------------------------------------ helpers

    // What every version before 3.0.0 wrote for a pair, except that 2.x had other numbers for some key types.
    private static string JsonBefore3(KeyPair pair) => JsonSerializer.Serialize(
        new { pair.KeyType, pair.PublicKey, pair.PrivateKey, pair.MultibasePublicKey });

    private static void AssertHoldsNoSecret(string text, KeyPair pair)
    {
        var secret = pair.PrivateKey;
        string[] encodings =
        [
            Convert.ToBase64String(secret),
            Convert.ToBase64String(secret).Replace("+", "\\u002B"),
            Base64Url.Encode(secret),
            string.Join(",", secret),
        ];
        text.Should().NotContainAny(encodings);
        text.Should().NotContainEquivalentOf(Convert.ToHexString(secret));
    }
}
