using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using FluentAssertions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace NetCrypto.ExternalStore.Tests
{
    using JsonContexts;

    /// <summary>
    /// Issue #165, as a consumer's project sees it. System.Text.Json's source generator runs in this project,
    /// which has no access to NetCrypto's internals. With an internal converter the contexts below do not compile,
    /// and in the cases marked "silent" the key pair would be left out of the JSON without an error.
    /// </summary>
    public class KeyPairJsonFromAnotherProjectTests
    {
        private static readonly DefaultKeyGenerator Generator = new();

        public static TheoryData<KeyType> EveryKeyType() => new(Enum.GetValues<KeyType>());

        private static JsonSerializerOptions Combined(JsonSerializerContext context) => new()
        {
            TypeInfoResolver = JsonTypeInfoResolver.Combine(context, new DefaultJsonTypeInfoResolver()),
        };

        [Theory]
        [MemberData(nameof(EveryKeyType))]
        public void AGeneratedContext_RefusesToWriteAKeyPair(KeyType keyType)
        {
            using var pair = Generator.Generate(keyType);
            var holder = new KeyHolder(1, pair);

            Refused(() => JsonSerializer.Serialize(pair, KeyContext.Default.KeyPair));
            Refused(() => JsonSerializer.Serialize(pair, KeyContext.Default.Options));
            Refused(() => JsonSerializer.Serialize(pair, typeof(KeyPair), KeyContext.Default));
            Refused(() => JsonSerializer.Serialize(holder, KeyContext.Default.KeyHolder));
            Refused(() => JsonSerializer.Serialize(holder, KeyContext.Default.Options));
            Refused(() => JsonSerializer.Serialize([pair], KeyContext.Default.ListKeyPair));
            Refused(() => JsonSerializer.Serialize(new() { ["a"] = pair }, KeyContext.Default.DictionaryStringKeyPair));
            Refused(() => JsonSerializer.Serialize(holder, Combined(KeyContext.Default)));             // silent
            Refused(() => JsonSerializer.Serialize(holder, WriteOnlyKeyContext.Default.KeyHolder));    // silent
            Refused(() => JsonSerializer.Serialize(holder, Combined(WriteOnlyKeyContext.Default)));    // silent

            static void Refused(Func<string> write) =>
                FluentActions.Invoking(write).Should().ThrowExactly<NotSupportedException>()
                    .Which.Message.Should().StartWith("A KeyPair cannot be written as JSON, ");
        }

        [Theory]
        [MemberData(nameof(EveryKeyType))]
        public void AGeneratedContext_RefusesToReadAKeyPair(KeyType keyType)
        {
            using var pair = Generator.Generate(keyType);
            var json = JsonSerializer.Serialize(new { pair.KeyType, pair.PublicKey, pair.PrivateKey });
            var holderJson = $$"""{"Before":1,"Key":{{json}}}""";

            Refused(() => JsonSerializer.Deserialize(json, KeyContext.Default.KeyPair));
            Refused(() => JsonSerializer.Deserialize<KeyPair>(json, KeyContext.Default.Options));
            Refused(() => JsonSerializer.Deserialize(holderJson, KeyContext.Default.KeyHolder));
            Refused(() => JsonSerializer.Deserialize($"[{json}]", KeyContext.Default.ListKeyPair));
            Refused(() => JsonSerializer.Deserialize<KeyHolder>(holderJson, Combined(KeyContext.Default)));

            static void Refused(Func<object?> read) =>
                FluentActions.Invoking(read).Should().ThrowExactly<NotSupportedException>()
                    .Which.Message.Should().StartWith("A KeyPair cannot be read from JSON. ");
        }

        // ------------------------------------------------------------------ the changelog's migration program

        // What the published packages 1.0.0, 1.9.1 and 2.0.0 write with JsonSerializer.Serialize(keyPair), byte for
        // byte the same in all three, for private keys made of the bytes 1, 2, 3 and so on (P-521: 0, 2, 3, ...).
        private static readonly Dictionary<int, string> WrittenBefore3 = new()
        {
            [0] = """{"KeyType":0,"PublicKey":"ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"z6MkneMkZqwqRiU5mJzSG3kDwzt9P8C59N4NGTfBLfSGE7c7"}""", // Ed25519
            [1] = """{"KeyType":1,"PublicKey":"B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"z6LScBzcCzjZuJXEbSu5TKFpVfF7meSuF3afjxpDDMzwDEyR"}""", // X25519
            [2] = """{"KeyType":2,"PublicKey":"AlFcPW6545a5BNP+yn9U/c0MwemXvzddylFa0KbDtANf","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"zDnaeVuZeVRqvscGkiEoR9PFFra2xZUMp97ZPuGFK1VLU7iYN"}""", // P256
            [3] = """{"KeyType":3,"PublicKey":"A8dvIoPdqVzUmw7Z5zPSkER043IW8SThPSyatM8BAhxJrZyrs9C5dJmu8vCrMT+gKA==","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8w","MultibasePublicKey":"z82Lm3E6hNMpCovkE3i4zDhcCkxkNZzkXfy5wS6gm66h42E8K3hPuDuJRfao8731HJ5hwBm"}""", // P384
            [4] = """{"KeyType":4,"PublicKey":"AoS/dWImK71pQAhXSPO+avpSrjFxVRgezjG2Y1HM/6Sw","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"zQ3shWLyu8mc4GLnyzrxvWj9kJPijwGbjdrr3pZ8hacUYxawh"}""", // Secp256k1
            [5] = """{"KeyType":5,"PublicKey":"lqILuUhf9tiVCVWmKegEOkN3WWisEz63sZxfA4miJTZ2q91shse2jTiht/avhlDn","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"z3tEFRqdN18CK1YLvPtiJhLMx27hC2hAsby95eo5Lo2TP9DdiTAsmRxTXH9PKRTo1du57U"}""", // Bls12381G1
            [6] = """{"KeyType":6,"PublicKey":"gQeq0dcit00ZVfAA92S5B668n9AAPNwNsWzlcCjgQXJXq8k829Kbvq6B2Fwp3yxCAMdbas1+KtLtSAkpR8dlnT/XxdrpNA8e2AS3NBeqrwb2v5hcj/ScEDSCtga/VwQv","PrivateKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","MultibasePublicKey":"zUC71HWXKCaok2SPibjvT65oPv5wq1VRbLfnBUHEURqMPDcYWEs1xPKCAjRsJr5YdJ1S2vbRZKmmBJpE8v2sijqpoENLPUKgATAXtkohkpTxmcF4SW6vhiuQj7Ke9xP8yYKDbVp"}""", // Bls12381G2
            [7] = """{"KeyType":7,"PublicKey":"AwH36voI/IRfA9AfdjH0B/oX5hkdRbME1Gqh6vZISiH8eLxwA6HbXo9FByRyGiphG+vb5sTKb4/Pi47ary0JuBWfUA==","PrivateKey":"AAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFC","MultibasePublicKey":"z2J9gcGzjzVgmvwAJghtuDeC3uaSyaBnh7yZKdUN63GovbWnCodRcstsBceVSrEa5RMGMSHGMBAQLqcyZfwiX6ReLLVJPxnb"}""", // P521
        };

        // What 1.0.0-preview.1 and 1.0.0-preview.2 both write, on macOS and on Linux, after FromPrivateKey took a
        // private key that is one byte short.
        private static readonly Dictionary<int, string> WrittenShortByThePreviews = new()
        {
            [2] = """{"KeyType":2,"PublicKey":"AxxEDUk5PLuKbOLqMpirRwzwlfRnh9piimGJGiJX22Bh","PrivateKey":"MTg/Rk1UW2JpcHd+hYyTmqGor7a9xMvS2eDn7vX8Aw==","MultibasePublicKey":"zDnaejZd1z6kourZ7KWayRxiDCTQnqf4nf1EewzGadBNX1efJ"}""", // P256
            [3] = """{"KeyType":3,"PublicKey":"AuoFgzTtbxTUoE8npferHG3yapzArtIU1lgmRTZGUDwK+XKBGEtVHqk7dIb7rdNGVw==","PrivateKey":"MTg/Rk1UW2JpcHd+hYyTmqGor7a9xMvS2eDn7vX8AwoRGB8mLTQ7QklQV15lbHM=","MultibasePublicKey":"z82Lku72Qby32147DT2Uh44zj87TtkzL3gshYEzNu84a8sZ8dXhtJ97jw3NxfmzpNjn3HTL"}""", // P384
            [7] = """{"KeyType":7,"PublicKey":"AgEksp1hYVv8WKO/kflp7fwJo+paqlf97q9gBo7bqpeTyU4L1j3yCj6dWlIuWiLcDmE1lI6Ydqc8RnN6Uw0FOvpTrQ==","PrivateKey":"MTg/Rk1UW2JpcHd+hYyTmqGor7a9xMvS2eDn7vX8AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vE=","MultibasePublicKey":"z2J9gaYxpdNLf5wEDuEyptwm8FKaSYzuU18tSNDsum7Vb5t12ScJmHJGS1EphDdQ8SvZX5LK7YgQMv82yHYcLThRiGTLGAVA"}""", // P521
        };

        private static readonly Func<string, KeyPair> ReadAsTheChangelogSays = CompileTheChangelogProgram();

        [Theory]
        [InlineData(0, KeyType.Ed25519)]
        [InlineData(1, KeyType.X25519)]
        [InlineData(2, KeyType.P256)]
        [InlineData(3, KeyType.P384)]
        [InlineData(4, KeyType.Secp256k1)]
        [InlineData(7, KeyType.P521)]
        public void TheChangelogProgram_RestoresAKeyPairStoredBefore3(int number, KeyType expected)
        {
            var json = WrittenBefore3[number];

            using var restored = ReadAsTheChangelogSays(json);

            restored.KeyType.Should().Be(expected);
            // The stored string names the key type by its multicodec, so it does not depend on the number.
            restored.MultibasePublicKey.Should().Be(Stored("MultibasePublicKey"));
            Convert.ToBase64String(restored.PrivateKey).Should().Be(Stored("PrivateKey"));

            string Stored(string name) => JsonDocument.Parse(json).RootElement.GetProperty(name).GetString()!;
        }

        [Theory]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        [InlineData(7)]
        public void TheChangelogProgram_RestoresAPairStoredWithAnUncompressedPublicKey(int number)
        {
            // An application can build such a pair with an object initializer, and 2.x signs with it.
            using var stored = ReadAsTheChangelogSays(WrittenBefore3[number]);
            var uncompressed = WithPublicKey(number, stored.KeyType.ToUncompressed(stored.PublicKey));

            using var restored = ReadAsTheChangelogSays(uncompressed);

            restored.PublicKey.Should().Equal(stored.PublicKey);
            restored.PrivateKey.Should().Equal(stored.PrivateKey);
        }

        [Fact]
        public void TheChangelogProgram_ReadsAPairInsideAnotherObject_FromTheTextOfThePairOnly()
        {
            using var outer = JsonDocument.Parse($$"""{"User":"a","Key":{{WrittenBefore3[2]}}}""");

            using var restored = ReadAsTheChangelogSays(outer.RootElement.GetProperty("Key").GetRawText());

            restored.KeyType.Should().Be(KeyType.P256);
        }

        [Theory]
        [InlineData(5)] // Bls12381G1 then, P-521 now
        [InlineData(6)] // Bls12381G2 then
        public void TheChangelogProgram_RefusesTheKeyTypesThatAreGone(int number) =>
            FluentActions.Invoking(() => ReadAsTheChangelogSays(WrittenBefore3[number]))
                .Should().ThrowExactly<NotSupportedException>()
                .Which.Message.Should().Be($"NetCrypto 3.0.0 has no key type for the old number {number}.");

        [Theory]
        [InlineData(8)] // ML-KEM-1024 and ML-DSA-87 now; no version before 3.0.0 wrote these
        [InlineData(9)]
        [InlineData(-1)]
        public void TheChangelogProgram_RefusesANumberNoOldVersionWrote(int number) =>
            FluentActions.Invoking(() => ReadAsTheChangelogSays(
                    WrittenBefore3[0].Replace("\"KeyType\":0", $"\"KeyType\":{JsonSerializer.Serialize(number)}")))
                .Should().ThrowExactly<NotSupportedException>();

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        [InlineData(7)]
        public void TheChangelogProgram_RefusesAnotherPublicKey(int number)
        {
            using var stored = ReadAsTheChangelogSays(WrittenBefore3[number]);
            using var other = Generator.Generate(stored.KeyType);
            Refused(other.PublicKey);

            // Only one bit differs. In the first byte of an EC key it says which of two Y values belongs to X.
            foreach (var index in new[] { 0, stored.PublicKey.Length / 2, stored.PublicKey.Length - 1 })
            {
                var changed = stored.PublicKey;
                changed[index] ^= 1;
                Refused(changed);
            }

            void Refused(byte[] publicKey) =>
                FluentActions.Invoking(() => ReadAsTheChangelogSays(WithPublicKey(number, publicKey)))
                    .Should().ThrowExactly<InvalidOperationException>()
                    .Which.Message.Should().Be("The stored public key does not match the private key, or has another form.");
        }

        [Fact]
        public void TheChangelogProgram_RefusesAWrongNumber_WhenTheKeyLengthsAreTheSame()
        {
            // P-256 and secp256k1 keys have the same lengths, so only the public key shows that the number is wrong.
            FluentActions.Invoking(() => ReadAsTheChangelogSays(WrittenBefore3[2].Replace("\"KeyType\":2", "\"KeyType\":4")))
                .Should().ThrowExactly<InvalidOperationException>();
        }

        [Theory]
        [InlineData(0)]
        [InlineData(4)]
        [InlineData(7)]
        public void TheChangelogProgram_RefusesAPrivateKeyOfAnotherLength_WithoutRepeatingIt(int number)
        {
            var json = JsonNode.Parse(WrittenBefore3[number])!;
            byte[] tooLong = [.. Convert.FromBase64String((string)json["PrivateKey"]!), 0xA5];
            json["PrivateKey"] = Convert.ToBase64String(tooLong);

            var error = FluentActions.Invoking(() => ReadAsTheChangelogSays(json.ToJsonString()))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey").Which;

            error.ToString().Should().NotContain(Convert.ToBase64String(tooLong))
                .And.NotContainEquivalentOf(Convert.ToHexString(tooLong));
        }

        [Theory]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(7)]
        public void TheChangelogProgram_RestoresAShortKeyFromAPreview_OnlyWithAZeroByteInFront(int number)
        {
            var json = WrittenShortByThePreviews[number];
            var stored = JsonNode.Parse(json)!;
            byte[] full = [0, .. Convert.FromBase64String((string)stored["PrivateKey"]!)];
            Refused(json);
            Refused(WithPrivateKey([0, .. full]));

            using var restored = ReadAsTheChangelogSays(WithPrivateKey(full));

            restored.MultibasePublicKey.Should().Be((string)stored["MultibasePublicKey"]!);
            restored.PrivateKey.Should().Equal(full);

            string WithPrivateKey(byte[] privateKey)
            {
                var changed = stored.DeepClone();
                changed["PrivateKey"] = Convert.ToBase64String(privateKey);
                return changed.ToJsonString();
            }

            static void Refused(string pair) => FluentActions.Invoking(() => ReadAsTheChangelogSays(pair))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        }

        [Fact]
        public void TheChangelogProgram_ClearsItsCopiesOfThePrivateKey()
        {
            // Nothing outside the program can see these, so the test reads its text.
            var source = TheChangelogProgram().ReplaceLineEndings(" ");

            source.Should().Contain("using var document = JsonDocument.Parse(json);"); // clears its buffer when disposed
            Regex.IsMatch(source, @"finally\s*\{\s*CryptographicOperations\.ZeroMemory\(privateKey\);").Should().BeTrue();
            Regex.IsMatch(source, @"keyPair\.Dispose\(\);\s*throw new InvalidOperationException").Should().BeTrue();
        }

        private static string WithPublicKey(int number, byte[] publicKey)
        {
            var json = JsonNode.Parse(WrittenBefore3[number])!;
            json["PublicKey"] = Convert.ToBase64String(publicKey);
            return json.ToJsonString();
        }

        private static string TheChangelogProgram() =>
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "CHANGELOG.md")).ReplaceLineEndings("\n")
                .Split("```csharp\n").Skip(1).Select(rest => rest.Split("```")[0])
                .Single(block => block.Contains("class StoredKeyPair"));

        private static Func<string, KeyPair> CompileTheChangelogProgram()
        {
            var compilation = CSharpCompilation.Create(
                "StoredKeyPair",
                [CSharpSyntaxTree.ParseText(TheChangelogProgram())],
                ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
                    .Append(typeof(KeyPair).Assembly.Location).Distinct()
                    .Select(path => MetadataReference.CreateFromFile(path)),
                new CSharpCompilationOptions(
                    OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));
            using var assembly = new MemoryStream();
            var result = compilation.Emit(assembly);
            result.Diagnostics.Where(d => d.Severity >= DiagnosticSeverity.Warning).Should().BeEmpty();

            return Assembly.Load(assembly.ToArray()).GetType("StoredKeyPair")!.GetMethod("Read")!
                .CreateDelegate<Func<string, KeyPair>>();
        }
    }
}

namespace NetCrypto.ExternalStore.Tests.JsonContexts
{
    internal sealed record KeyHolder(int Before, KeyPair Key);

    [JsonSerializable(typeof(KeyPair))]
    [JsonSerializable(typeof(KeyHolder))]
    [JsonSerializable(typeof(List<KeyPair>))]
    [JsonSerializable(typeof(Dictionary<string, KeyPair>))]
    internal sealed partial class KeyContext : JsonSerializerContext;

    [JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Serialization)]
    [JsonSerializable(typeof(KeyHolder))]
    internal sealed partial class WriteOnlyKeyContext : JsonSerializerContext;
}
