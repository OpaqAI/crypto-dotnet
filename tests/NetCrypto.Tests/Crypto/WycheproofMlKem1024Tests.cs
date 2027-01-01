using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FluentAssertions;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-25 — the Wycheproof vectors for ML-KEM-1024, run through the public API. All 202 cases reach the
/// provider, and 182 reach the reference key store. The other 20 have a seed of the wrong length, which the key
/// generator refuses, so there is no key to store. Vectors/wycheproof-ml-kem-1024.md records the source.
/// </summary>
public class WycheproofMlKem1024Tests
{
    private static readonly string VectorPath =
        Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "wycheproof-ml-kem-1024.json");

    private static readonly DefaultKemProvider Kem = new();
    private static readonly IReadOnlyDictionary<int, VectorCase> All = Load();

    [Fact]
    public void TheVectorFile_IsTheOneWhoseSourceIsRecorded_AndHoldsEveryCase()
    {
        // Line endings are normalized because Git may check the file out as CRLF. Its notes are not ASCII.
        var text = File.ReadAllText(VectorPath).ReplaceLineEndings("\n");
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))
            .Should().Be("17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a");

        All.Should().HaveCount(202);
        All.Values.Count(test => test.Result == "valid").Should().Be(162);
        All.Values.Count(test => test.Result == "invalid").Should().Be(40);
        All.Values.Count(test => IsImplicitRejection(test)).Should().Be(31);

        // The two faults, and no case has both. Only the first 20 stop before the store.
        All.Values.Count(test => !HasSeedLength(test)).Should().Be(20);
        All.Values.Count(test => !HasCiphertextLength(test)).Should().Be(20);
        All.Values.Count(test => !HasSeedLength(test) && !HasCiphertextLength(test)).Should().Be(0);
        All.Values.Where(test => test.Result == "valid")
            .Should().OnlyContain(test => HasSeedLength(test) && HasCiphertextLength(test));
    }

    public static TheoryData<int> ValidCases() =>
        new(All.Values.Where(test => test.Result == "valid").Select(test => test.TcId));

    [Theory]
    [MemberData(nameof(ValidCases))]
    public async Task AValidCase_GivesThePublishedKeyAndSecret(int tcId)
    {
        var test = All[tcId];
        var seed = Convert.FromHexString(test.Seed);
        var ciphertext = Convert.FromHexString(test.C);
        var secret = Convert.FromHexString(test.K!);

        using var pair = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.MlKem1024, seed);
        pair.PublicKey.Should().Equal(Convert.FromHexString(test.Ek!));
        Kem.Decapsulate(KeyType.MlKem1024, seed, ciphertext).Should().Equal(secret);

        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.ImportPairAsync("kem", pair);
        (await store.DecapsulateAsync(new KeyDecapsulateRequest(alias, instanceId, KeyStoreAlgorithms.MlKem1024, ciphertext)))
            .Should().Equal(secret);
    }

    public static TheoryData<int> InvalidCases() =>
        new(All.Values.Where(test => test.Result == "invalid").Select(test => test.TcId));

    [Theory]
    [MemberData(nameof(InvalidCases))]
    public async Task AnInvalidCase_IsRefused_NamingTheParameterAtFault(int tcId)
    {
        // Each has one fault: the length of the seed or the length of the ciphertext.
        var test = All[tcId];
        var seed = Convert.FromHexString(test.Seed);
        var ciphertext = Convert.FromHexString(test.C);
        var seedIsAtFault = !HasSeedLength(test);
        HasCiphertextLength(test).Should().Be(seedIsAtFault);

        FluentActions.Invoking(() => Kem.Decapsulate(KeyType.MlKem1024, seed, ciphertext))
            .Should().ThrowExactly<ArgumentException>().WithParameterName(seedIsAtFault ? "privateKey" : "ciphertext");

        if (seedIsAtFault)
        {
            FluentActions.Invoking(() => CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.MlKem1024, seed))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
            return; // No key, so nothing to store: these 20 cases do not reach the store.
        }

        using var pair = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.MlKem1024, seed);
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.ImportPairAsync("kem", pair);
        await FluentActions.Awaiting(() => store.DecapsulateAsync(
                new KeyDecapsulateRequest(alias, instanceId, KeyStoreAlgorithms.MlKem1024, ciphertext)))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    private static bool HasSeedLength(VectorCase test) => Convert.FromHexString(test.Seed).Length == 64;

    private static bool HasCiphertextLength(VectorCase test) => Convert.FromHexString(test.C).Length == 1568;

    private static bool IsImplicitRejection(VectorCase test) =>
        test.Result == "valid" && Convert.FromHexString(test.K!).AsSpan().SequenceEqual(
            NistAcvpPostQuantumTests.ImplicitRejectionSecret(
                Convert.FromHexString(test.Seed).AsSpan(32), Convert.FromHexString(test.C)));

    private static Dictionary<int, VectorCase> Load() =>
        JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(VectorPath))!
            .TestGroups.SelectMany(group => group.Tests).ToDictionary(test => test.TcId);

    private sealed record VectorFile(
        [property: JsonPropertyName("testGroups")] VectorGroup[] TestGroups);

    private sealed record VectorGroup(
        [property: JsonPropertyName("tests")] VectorCase[] Tests);

    private sealed record VectorCase(
        [property: JsonPropertyName("tcId")] int TcId,
        [property: JsonPropertyName("seed")] string Seed,
        [property: JsonPropertyName("ek")] string? Ek,
        [property: JsonPropertyName("c")] string C,
        // A capital K: the published name.
        [property: JsonPropertyName("K")] string? K,
        [property: JsonPropertyName("result")] string Result);
}
