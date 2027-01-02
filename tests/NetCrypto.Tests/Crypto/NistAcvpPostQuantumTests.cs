using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-24 — NIST's ACVP vectors for ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204), run through the
/// code production runs. Vectors/nist-acvp-ml-kem-1024-ml-dsa-87.md records where the files come from
/// and which groups are left out.
/// </summary>
/// <remarks>
/// NIST publishes the decapsulation and signing cases with the expanded private key and no seed, which
/// <see cref="MlKem1024"/> and <see cref="MlDsa87"/> do not accept. Those cases import the published key
/// with BouncyCastle and enter <see cref="BouncyCastlePostQuantumBackend"/> one step later. The
/// key-generation cases tie the two ends together: the seed must expand to the published key, byte for
/// byte.
/// </remarks>
public class NistAcvpPostQuantumTests
{
    private const string KemKeyGen = "nist-acvp-ml-kem-1024-keygen-fips203.json";
    private const string KemEncapDecap = "nist-acvp-ml-kem-1024-encapdecap-fips203.json";
    private const string KemKeyCheck = "nist-acvp-ml-kem-1024-keycheck-fips203.json";
    private const string DsaKeyGen = "nist-acvp-ml-dsa-87-keygen-fips204.json";
    private const string DsaSigGen = "nist-acvp-ml-dsa-87-siggen-fips204.json";
    private const string DsaSigVer = "nist-acvp-ml-dsa-87-sigver-fips204.json";

    private static readonly Dictionary<string, Fixture> Fixtures =
        new[] { KemKeyGen, KemEncapDecap, KemKeyCheck, DsaKeyGen, DsaSigGen, DsaSigVer }.ToDictionary(file => file, Load);

    // ── The files ──

    [Theory]
    [InlineData(KemKeyGen, "7475b4539b22e970c7d91ac387893be91f4c4f29aa9e4b66c8379f99be349ff1")]
    [InlineData(KemEncapDecap, "cc66ba5bd8f4beb0779cce32128dd555e0c3653599a5b0730f3bf780370a075d")]
    [InlineData(KemKeyCheck, "d04bc9bff82a0003387f94522172c8c5e0918ce91e72ea9b3cd09ee625025594")]
    [InlineData(DsaKeyGen, "8006e9086b260ebc3369ada750139b49248627e3f3d5fa8ccde53569e3d2766d")]
    [InlineData(DsaSigGen, "994737f061825d65bd7e25105ca3805609481c3657992df381eab451eba73201")]
    [InlineData(DsaSigVer, "fed0179e15145161e9547e63212d4efd7bda135844b24183c19a2dd1a0bec74d")]
    public void TheVectorFile_IsTheOneWhoseSourceIsRecorded(string file, string sha256)
    {
        // A case that must be refused would still be refused if its bytes were damaged, so the files
        // themselves are pinned. Line endings are normalized because Git may check them out as CRLF.
        var text = File.ReadAllText(PathOf(file)).ReplaceLineEndings("\n");

        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(text))).Should().Be(sha256);
    }

    [Fact]
    public void TheMlKemFixtures_HoldEveryCaseOfTheirGroups()
    {
        Fixtures[KemKeyGen].Should().BeEquivalentTo(new { Algorithm = "ML-KEM", Mode = "keyGen", Revision = "FIPS203" });
        Groups(KemKeyGen).Should().Equal((3, "", 25));

        Fixtures[KemEncapDecap].Should().BeEquivalentTo(new { Algorithm = "ML-KEM", Mode = "encapDecap", Revision = "FIPS203" });
        Groups(KemEncapDecap).Should().Equal((3, "encapsulation", 25), (6, "decapsulation", 10));
        Reasons(KemEncapDecap, 6).Should().BeEquivalentTo(new Dictionary<string, int>
        {
            ["valid decapsulation"] = 5,
            ["modified ciphertext"] = 5,
        });

        Groups(KemKeyCheck).Should().Equal((11, "decapsulationKeyCheck", 10), (12, "encapsulationKeyCheck", 10));
        Verdicts(KemKeyCheck, 11).Should().BeEquivalentTo(new Dictionary<(string, bool?), int>
        {
            [("valid decapsulation key", true)] = 5,
            [("modified H", false)] = 5,
        });
        Verdicts(KemKeyCheck, 12).Should().BeEquivalentTo(new Dictionary<(string, bool?), int>
        {
            [("valid encapsulation key", true)] = 5,
            [("noisy linear system values too large", false)] = 5,
        });

        Fixtures.Where(pair => pair.Key.Contains("ml-kem")).SelectMany(pair => pair.Value.TestGroups)
            .Should().OnlyContain(group => group.ParameterSet == "ML-KEM-1024");
    }

    [Fact]
    public void TheMlDsaFixtures_HoldEveryCaseOfTheirGroups()
    {
        Fixtures[DsaKeyGen].Should().BeEquivalentTo(new { Algorithm = "ML-DSA", Mode = "keyGen", Revision = "FIPS204" });
        Groups(DsaKeyGen).Should().Equal((3, "", 25));

        Fixtures[DsaSigGen].Should().BeEquivalentTo(new { Algorithm = "ML-DSA", Mode = "sigGen", Revision = "FIPS204" });
        Groups(DsaSigGen).Should().Equal((11, "", 15), (23, "", 15));
        Fixtures[DsaSigGen].TestGroups.Select(group => group.Deterministic).Should().Equal(true, false);

        Fixtures[DsaSigVer].Should().BeEquivalentTo(new { Algorithm = "ML-DSA", Mode = "sigVer", Revision = "FIPS204" });
        Groups(DsaSigVer).Should().Equal((5, "", 15));
        Verdicts(DsaSigVer, 5).Should().BeEquivalentTo(new Dictionary<(string, bool?), int>
        {
            [("valid signature and message - signature should verify successfully", true)] = 3,
            [("modified message", false)] = 3,
            [("modified signature - commitment", false)] = 3,
            [("modified signature - z", false)] = 3,
            [("modified signature - hint", false)] = 3,
        });

        var groups = Fixtures.Where(pair => pair.Key.Contains("ml-dsa")).SelectMany(pair => pair.Value.TestGroups).ToList();
        groups.Should().OnlyContain(group => group.ParameterSet == "ML-DSA-87");
        groups.Where(group => group.TgId != 3).Should().OnlyContain(group =>
            group.SignatureInterface == "external" && group.PreHash == "pure" && group.ExternalMu == false);
    }

    // ── ML-KEM-1024 ──

    public static TheoryData<int> KemKeyGenCases => Cases(KemKeyGen, 3);

    [Theory]
    [MemberData(nameof(KemKeyGenCases))]
    public void MlKemKeyGen_MatchesThePublishedKeys(int tcId)
    {
        var test = Case(KemKeyGen, 3, tcId);
        byte[] seed = [.. Hex(test.D), .. Hex(test.Z)];

        MlKem1024.Default.DeriveEncapsulationKey(seed).Should().Equal(Hex(test.Ek));
        using (var pair = new DefaultKeyGenerator().FromPrivateKey(KeyType.MlKem1024, seed))
            pair.PublicKey.Should().Equal(Hex(test.Ek), "the public key generator takes the same seed, d first");
        BouncyCastlePostQuantumBackend.ImportMlKemSeed(seed).GetEncoded().Should().Equal(Hex(test.Dk));
    }

    public static TheoryData<int> KemEncapsulationCases => Cases(KemEncapDecap, 3);

    [Theory]
    [MemberData(nameof(KemEncapsulationCases))]
    public void MlKemEncapsulation_MatchesThePublishedCiphertextAndSecret(int tcId)
    {
        var test = Case(KemEncapDecap, 3, tcId);

        var (ciphertext, sharedSecret) = MlKem1024.Default.EncapsulateWithRandomness(Hex(test.Ek), Hex(test.M));

        ciphertext.Should().Equal(Hex(test.C));
        sharedSecret.Should().Equal(Hex(test.K));
        BouncyCastlePostQuantumBackend.Decapsulate(ImportMlKemKey(Hex(test.Dk)), ciphertext).Should().Equal(Hex(test.K));
    }

    public static TheoryData<int> KemDecapsulationCases => Cases(KemEncapDecap, 6);

    [Theory]
    [MemberData(nameof(KemDecapsulationCases))]
    public void MlKemDecapsulation_MatchesThePublishedSecret(int tcId)
    {
        var decapsulationKey = Hex(Fixtures[KemEncapDecap].TestGroups.Single(group => group.TgId == 6).Dk);
        var test = Case(KemEncapDecap, 6, tcId);
        var ciphertext = Hex(test.C);

        var sharedSecret = BouncyCastlePostQuantumBackend.Decapsulate(ImportMlKemKey(decapsulationKey), ciphertext);

        sharedSecret.Should().Equal(Hex(test.K));

        // FIPS 203 Algorithm 18 line 7: a refused ciphertext gives J(z ‖ c), and z ends the key.
        var rejection = ImplicitRejectionSecret(decapsulationKey.AsSpan(^32..), ciphertext);
        sharedSecret.SequenceEqual(rejection).Should().Be(test.Reason == "modified ciphertext");
    }

    public static TheoryData<int> KemEncapsulationKeyCheckCases => Cases(KemKeyCheck, 12);

    [Theory]
    [MemberData(nameof(KemEncapsulationKeyCheckCases))]
    public void MlKemEncapsulationKeyCheck_MatchesThePublishedVerdict(int tcId)
    {
        var test = Case(KemKeyCheck, 12, tcId);

        // The seam, and the two public methods that take an encapsulation key.
        Action[] uses =
        [
            () => MlKem1024.Default.Encapsulate(Hex(test.Ek)),
            () => new DefaultKemProvider().Encapsulate(KeyType.MlKem1024, Hex(test.Ek)),
            () => new DefaultKeyGenerator().FromPublicKey(KeyType.MlKem1024, Hex(test.Ek)),
        ];

        MlKem1024.IsValidPublicKey(Hex(test.Ek)).Should().Be(test.TestPassed!.Value);
        KeyType.MlKem1024.IsValidEcPoint(Hex(test.Ek)).Should().Be(test.TestPassed!.Value);
        foreach (var use in uses)
        {
            if (test.TestPassed!.Value)
                use.Should().NotThrow();
            else
                use.Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        }
    }

    public static TheoryData<int> KemDecapsulationKeyCheckCases => Cases(KemKeyCheck, 11);

    [Theory]
    [MemberData(nameof(KemDecapsulationKeyCheckCases))]
    public void MlKemDecapsulationKeyCheck_IsDoneByTheImportTheVectorTestsUse(int tcId)
    {
        // NetCrypto accepts only seeds, so production never imports an expanded key and has no such
        // check to make. This covers BouncyCastle's import, which the decapsulation cases rely on.
        var test = Case(KemKeyCheck, 11, tcId);

        var import = () => ImportMlKemKey(Hex(test.Dk));

        if (test.TestPassed!.Value)
            import.Should().NotThrow();
        else
            import.Should().Throw<ArgumentException>();
    }

    // ── ML-DSA-87 ──

    public static TheoryData<int> DsaKeyGenCases => Cases(DsaKeyGen, 3);

    [Theory]
    [MemberData(nameof(DsaKeyGenCases))]
    public void MlDsaKeyGen_MatchesThePublishedKeys(int tcId)
    {
        var test = Case(DsaKeyGen, 3, tcId);

        MlDsa87.Default.DerivePublicKey(Hex(test.Seed)).Should().Equal(Hex(test.Pk));
        using (var pair = new DefaultKeyGenerator().FromPrivateKey(KeyType.MlDsa87, Hex(test.Seed)))
            pair.PublicKey.Should().Equal(Hex(test.Pk), "the public key generator takes the same seed");
        BouncyCastlePostQuantumBackend.ImportMlDsaSeed(Hex(test.Seed)).GetEncoded().Should().Equal(Hex(test.Sk));
    }

    public static TheoryData<int> DsaDeterministicCases => Cases(DsaSigGen, 11);

    [Theory]
    [MemberData(nameof(DsaDeterministicCases))]
    public void MlDsaDeterministicSigning_MatchesThePublishedSignature(int tcId)
    {
        var test = Case(DsaSigGen, 11, tcId);
        test.Rnd.Should().BeNull("a deterministic case has no randomness, which FIPS 204 defines as 32 zero bytes");

        SignsAsPublished(test, new byte[MlDsa87.RandomnessSize]);
    }

    public static TheoryData<int> DsaHedgedCases => Cases(DsaSigGen, 23);

    [Theory]
    [MemberData(nameof(DsaHedgedCases))]
    public void MlDsaHedgedSigning_MatchesThePublishedSignature(int tcId)
    {
        var test = Case(DsaSigGen, 23, tcId);

        SignsAsPublished(test, Hex(test.Rnd));
    }

    private static void SignsAsPublished(AcvpCase test, byte[] randomness)
    {
        var key = MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, Hex(test.Sk));

        var signature = BouncyCastlePostQuantumBackend.Sign(key, Hex(test.Message), Hex(test.Context), randomness);

        signature.Should().Equal(Hex(test.Signature));
        MlDsa87.Default.Verify(Hex(test.Pk), Hex(test.Message), Hex(test.Context), signature).Should().BeTrue();
    }

    public static TheoryData<int> DsaVerificationCases => Cases(DsaSigVer, 5);

    [Theory]
    [MemberData(nameof(DsaVerificationCases))]
    public void MlDsaVerification_MatchesThePublishedVerdict(int tcId)
    {
        var test = Case(DsaSigVer, 5, tcId);

        MlDsa87.Default.Verify(Hex(test.Pk), Hex(test.Message), Hex(test.Context), Hex(test.Signature))
            .Should().Be(test.TestPassed!.Value, test.Reason);
    }

    // ── Helpers ──

    /// <summary>FIPS 203's J: SHAKE256(z ‖ c), 32 bytes.</summary>
    internal static byte[] ImplicitRejectionSecret(ReadOnlySpan<byte> z, ReadOnlySpan<byte> ciphertext)
    {
        // Not System.Security.Cryptography.Shake256: macOS does not have it.
        var shake = new ShakeDigest(256);
        shake.BlockUpdate(z);
        shake.BlockUpdate(ciphertext);
        var secret = new byte[32];
        shake.OutputFinal(secret, 0, secret.Length);
        return secret;
    }

    private static MLKemPrivateKeyParameters ImportMlKemKey(byte[] decapsulationKey) =>
        MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, decapsulationKey);

    private static byte[] Hex(string? value) =>
        Convert.FromHexString(value ?? throw new InvalidDataException("The vector has no such value."));

    private static TheoryData<int> Cases(string file, int tgId) =>
        new(Fixtures[file].TestGroups.Single(group => group.TgId == tgId).Tests.Select(test => test.TcId));

    private static AcvpCase Case(string file, int tgId, int tcId) =>
        Fixtures[file].TestGroups.Single(group => group.TgId == tgId).Tests.Single(test => test.TcId == tcId);

    private static IEnumerable<(int TgId, string Function, int Cases)> Groups(string file) =>
        Fixtures[file].TestGroups.Select(group => (group.TgId, group.Function ?? "", group.Tests.Length));

    private static Dictionary<string, int> Reasons(string file, int tgId) =>
        Fixtures[file].TestGroups.Single(group => group.TgId == tgId).Tests
            .GroupBy(test => test.Reason!).ToDictionary(group => group.Key, group => group.Count());

    private static Dictionary<(string, bool?), int> Verdicts(string file, int tgId) =>
        Fixtures[file].TestGroups.Single(group => group.TgId == tgId).Tests
            .GroupBy(test => (test.Reason!, test.TestPassed)).ToDictionary(group => group.Key, group => group.Count());

    private static string PathOf(string file) => Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", file);

    private static Fixture Load(string file) =>
        JsonSerializer.Deserialize<Fixture>(
            File.ReadAllText(PathOf(file)), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })
        ?? throw new InvalidDataException($"{file} is empty.");

    private sealed record Fixture(string Algorithm, string Mode, string Revision, AcvpGroup[] TestGroups);

    private sealed record AcvpGroup(
        int TgId, string ParameterSet, string? Function, string? Dk, bool? Deterministic, string? SignatureInterface,
        string? PreHash, bool? ExternalMu, AcvpCase[] Tests);

    private sealed record AcvpCase(
        int TcId, string? Reason, bool? TestPassed,
        string? D, string? Z, string? Ek, string? Dk, string? M, string? C, string? K,
        string? Seed, string? Pk, string? Sk, string? Message, string? Context, string? Rnd, string? Signature);
}
