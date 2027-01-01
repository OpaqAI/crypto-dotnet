using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-26 — the Wycheproof verification vectors for ML-DSA-87. All 241 run through the public provider. None
/// reaches a key store, which only signs.
/// Vectors/wycheproof-ml-dsa-87-verify.md records the source.
/// </summary>
public class WycheproofMlDsa87Tests
{
    private static readonly string VectorPath =
        Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "wycheproof-ml-dsa-87-verify.json");

    private static readonly DefaultCryptoProvider Crypto = new();
    private static readonly IReadOnlyDictionary<int, VectorCase> All = Load();

    [Fact]
    public void TheVectorFile_IsTheOneWhoseSourceIsRecorded_AndHoldsEveryCase()
    {
        // Line endings are normalized because Git may check the file out as CRLF. Its notes are not ASCII.
        var text = File.ReadAllText(VectorPath).ReplaceLineEndings("\n");
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))
            .Should().Be("54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14");

        All.Should().HaveCount(241);
        All.Values.Where(test => !HasContext(test)).CountBy(test => test.Result).ToDictionary()
            .Should().BeEquivalentTo(new Dictionary<string, int> { ["valid"] = 69, ["invalid"] = 165 });
        All.Values.Where(HasContext).CountBy(test => test.Result).ToDictionary()
            .Should().BeEquivalentTo(new Dictionary<string, int> { ["valid"] = 2, ["invalid"] = 5 });
        All.Values.Where(test => test.PublicKey.Length != 2 * 2592).Should().HaveCount(4)
            .And.OnlyContain(test => test.Result == "invalid" && !HasContext(test));
        All.Values.Where(test => test.Sig.Length != 2 * 4627).Should().HaveCount(3)
            .And.OnlyContain(test => test.Result == "invalid" && !HasContext(test));
    }

    public static TheoryData<int> CasesWithoutAContext() =>
        new(All.Values.Where(test => !HasContext(test)).Select(test => test.TcId));

    [Theory]
    [MemberData(nameof(CasesWithoutAContext))]
    public void ACaseWithoutAContext_GetsThePublishedAnswer(int tcId)
    {
        var test = All[tcId];
        var publicKey = Convert.FromHexString(test.PublicKey);
        var verify = () => Crypto.Verify(
            KeyType.MlDsa87, publicKey, Convert.FromHexString(test.Msg), Convert.FromHexString(test.Sig));

        // A public key of the wrong length is the caller's mistake, not a bad signature (FR-26).
        if (publicKey.Length != 2592)
            verify.Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        else
            verify().Should().Be(test.Result == "valid", test.Comment);
    }

    public static TheoryData<int> CasesWithAContext() =>
        new(All.Values.Where(HasContext).Select(test => test.TcId));

    [Theory]
    [MemberData(nameof(CasesWithAContext))]
    public void ACaseWithAContext_IsRefused_BecauseThePublicApiHasNone(int tcId)
    {
        var test = All[tcId];
        var publicKey = Convert.FromHexString(test.PublicKey);
        var message = Convert.FromHexString(test.Msg);
        var context = Convert.FromHexString(test.Ctx!);
        var signature = Convert.FromHexString(test.Sig);

        Crypto.Verify(KeyType.MlDsa87, publicKey, message, signature).Should().BeFalse();

        // With its context it gets the published answer, so the context is the only reason.
        var withContext = () => MlDsa87.Default.Verify(publicKey, message, context, signature);
        if (test.Result == "valid")
            withContext().Should().BeTrue();
        else
            withContext.Should().ThrowExactly<ArgumentException>(test.Comment).WithParameterName("context");
    }

    // One case gives an empty context, which is the same as none.
    private static bool HasContext(VectorCase test) => !string.IsNullOrEmpty(test.Ctx);

    private static Dictionary<int, VectorCase> Load() =>
        JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(VectorPath))!
            .TestGroups.SelectMany(group => group.Tests.Select(test => test with { PublicKey = group.PublicKey }))
            .ToDictionary(test => test.TcId);

    private sealed record VectorFile(
        [property: JsonPropertyName("testGroups")] VectorGroup[] TestGroups);

    private sealed record VectorGroup(
        [property: JsonPropertyName("publicKey")] string PublicKey,
        [property: JsonPropertyName("tests")] VectorCase[] Tests);

    private sealed record VectorCase(
        [property: JsonPropertyName("tcId")] int TcId,
        [property: JsonPropertyName("comment")] string Comment,
        [property: JsonPropertyName("msg")] string Msg,
        [property: JsonPropertyName("ctx")] string? Ctx,
        [property: JsonPropertyName("sig")] string Sig,
        [property: JsonPropertyName("result")] string Result)
    {
        // The file gives one key for each group.
        [JsonIgnore]
        public string PublicKey { get; init; } = "";
    }
}
