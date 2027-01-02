using System.Security.Cryptography;
using System.Text;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>FR-24 — the ML-DSA-87 seam beyond the published vectors: inputs, randomness, binding.</summary>
public class MlDsa87Tests
{
    private static readonly byte[] Seed = RandomNumberGenerator.GetBytes(MlDsa87.SeedSize);
    private static readonly byte[] PublicKey = MlDsa87.Default.DerivePublicKey(Seed);
    private static readonly byte[] Message = Encoding.UTF8.GetBytes("a message");
    private static readonly byte[] Context = Encoding.UTF8.GetBytes("a context");

    [Fact]
    public void Verify_AcceptsWhatSignMade()
    {
        var signature = MlDsa87.Default.Sign(Seed, Message, Context);

        signature.Should().HaveCount(4627);
        MlDsa87.Default.Verify(PublicKey, Message, Context, signature).Should().BeTrue();
    }

    [Fact]
    public void Sign_IsHedged()
    {
        var signatures = Enumerable.Range(0, 10).Select(_ => MlDsa87.Default.Sign(Seed, Message, Context)).ToList();
        signatures.Add(MlDsa87.Default.SignWithRandomness(Seed, Message, Context, new byte[32]));

        signatures.Select(Convert.ToHexString).Should().OnlyHaveUniqueItems();
        signatures.Should().OnlyContain(signature => MlDsa87.Default.Verify(PublicKey, Message, Context, signature));
    }

    [Fact]
    public void Sign_PassesOn32FreshBytes()
    {
        // As MlKem1024Tests.Encapsulate_PassesOn32FreshBytes.
        var backend = new StubPostQuantumBackend();
        var drawn = Enumerable.Range(0, 128).Select(_ =>
        {
            new MlDsa87(backend).Sign(Seed, Message, Context);
            return backend.SeenRandomness;
        }).ToList();

        drawn.Should().OnlyContain(bytes => bytes.Length == 32);
        for (var position = 0; position < 32; position++)
            drawn.Select(bytes => bytes[position]).Distinct().Count().Should().BeGreaterThan(1, $"byte {position}");
        drawn.Should().OnlyContain(bytes => bytes.Distinct().Count() > 4, "one draw is not one value repeated");
    }

    [Fact]
    public void SigningFromASeed_IsTheSigningTheVectorsRun()
    {
        // NIST publishes no seed with its signing cases, so those enter the backend with an expanded
        // key. This ties that step to the one production calls, randomness included.
        for (var i = 0; i < 10; i++)
        {
            var randomness = RandomNumberGenerator.GetBytes(32);

            MlDsa87.Default.SignWithRandomness(Seed, Message, Context, randomness).Should().Equal(
                BouncyCastlePostQuantumBackend.Sign(
                    BouncyCastlePostQuantumBackend.ImportMlDsaSeed(Seed), Message, Context, randomness));
        }
    }

    [Fact]
    public void Verify_BindsTheKeyTheMessageAndTheContext()
    {
        var signature = MlDsa87.Default.Sign(Seed, Message, Context);
        var otherKey = MlDsa87.Default.DerivePublicKey(RandomNumberGenerator.GetBytes(32));

        MlDsa87.Default.Verify(otherKey, Message, Context, signature).Should().BeFalse();
        MlDsa87.Default.Verify(PublicKey, [.. Message, 0], Context, signature).Should().BeFalse();
        MlDsa87.Default.Verify(PublicKey, [], Context, signature).Should().BeFalse();
        MlDsa87.Default.Verify(PublicKey, Message, [.. Context, 0], signature).Should().BeFalse();
        MlDsa87.Default.Verify(PublicKey, Message, [], signature).Should().BeFalse();

        // The boundary between the two is signed as well.
        byte[] joined = [.. Context, .. Message];
        MlDsa87.Default.Verify(PublicKey, joined[1..], joined[..1], signature).Should().BeFalse();
        MlDsa87.Default.Verify(PublicKey, joined, [], signature).Should().BeFalse();
    }

    [Fact]
    public void Verify_RefusesASignatureWithAnyPartChanged()
    {
        var signature = MlDsa87.Default.Sign(Seed, Message, Context);

        // c̃ is the first 64 bytes, z the next 4480, and the hint the last 83.
        foreach (var position in new[] { 0, 63, 64, 2000, 4543, 4544, 4618, 4619, 4626 })
        {
            var changed = signature.ToArray();
            changed[position] ^= 1;
            MlDsa87.Default.Verify(PublicKey, Message, Context, changed).Should().BeFalse($"byte {position} changed");
        }

        foreach (var fill in new byte[] { 0x00, 0xFF })
        {
            var made = new byte[4627];
            made.AsSpan().Fill(fill);
            MlDsa87.Default.Verify(PublicKey, Message, Context, made).Should().BeFalse();
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3309)] // ML-DSA-65
    [InlineData(4626)]
    [InlineData(4628)]
    public void Verify_IsFalse_ForASignatureOfAnotherLength(int length)
    {
        var signature = MlDsa87.Default.Sign(Seed, Message, Context);
        Array.Resize(ref signature, length);

        MlDsa87.Default.Verify(PublicKey, Message, Context, signature).Should().BeFalse();

        // The stub calls every signature valid, so here the refusal is NetCrypto's own.
        new MlDsa87(new StubPostQuantumBackend()).Verify(PublicKey, Message, Context, signature).Should().BeFalse();
    }

    [Fact]
    public void Verify_RefusesAnotherEncodingOfTheSameHint()
    {
        // The hint is 75 index bytes, used from the front and zero after that, then one running count for
        // each of the 8 polynomials. Another encoding of the same hint would be a second valid signature.
        const int indices = 4544, used = 4626, capacity = 75;
        var signature = MlDsa87.Default.Sign(Seed, Message, Context);
        while (signature[4619] < 2 || signature[used] == capacity)
            signature = MlDsa87.Default.Sign(Seed, Message, Context);

        Refused("two indices swapped", bytes => (bytes[indices], bytes[indices + 1]) = (bytes[indices + 1], bytes[indices]));
        Refused("an index repeated", bytes => bytes[indices + 1] = bytes[indices]);
        Refused("an unused index set", bytes => bytes[indices + capacity - 1] = 1);
        Refused("a count above the capacity", bytes => bytes[used] = capacity + 1);
        Refused("counts that go down", bytes => bytes[used] = 0);
        Refused("every count at its largest", bytes => bytes.AsSpan(4619).Fill(0xFF));

        void Refused(string change, Action<byte[]> apply)
        {
            var changed = signature.ToArray();
            apply(changed);
            MlDsa87.Default.Verify(PublicKey, Message, Context, changed).Should().BeFalse(change);
        }
    }

    [Fact]
    public void Verify_IsFalseAndNeverThrows_ForBytesOfTheRightLength()
    {
        for (var i = 0; i < 200; i++)
            MlDsa87.Default.Verify(
                    RandomNumberGenerator.GetBytes(2592), Message, Context, RandomNumberGenerator.GetBytes(4627))
                .Should().BeFalse();

        foreach (var fill in new byte[] { 0x00, 0xFF })
        {
            var key = new byte[2592];
            key.AsSpan().Fill(fill);
            MlDsa87.Default.Verify(key, Message, Context, MlDsa87.Default.Sign(Seed, Message, Context)).Should().BeFalse();
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    [InlineData(4896)] // the expanded private key
    public void ASeedOfAnotherLength_IsRefused(int length)
    {
        var seed = new byte[length];

        FluentActions.Invoking(() => MlDsa87.Default.DerivePublicKey(seed))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => MlDsa87.Default.Sign(seed, Message, Context))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => MlDsa87.Default.SignWithRandomness(seed, Message, Context, new byte[32]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1952)] // ML-DSA-65
    [InlineData(2591)]
    [InlineData(2593)]
    public void APublicKeyOfAnotherLength_IsRefused(int length)
    {
        // The signature's length is wrong too: a bad key is the caller's mistake, and is reported first.
        FluentActions.Invoking(() => MlDsa87.Default.Verify(new byte[length], Message, Context, []))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void RandomnessOfAnotherLength_IsRefused(int length)
    {
        FluentActions.Invoking(() => MlDsa87.Default.SignWithRandomness(Seed, Message, Context, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("randomness");
    }

    [Fact]
    public void AContext_MayBeUpTo255Bytes()
    {
        var longest = new byte[255];
        var signature = MlDsa87.Default.Sign(Seed, Message, longest);
        MlDsa87.Default.Verify(PublicKey, Message, longest, signature).Should().BeTrue();

        FluentActions.Invoking(() => MlDsa87.Default.Sign(Seed, Message, new byte[256]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("context");
        FluentActions.Invoking(() => MlDsa87.Default.SignWithRandomness(Seed, Message, new byte[256], new byte[32]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("context");
        foreach (var other in new[] { signature, signature[1..] })
            FluentActions.Invoking(() => MlDsa87.Default.Verify(PublicKey, Message, new byte[256], other))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("context");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1_000_000)]
    public void AMessage_MayHaveAnyLength(int length)
    {
        var message = RandomNumberGenerator.GetBytes(length);

        var signature = MlDsa87.Default.Sign(Seed, message, []);

        MlDsa87.Default.Verify(PublicKey, message, [], signature).Should().BeTrue();
    }

    [Fact]
    public void TheCallersArrays_AreLeftAsTheyWere()
    {
        var seed = Seed.ToArray();
        var message = Message.ToArray();
        var context = Context.ToArray();

        MlDsa87.Default.DerivePublicKey(seed);
        var signature = MlDsa87.Default.Sign(seed, message, context);
        var sent = signature.ToArray();
        MlDsa87.Default.Verify(PublicKey, message, context, sent);

        seed.Should().Equal(Seed);
        message.Should().Equal(Message);
        context.Should().Equal(Context);
        sent.Should().Equal(signature);
    }

    [Fact]
    public void TheSharedInstance_IsSafeForConcurrentCalls()
    {
        Parallel.For(0, 64, index =>
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            var message = BitConverter.GetBytes(index);
            var signature = MlDsa87.Default.Sign(seed, message, Context);
            MlDsa87.Default.Verify(MlDsa87.Default.DerivePublicKey(seed), message, Context, signature).Should().BeTrue();
        });
    }
}
