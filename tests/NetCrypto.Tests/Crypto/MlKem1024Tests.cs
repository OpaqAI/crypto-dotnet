using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>FR-24 — the ML-KEM-1024 seam beyond the published vectors: inputs, randomness, rejection.</summary>
public class MlKem1024Tests
{
    private const int CoefficientCount = 1024; // four polynomials of 256

    private static readonly byte[] Seed = RandomNumberGenerator.GetBytes(MlKem1024.SeedSize);
    private static readonly byte[] EncapsulationKey = MlKem1024.Default.DeriveEncapsulationKey(Seed);

    [Fact]
    public void Decapsulate_RecoversTheEncapsulatedSecret()
    {
        var (ciphertext, sharedSecret) = MlKem1024.Default.Encapsulate(EncapsulationKey);

        ciphertext.Should().HaveCount(1568);
        sharedSecret.Should().HaveCount(32);
        MlKem1024.Default.Decapsulate(Seed, ciphertext).Should().Equal(sharedSecret);
    }

    [Fact]
    public void Encapsulate_DrawsFreshRandomnessEachTime()
    {
        var results = Enumerable.Range(0, 20).Select(_ => MlKem1024.Default.Encapsulate(EncapsulationKey)).ToList();

        results.Select(result => Convert.ToHexString(result.SharedSecret)).Should().OnlyHaveUniqueItems();
        results.Select(result => Convert.ToHexString(result.Ciphertext)).Should().OnlyHaveUniqueItems();

        var zeros = MlKem1024.Default.EncapsulateWithRandomness(EncapsulationKey, new byte[32]);
        results.Should().NotContain(result => result.SharedSecret.SequenceEqual(zeros.SharedSecret));
    }

    [Fact]
    public void Encapsulate_PassesOn32FreshBytes()
    {
        // The vectors give the randomness themselves, so a draw that left part of it fixed would
        // pass them. A position that is random repeats one value 128 times with probability 2^-1016.
        var backend = new StubPostQuantumBackend();
        var drawn = Enumerable.Range(0, 128).Select(_ =>
        {
            new MlKem1024(backend).Encapsulate(EncapsulationKey);
            return backend.SeenRandomness;
        }).ToList();

        drawn.Should().OnlyContain(bytes => bytes.Length == 32);
        for (var position = 0; position < 32; position++)
            drawn.Select(bytes => bytes[position]).Distinct().Count().Should().BeGreaterThan(1, $"byte {position}");
        drawn.Should().OnlyContain(bytes => bytes.Distinct().Count() > 4, "one draw is not one value repeated");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(700)]
    [InlineData(1567)]
    public void Decapsulate_GivesTheImplicitRejectionSecret_ForAChangedCiphertext(int position)
    {
        var (ciphertext, sharedSecret) = MlKem1024.Default.Encapsulate(EncapsulationKey);
        ciphertext[position] ^= 1;

        var rejected = MlKem1024.Default.Decapsulate(Seed, ciphertext);

        // z is the second half of the seed; this also fails if the halves were swapped.
        rejected.Should().Equal(NistAcvpPostQuantumTests.ImplicitRejectionSecret(Seed.AsSpan(32), ciphertext));
        rejected.Should().NotEqual(sharedSecret);
    }

    [Fact]
    public void Decapsulate_WithAnotherKey_GivesAnUnrelatedSecretAndNoError()
    {
        var (ciphertext, sharedSecret) = MlKem1024.Default.Encapsulate(EncapsulationKey);
        var otherSeed = RandomNumberGenerator.GetBytes(64);

        MlKem1024.Default.Decapsulate(otherSeed, ciphertext).Should()
            .Equal(NistAcvpPostQuantumTests.ImplicitRejectionSecret(otherSeed.AsSpan(32), ciphertext))
            .And.NotEqual(sharedSecret);
    }

    [Fact]
    public void Decapsulate_NeverThrows_ForBytesOfTheRightLength()
    {
        var zeros = new byte[1568];
        var ones = Enumerable.Repeat((byte)0xFF, 1568).ToArray();

        foreach (var ciphertext in Enumerable.Range(0, 200).Select(_ => RandomNumberGenerator.GetBytes(1568)).Append(zeros).Append(ones))
            MlKem1024.Default.Decapsulate(Seed, ciphertext).Should()
                .Equal(NistAcvpPostQuantumTests.ImplicitRejectionSecret(Seed.AsSpan(32), ciphertext));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(63)]
    [InlineData(65)]
    [InlineData(3168)] // the expanded decapsulation key
    public void ASeedOfAnotherLength_IsRefused(int length)
    {
        var seed = new byte[length];

        FluentActions.Invoking(() => MlKem1024.Default.DeriveEncapsulationKey(seed))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => MlKem1024.Default.Decapsulate(seed, new byte[1568]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1184)] // ML-KEM-768
    [InlineData(1567)]
    [InlineData(1569)]
    [InlineData(1665)] // a SecP384r1MLKEM1024 key share
    public void AnEncapsulationKeyOfAnotherLength_IsRefused(int length)
    {
        FluentActions.Invoking(() => MlKem1024.Default.Encapsulate(new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey")
            .WithMessage($"*must be 1568 bytes, but was {length}.*");
        FluentActions.Invoking(() => MlKem1024.Default.EncapsulateWithRandomness(new byte[length], new byte[32]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        MlKem1024.IsValidPublicKey(new byte[length]).Should().BeFalse();
    }

    [Fact]
    public void RefusingAnOversizedEncapsulationKey_DoesNotCopyIt()
    {
        var key = new byte[1 << 20];

        Allocated.ByRefusing(() => MlKem1024.Default.Encapsulate(key))
            .Should().BeLessThan(16 * 1024, "an exception and its message, and no copy of the key");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1088)] // ML-KEM-768
    [InlineData(1567)]
    [InlineData(1569)]
    public void ACiphertextOfAnotherLength_IsRefused(int length)
    {
        FluentActions.Invoking(() => MlKem1024.Default.Decapsulate(Seed, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("ciphertext");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void RandomnessOfAnotherLength_IsRefused(int length)
    {
        FluentActions.Invoking(() => MlKem1024.Default.EncapsulateWithRandomness(EncapsulationKey, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("randomness");
    }

    [Theory]
    [InlineData(3329)]
    [InlineData(4095)]
    public void ACoefficientAtOrAboveTheModulus_IsRefusedWhereverItIs(int value)
    {
        // The stub accepts everything, so this is NetCrypto's own check and not BouncyCastle's.
        var kem = new MlKem1024(new StubPostQuantumBackend());

        for (var index = 0; index < CoefficientCount; index++)
        {
            var key = WithCoefficient(EncapsulationKey, index, value);
            FluentActions.Invoking(() => kem.Encapsulate(key))
                .Should().ThrowExactly<ArgumentException>($"coefficient {index} is {value}")
                .WithParameterName("publicKey");
            MlKem1024.IsValidPublicKey(key).Should().BeFalse();
        }
    }

    [Fact]
    public void ACoefficientJustBelowTheModulus_IsAcceptedWhereverItIs()
    {
        var kem = new MlKem1024(new StubPostQuantumBackend());

        for (var index = 0; index < CoefficientCount; index++)
        {
            var key = WithCoefficient(EncapsulationKey, index, 3328);
            kem.Encapsulate(key);
            MlKem1024.IsValidPublicKey(key).Should().BeTrue();
        }

        // BouncyCastle draws the line at the same place.
        MlKem1024.Default.Encapsulate(WithCoefficient(EncapsulationKey, 0, 3328)).SharedSecret.Should().HaveCount(32);
        MlKem1024.Default.Encapsulate(WithCoefficient(EncapsulationKey, 1023, 3328)).SharedSecret.Should().HaveCount(32);
    }

    [Fact]
    public void TheMatrixSeed_IsNotSubjectToTheModulusCheck()
    {
        var key = EncapsulationKey.ToArray();
        key.AsSpan(^32..).Fill(0xFF);

        MlKem1024.Default.Encapsulate(key).SharedSecret.Should().HaveCount(32);
    }

    [Fact]
    public void TheBackend_GetsTheCheckedCopyOfTheKey()
    {
        // Another thread could change the caller's array between the modulus check and its use.
        var key = EncapsulationKey.ToArray();
        var backend = new StubPostQuantumBackend { CallersKey = key };

        new MlKem1024(backend).Encapsulate(key);

        backend.SeenKey.Key.Should().Equal(key);
        backend.SeenKey.IsCallersMemory.Should().BeFalse();
    }

    [Fact]
    public void AKeyThatChangesDuringTheCall_NeverReachesTheBackendUnchecked()
    {
        var key = EncapsulationKey.ToArray();
        var valid = key[1];
        var backend = new StubPostQuantumBackend();
        var front = new MlKem1024(backend);
        var done = false;
        var writer = new Thread(() =>
        {
            while (!Volatile.Read(ref done))
            {
                Volatile.Write(ref key[1], 0xFF); // the first coefficient is now at least 3840
                Volatile.Write(ref key[1], valid);
            }
        });
        writer.Start();

        try
        {
            for (var i = 0; i < 50_000; i++)
            {
                try
                {
                    front.Encapsulate(key);
                    MlKem1024.IsValidPublicKey(backend.SeenKey.Key).Should().BeTrue();
                }
                catch (ArgumentException ex) when (ex.ParamName == "publicKey")
                {
                    // the copy caught the invalid value, and the check refused it
                }
            }
        }
        finally
        {
            Volatile.Write(ref done, true);
            writer.Join();
        }
    }

    [Fact]
    public void TheCallersArrays_AreLeftAsTheyWere()
    {
        var seed = Seed.ToArray();
        var key = EncapsulationKey.ToArray();
        var (ciphertext, _) = MlKem1024.Default.Encapsulate(key);
        var sent = ciphertext.ToArray();

        MlKem1024.Default.DeriveEncapsulationKey(seed);
        MlKem1024.Default.Decapsulate(seed, sent);

        seed.Should().Equal(Seed);
        key.Should().Equal(EncapsulationKey);
        sent.Should().Equal(ciphertext);
    }

    [Fact]
    public void TheSharedInstance_IsSafeForConcurrentCalls()
    {
        Parallel.For(0, 64, _ =>
        {
            var seed = RandomNumberGenerator.GetBytes(64);
            var (ciphertext, sharedSecret) = MlKem1024.Default.Encapsulate(MlKem1024.Default.DeriveEncapsulationKey(seed));
            MlKem1024.Default.Decapsulate(seed, ciphertext).Should().Equal(sharedSecret);
        });
    }

    // Coefficients are 12 bits, two to three bytes, low bits first (FIPS 203 Algorithm 5).
    private static byte[] WithCoefficient(byte[] encapsulationKey, int index, int value)
    {
        var key = encapsulationKey.ToArray();
        var offset = index / 2 * 3;
        if (index % 2 == 0)
        {
            key[offset] = (byte)value;
            key[offset + 1] = (byte)(key[offset + 1] & 0xF0 | value >> 8);
        }
        else
        {
            key[offset + 1] = (byte)(key[offset + 1] & 0x0F | (value & 0x0F) << 4);
            key[offset + 2] = (byte)(value >> 4);
        }

        return key;
    }
}
