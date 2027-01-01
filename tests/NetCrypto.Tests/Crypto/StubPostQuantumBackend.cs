namespace NetCrypto.Tests.Crypto;

/// <summary>A backend that computes nothing: each operation returns zeros of the right length unless told otherwise.</summary>
internal sealed class StubPostQuantumBackend : IPostQuantumBackend
{
    /// <summary>Thrown by every operation when set.</summary>
    public Exception? Failure { get; init; }

    /// <summary>Returned in place of every byte array when <see cref="ReplacesOutput"/> is set.</summary>
    public byte[]? Output { get; init; }

    public bool ReplacesOutput { get; init; }

    /// <summary>Returned by encapsulation when set.</summary>
    public (byte[] Ciphertext, byte[] SharedSecret)? Encapsulated { get; init; }

    public byte[] DeriveMlKem1024EncapsulationKey(ReadOnlySpan<byte> seed) => Result(MlKem1024.EncapsulationKeySize);

    /// <summary>The encapsulation key the last encapsulation was given, and whether it was this caller's own memory.</summary>
    public (byte[] Key, bool IsCallersMemory) SeenKey { get; private set; }

    public byte[] CallersKey { get; init; } = [];

    /// <summary>The randomness the last encapsulation or signature was given.</summary>
    public byte[] SeenRandomness { get; private set; } = [];

    public (byte[] Ciphertext, byte[] SharedSecret) EncapsulateMlKem1024(
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> randomness)
    {
        SeenKey = (encapsulationKey.ToArray(), encapsulationKey.Overlaps(CallersKey));
        SeenRandomness = randomness.ToArray();
        return Encapsulated ?? (Result(MlKem1024.CiphertextSize), Result(MlKem1024.SharedSecretSize));
    }

    /// <summary>How many decapsulations reached this backend.</summary>
    public int DecapsulateCalls { get; private set; }

    /// <summary>
    /// The ciphertext the last decapsulation was given, whether it was <see cref="CallersCiphertext"/>
    /// itself, and whether the seed was <see cref="StoredSeed"/> itself.
    /// </summary>
    public (byte[] Ciphertext, bool IsCallersMemory, bool IsStoredSeed) SeenDecapsulation { get; private set; }

    public byte[] CallersCiphertext { get; init; } = [];

    public byte[] StoredSeed { get; set; } = [];

    /// <summary>Runs at the start of a decapsulation, when set.</summary>
    public Action? OnDecapsulate { get; init; }

    public byte[] DecapsulateMlKem1024(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext)
    {
        DecapsulateCalls++;
        SeenDecapsulation = (ciphertext.ToArray(), ciphertext.Overlaps(CallersCiphertext), seed.Overlaps(StoredSeed));
        OnDecapsulate?.Invoke();
        return Result(MlKem1024.SharedSecretSize);
    }

    public byte[] DeriveMlDsa87PublicKey(ReadOnlySpan<byte> seed) => Result(MlDsa87.PublicKeySize);

    public byte[] SignMlDsa87(
        ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness)
    {
        SeenRandomness = randomness.ToArray();
        return Result(MlDsa87.SignatureSize);
    }

    public bool VerifyMlDsa87(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) =>
        Failure is null ? true : throw Failure;

    private byte[] Result(int length)
    {
        if (Failure is not null)
            throw Failure;
        return ReplacesOutput ? Output! : new byte[length];
    }
}
