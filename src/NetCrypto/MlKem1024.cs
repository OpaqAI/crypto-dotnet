using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// ML-KEM-1024 key encapsulation (FIPS 203) over an <see cref="IPostQuantumBackend"/>. Internal: the
/// public operations are designed in issue #72 (PRD FR-24).
/// </summary>
/// <remarks>
/// <para>
/// A private key is the 64-byte seed <c>d ‖ z</c>, in that order. The 3168-byte expanded
/// decapsulation key is never accepted or returned.
/// </para>
/// <para>
/// Every input is checked before the backend runs, so any exception from the backend is its own
/// failure and becomes a <see cref="CryptographicException"/>.
/// </para>
/// </remarks>
internal sealed class MlKem1024
{
    internal const int SeedSize = 64;
    internal const int EncapsulationKeySize = 1568;
    internal const int CiphertextSize = 1568;
    internal const int SharedSecretSize = 32;
    internal const int RandomnessSize = 32;

    private const int Modulus = 3329;
    private const int MatrixSeedSize = 32; // ρ, the end of an encapsulation key

    // Fixed here for the reason DefaultKeyGenerator gives: nothing can validate what a replaced
    // generator returns (PRD FR-23 rule 1).
    private static readonly DefaultRandomSource PlatformRandom = new();

    internal static readonly MlKem1024 Default = new(new BouncyCastlePostQuantumBackend());

    private readonly IPostQuantumBackend _backend;

    internal MlKem1024(IPostQuantumBackend backend) => _backend = backend;

    /// <summary>The encapsulation (public) key of a seed.</summary>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not 64 bytes.</exception>
    /// <exception cref="CryptographicException">The backend failed.</exception>
    internal byte[] DeriveEncapsulationKey(ReadOnlySpan<byte> seed)
    {
        const string operation = "ML-KEM-1024 key derivation";
        RawKeyGuard.RequireLength(seed, SeedSize, nameof(seed), "ML-KEM-1024 seed");

        byte[] encapsulationKey;
        try
        {
            encapsulationKey = _backend.DeriveMlKem1024EncapsulationKey(seed);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw(operation, ex);
        }

        return PostQuantumBackendFault.RequireOutput(encapsulationKey, EncapsulationKeySize, operation);
    }

    /// <summary>
    /// Makes a fresh shared secret and its ciphertext for the holder of
    /// <paramref name="encapsulationKey"/>, with randomness from the platform generator.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="encapsulationKey"/> is not 1568 bytes, or
    /// fails the FIPS 203 modulus check.</exception>
    /// <exception cref="CryptographicException">The platform generator or the backend failed.</exception>
    internal (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> encapsulationKey)
    {
        Span<byte> randomness = stackalloc byte[RandomnessSize];
        try
        {
            PlatformRandom.Fill(randomness);
            return EncapsulateWithRandomness(encapsulationKey, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    /// <summary>
    /// <see cref="Encapsulate"/> with the FIPS 203 message <c>m</c> chosen by the caller. It exists to
    /// reproduce published vectors: whoever knows <c>m</c> knows the shared secret. Nothing else may
    /// call it.
    /// </summary>
    internal (byte[] Ciphertext, byte[] SharedSecret) EncapsulateWithRandomness(
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> randomness)
    {
        const string operation = "ML-KEM-1024 encapsulation";
        RawKeyGuard.RequireLength(
            encapsulationKey, EncapsulationKeySize, nameof(encapsulationKey), "ML-KEM-1024 encapsulation key");
        RawKeyGuard.RequireLength(randomness, RandomnessSize, nameof(randomness), "ML-KEM-1024 randomness");

        // One private copy is both checked and used, so the key cannot change in between.
        var checkedKey = encapsulationKey.ToArray();
        if (!HasReducedCoefficients(checkedKey))
            throw new ArgumentException(
                "The ML-KEM-1024 encapsulation key has a coefficient that is not below 3329 (FIPS 203 modulus check).",
                nameof(encapsulationKey));

        (byte[] Ciphertext, byte[] SharedSecret) result;
        try
        {
            result = _backend.EncapsulateMlKem1024(checkedKey, randomness);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw(operation, ex);
        }

        return (
            PostQuantumBackendFault.RequireOutput(result.Ciphertext, CiphertextSize, operation),
            PostQuantumBackendFault.RequireOutput(result.SharedSecret, SharedSecretSize, operation));
    }

    /// <summary>
    /// Recovers the shared secret from <paramref name="ciphertext"/>.
    /// </summary>
    /// <remarks>
    /// <b>A secret is returned for every ciphertext of the right length.</b> One that was not made for
    /// this key, or was changed on the way, gives a different secret that looks as random as a real one
    /// (FIPS 203 implicit rejection). The caller learns of it only when the two sides' secrets do not
    /// match, for example when an AEAD tag fails.
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not 64 bytes, or
    /// <paramref name="ciphertext"/> is not 1568.</exception>
    /// <exception cref="CryptographicException">The backend failed.</exception>
    internal byte[] Decapsulate(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext)
    {
        const string operation = "ML-KEM-1024 decapsulation";
        RawKeyGuard.RequireLength(seed, SeedSize, nameof(seed), "ML-KEM-1024 seed");
        RawKeyGuard.RequireLength(ciphertext, CiphertextSize, nameof(ciphertext), "ML-KEM-1024 ciphertext");

        byte[] sharedSecret;
        try
        {
            sharedSecret = _backend.DecapsulateMlKem1024(seed, ciphertext);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw(operation, ex);
        }

        return PostQuantumBackendFault.RequireOutput(sharedSecret, SharedSecretSize, operation);
    }

    // FIPS 203 §7.2 check 2: decoding and re-encoding the key gives the same bytes exactly when every
    // 12-bit coefficient is below q. An encapsulation key is public, so this may stop early.
    private static bool HasReducedCoefficients(ReadOnlySpan<byte> encapsulationKey)
    {
        var encoded = encapsulationKey[..^MatrixSeedSize];
        for (var i = 0; i < encoded.Length; i += 3)
        {
            var first = encoded[i] | (encoded[i + 1] & 0x0F) << 8;
            var second = encoded[i + 1] >> 4 | encoded[i + 2] << 4;
            if (first >= Modulus || second >= Modulus)
                return false;
        }

        return true;
    }
}
