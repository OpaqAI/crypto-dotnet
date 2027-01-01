namespace NetCrypto;

/// <summary>
/// The seam between NetCrypto and whatever computes ML-KEM-1024 (FIPS 203) and ML-DSA-87
/// (FIPS 204). <see cref="MlKem1024"/> and <see cref="MlDsa87"/> are its only callers.
/// </summary>
/// <remarks>
/// <para>
/// The caller guarantees the inputs: every span has exactly the length the algorithm fixes, an
/// encapsulation key has passed the FIPS 203 modulus check, and a context is at most 255 bytes. So
/// an exception from an implementation is the implementation's failure, whatever its type, and the
/// callers report it as one.
/// </para>
/// <para>
/// An implementation draws no randomness. What an operation needs is a parameter, so production
/// and the published test vectors run the same code, and the platform generator stays the only
/// source production uses (PRD FR-23). Private keys are seeds: <c>d ‖ z</c> for ML-KEM, and ξ for
/// ML-DSA. An implementation must be safe for concurrent calls, and must not keep an array it
/// returns. Its callers check the length of a result and trust the rest (PRD FR-24 rule 5).
/// </para>
/// </remarks>
internal interface IPostQuantumBackend
{
    /// <summary>ML-KEM.KeyGen from <c>d ‖ z</c> (64 bytes). Returns the encapsulation key.</summary>
    byte[] DeriveMlKem1024EncapsulationKey(ReadOnlySpan<byte> seed);

    /// <summary>ML-KEM.Encaps with the 32-byte message <c>m</c> given as <paramref name="randomness"/>.</summary>
    (byte[] Ciphertext, byte[] SharedSecret) EncapsulateMlKem1024(
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> randomness);

    /// <summary>ML-KEM.Decaps. A ciphertext that does not belong to the key gives the implicit
    /// rejection secret, not an error.</summary>
    byte[] DecapsulateMlKem1024(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext);

    /// <summary>ML-DSA.KeyGen from ξ (32 bytes). Returns the public key.</summary>
    byte[] DeriveMlDsa87PublicKey(ReadOnlySpan<byte> seed);

    /// <summary>ML-DSA.Sign, pure, with the 32-byte <c>rnd</c> given as <paramref name="randomness"/>.</summary>
    byte[] SignMlDsa87(
        ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness);

    /// <summary>ML-DSA.Verify, pure. Any signature of the right length that is not valid is
    /// <c>false</c>, never an exception.</summary>
    bool VerifyMlDsa87(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature);
}
