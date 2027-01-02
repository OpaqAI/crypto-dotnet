using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// ML-DSA-87 signatures (FIPS 204, pure ML-DSA with a context) over an
/// <see cref="IPostQuantumBackend"/>. Internal: <see cref="DefaultCryptoProvider"/> and
/// <see cref="DefaultKeyGenerator"/> are the public way in, and they always use an empty context
/// (PRD FR-24 and FR-26).
/// </summary>
/// <remarks>
/// <para>
/// A private key is the 32-byte seed ξ, passed as <c>privateKey</c>. The 4896-byte expanded private key
/// is never accepted or returned. HashML-DSA and the externally computed message representative µ are not offered.
/// </para>
/// <para>
/// Every input is checked before random bytes are drawn and before the backend runs, so a wrong input is an
/// <see cref="ArgumentException"/> even when the platform generator fails, and any exception from the
/// backend is its own failure and becomes a <see cref="CryptographicException"/>.
/// </para>
/// </remarks>
internal sealed class MlDsa87
{
    internal const int SeedSize = 32;
    internal const int PublicKeySize = 2592;
    internal const int SignatureSize = 4627;
    internal const int MaxContextSize = 255;
    internal const int RandomnessSize = 32;

    // Fixed here for the reason DefaultKeyGenerator gives: nothing can validate what a replaced
    // generator returns (PRD FR-23 rule 1).
    private static readonly DefaultRandomSource PlatformRandom = new();

    internal static readonly MlDsa87 Default = new(new BouncyCastlePostQuantumBackend());

    private readonly IPostQuantumBackend _backend;

    internal MlDsa87(IPostQuantumBackend backend) => _backend = backend;

    /// <summary>The public key of a seed.</summary>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not 32 bytes.</exception>
    /// <exception cref="CryptographicException">The backend failed.</exception>
    internal byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        const string operation = "ML-DSA-87 key derivation";
        RawKeyGuard.RequireLength(privateKey, SeedSize, nameof(privateKey), "ML-DSA-87 seed");

        byte[] publicKey;
        try
        {
            publicKey = _backend.DeriveMlDsa87PublicKey(privateKey);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw(operation, ex);
        }

        return PostQuantumBackendFault.RequireOutput(publicKey, PublicKeySize, operation);
    }

    /// <summary>
    /// Signs <paramref name="message"/> under <paramref name="context"/>, which may be empty. Hedged, as
    /// FIPS 204 recommends: 32 bytes from the platform generator go into each signature, so signing the
    /// same message twice gives two different signatures.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not 32 bytes, or
    /// <paramref name="context"/> is longer than 255.</exception>
    /// <exception cref="CryptographicException">The platform generator or the backend failed.</exception>
    internal byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        RequireSigningInput(privateKey, context);

        Span<byte> randomness = stackalloc byte[RandomnessSize];
        try
        {
            PlatformRandom.Fill(randomness);
            return SignWithRandomness(privateKey, message, context, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    /// <summary>
    /// <see cref="Sign"/> with the FIPS 204 value <c>rnd</c> chosen by the caller, so that tests can fix
    /// it; 32 zero bytes give the deterministic variant. Nothing else may call it.
    /// </summary>
    internal byte[] SignWithRandomness(
        ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness)
    {
        const string operation = "ML-DSA-87 signing";
        RequireSigningInput(privateKey, context);
        RawKeyGuard.RequireLength(randomness, RandomnessSize, nameof(randomness), "ML-DSA-87 randomness");

        byte[] signature;
        try
        {
            signature = _backend.SignMlDsa87(privateKey, message, context, randomness);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw(operation, ex);
        }

        return PostQuantumBackendFault.RequireOutput(signature, SignatureSize, operation);
    }

    /// <summary>
    /// Whether <paramref name="signature"/> is valid for the message, the context and the key. A
    /// signature of any other length than 4627 bytes is <c>false</c>, as FIPS 204 requires.
    /// </summary>
    /// <remarks>
    /// The answer is only as good as the key. FIPS 204 has no check of a public key beyond its length, and
    /// for some, such as 2592 zero bytes, anyone can sign any message.
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="publicKey"/> is not 2592 bytes, or
    /// <paramref name="context"/> is longer than 255.</exception>
    /// <exception cref="CryptographicException">The backend failed, so there is no answer.</exception>
    internal bool Verify(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "ML-DSA-87 public key");
        RequireContext(context);
        if (signature.Length != SignatureSize)
            return false;

        try
        {
            return _backend.VerifyMlDsa87(publicKey, message, context, signature);
        }
        catch (Exception ex)
        {
            throw PostQuantumBackendFault.Threw("ML-DSA-87 verification", ex);
        }
    }

    private static void RequireSigningInput(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> context)
    {
        RawKeyGuard.RequireLength(privateKey, SeedSize, nameof(privateKey), "ML-DSA-87 seed");
        RequireContext(context);
    }

    private static void RequireContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextSize)
            throw new ArgumentException(
                $"The ML-DSA-87 context must be at most {MaxContextSize} bytes, but was {context.Length}.", nameof(context));
    }
}
