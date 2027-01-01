using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace NetCrypto;

/// <summary>
/// ML-KEM-1024 and ML-DSA-87 from BouncyCastle.Cryptography, which is managed code and so runs on
/// every platform .NET does. This is the only file in NetCrypto that names a BouncyCastle type.
/// </summary>
/// <remarks>
/// <para>
/// <b>What stays in memory.</b> The seed copies and the random bytes made here are cleared. What
/// BouncyCastle makes from them is not, and it gives no way to clear it: the expanded private key, its
/// copies of an ML-KEM seed and of the random bytes, and the secret intermediate values stay on the heap until the garbage
/// collector reuses the memory, and some stay on the stack until it is overwritten. An expanded private
/// key is as good as the seed. Every signature and decapsulation expands the key again, so each one
/// leaves another copy.
/// </para>
/// <para>
/// PRD FR-24 records the review of BouncyCastle's timing behavior and its FIPS 140-3 status.
/// </para>
/// </remarks>
internal sealed class BouncyCastlePostQuantumBackend : IPostQuantumBackend
{
    public byte[] DeriveMlKem1024EncapsulationKey(ReadOnlySpan<byte> seed) =>
        ImportMlKemSeed(seed).GetPublicKeyEncoded();

    public (byte[] Ciphertext, byte[] SharedSecret) EncapsulateMlKem1024(
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> randomness)
    {
        var key = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, encapsulationKey.ToArray());
        using var draw = new SingleDraw(randomness);

        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
        encapsulator.Init(new ParametersWithRandom(key, new SecureRandom(draw)));
        var ciphertext = new byte[encapsulator.EncapsulationLength];
        var sharedSecret = new byte[encapsulator.SecretLength];
        try
        {
            encapsulator.Encapsulate(ciphertext, sharedSecret);
            draw.RequireHandedOut();
            return (ciphertext, sharedSecret);
        }
        catch
        {
            // Nobody will receive the secret, so nobody else can clear it.
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw;
        }
    }

    public byte[] DecapsulateMlKem1024(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext) =>
        Decapsulate(ImportMlKemSeed(seed), ciphertext);

    public byte[] DeriveMlDsa87PublicKey(ReadOnlySpan<byte> seed) =>
        ImportMlDsaSeed(seed).GetPublicKeyEncoded();

    public byte[] SignMlDsa87(
        ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness) =>
        Sign(ImportMlDsaSeed(seed), message, context, randomness);

    public bool VerifyMlDsa87(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        var key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, publicKey.ToArray());
        var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
        verifier.Init(forSigning: false, new ParametersWithContext(key, context.ToArray()));
        verifier.BlockUpdate(message);
        return verifier.VerifySignature(signature.ToArray());
    }

    // The steps below take BouncyCastle's key object instead of a seed. NIST publishes its
    // decapsulation and signing vectors with the expanded key only, so the vector tests import that and
    // then run exactly what production runs.

    internal static byte[] Decapsulate(MLKemPrivateKeyParameters key, ReadOnlySpan<byte> ciphertext)
    {
        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
        decapsulator.Init(key);
        var sharedSecret = new byte[decapsulator.SecretLength];

        try
        {
            // BouncyCastle reads the ciphertext three times; the copy makes those reads agree.
            decapsulator.Decapsulate(ciphertext.ToArray(), sharedSecret);
            return sharedSecret;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw;
        }
    }

    internal static byte[] Sign(
        MLDsaPrivateKeyParameters key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness)
    {
        using var draw = new SingleDraw(randomness);

        // Always the hedged mode: with 32 zero bytes it is FIPS 204's deterministic variant.
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
        signer.Init(forSigning: true, new ParametersWithContext(
            new ParametersWithRandom(key, new SecureRandom(draw)), context.ToArray()));
        signer.BlockUpdate(message);
        var signature = signer.GenerateSignature();
        draw.RequireHandedOut();
        return signature;
    }

    internal static MLKemPrivateKeyParameters ImportMlKemSeed(ReadOnlySpan<byte> seed)
    {
        var copy = seed.ToArray();
        try
        {
            return MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    internal static MLDsaPrivateKeyParameters ImportMlDsaSeed(ReadOnlySpan<byte> seed)
    {
        // Pinned, so that the garbage collector cannot move it and leave the old bytes behind. BouncyCastle
        // makes no copy of its own, as it does of an ML-KEM seed, so clearing this one leaves none.
        var copy = GC.AllocateArray<byte>(seed.Length, pinned: true);
        try
        {
            seed.CopyTo(copy);

            // The returned object keeps a reference to this array, not a copy, so its seed reads as zeros
            // from here on. Only GetSeed and re-encoding use it.
            return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// Hands BouncyCastle the bytes an operation was given, once and in one piece. Anything else it might
    /// ask for is refused, and so is a result made without asking. So a release that asked for another
    /// amount, or not at all, fails instead of reusing, padding or leaving out the randomness.
    /// </summary>
    internal sealed class SingleDraw(ReadOnlySpan<byte> randomness) : IRandomGenerator, IDisposable
    {
        private readonly byte[] _bytes = randomness.ToArray();
        private bool _handedOut;
        private bool _disposed;

        public void NextBytes(Span<byte> bytes)
        {
            if (_handedOut || _disposed || bytes.Length != _bytes.Length)
                throw new InvalidOperationException("The backend asked for randomness the operation does not define.");

            _handedOut = true;
            _bytes.CopyTo(bytes);
        }

        public void NextBytes(byte[] bytes) => NextBytes(bytes.AsSpan());

        public void NextBytes(byte[] bytes, int start, int len) => NextBytes(bytes.AsSpan(start, len));

        /// <summary>
        /// Throws unless the bytes were handed out. A result made without them looks like any other, but
        /// anyone could compute the secret, and the signature would not be hedged.
        /// </summary>
        public void RequireHandedOut()
        {
            if (!_handedOut)
                throw new InvalidOperationException("The backend did not ask for the operation's randomness.");
        }

        public void AddSeedMaterial(byte[] seed) => throw Reseeded();

        public void AddSeedMaterial(ReadOnlySpan<byte> seed) => throw Reseeded();

        public void AddSeedMaterial(long seed) => throw Reseeded();

        public void Dispose()
        {
            _disposed = true; // what is left now is zeros, which must never be handed out
            CryptographicOperations.ZeroMemory(_bytes);
        }

        private static InvalidOperationException Reseeded() => new("The operation's randomness cannot be reseeded.");
    }
}
