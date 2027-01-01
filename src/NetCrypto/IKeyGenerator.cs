namespace NetCrypto;

/// <summary>Generates, restores and derives cryptographic key pairs.</summary>
/// <remarks>
/// A <see cref="KeyPair"/> an implementation returns belongs to the caller, which may dispose it
/// at any time. The request-based <c>GenerateAsync</c> and <c>ImportAsync</c> of
/// <see cref="CapableInMemoryKeyStore"/> check its shape, copy it, and dispose it. An implementation must not keep
/// using, or return again, a pair it has returned.
/// </remarks>
public interface IKeyGenerator
{
    /// <summary>Generate a new random key pair for the given key type.</summary>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum.
    /// <see cref="DefaultKeyGenerator"/> names <paramref name="keyType"/>.</exception>
    KeyPair Generate(KeyType keyType);

    /// <summary>Restore a key pair from an existing private key. For ML-KEM-1024 that is the 64-byte seed
    /// <c>d ‖ z</c>, not the expanded decapsulation key.</summary>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, or
    /// <paramref name="privateKey"/> is not a valid private key for it.
    /// <see cref="DefaultKeyGenerator"/> names the parameter at fault, <paramref name="keyType"/>
    /// when both are.</exception>
    KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey);

    /// <summary>
    /// Create a public-only key reference from a public key in its canonical encoding
    /// (compressed SEC1 point for the NIST and secp256k1 types). Implementations validate the
    /// length and, for the NIST and secp256k1 types, curve membership; for ML-KEM-1024, that every
    /// coefficient is below 3329 (FIPS 203 §7.2). They throw
    /// <see cref="ArgumentException"/> with parameter name <c>publicKey</c> on invalid input.
    /// </summary>
    /// <remarks>
    /// A valid key is not a trusted one: nothing here shows that anyone holds the private key. For some ML-KEM-1024
    /// keys, such as 1568 zero bytes, anyone who sees a ciphertext can compute its secret, and FIPS 203 accepts the
    /// key. Accept a key because of where it came from.
    /// </remarks>
    PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey);

    /// <summary>Derive an X25519 key agreement key from an Ed25519 key pair.</summary>
    KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair);

    /// <summary>
    /// Derive an X25519 public key from an Ed25519 public key using the birational map.
    /// Used during did:key resolution when only the public key is available.
    /// </summary>
    PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey);
}
