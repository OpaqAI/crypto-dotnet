namespace NetCrypto;

/// <summary>Supported cryptographic key types.</summary>
public enum KeyType
{
    /// <summary>Ed25519 signing key (EdDSA).</summary>
    Ed25519,

    /// <summary>X25519 key-agreement key (ECDH over Curve25519).</summary>
    X25519,

    /// <summary>NIST P-256 (secp256r1) key.</summary>
    P256,

    /// <summary>NIST P-384 (secp384r1) key.</summary>
    P384,

    /// <summary>secp256k1 key.</summary>
    Secp256k1,

    /// <summary>NIST P-521 (secp521r1) key.</summary>
    P521,

    /// <summary>
    /// ML-KEM-1024 key (FIPS 203), for key encapsulation with <see cref="IKemProvider"/>. The public
    /// key is the 1568-byte encapsulation key. The private key is the 64-byte seed <c>d ‖ z</c>, never
    /// the 3168-byte expanded decapsulation key. It cannot sign or agree, and it has no JWK form here.
    /// </summary>
    // Explicit: 6 and 7 meant other key types before 3.0.0 (#151). Do not reuse them.
    MlKem1024 = 8,

    /// <summary>
    /// ML-DSA-87 signing key (FIPS 204). The public key is 2592 bytes. The private key is the 32-byte
    /// seed <c>ξ</c>, never the 4896-byte expanded private key.
    /// </summary>
    MlDsa87 = 9,
}
