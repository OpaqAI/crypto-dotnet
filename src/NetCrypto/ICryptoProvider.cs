using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Low-level signing and key agreement. Application code should use <see cref="ISigner"/> instead to sign.
/// Key encapsulation (ML-KEM) is <see cref="IKemProvider"/>.
/// </summary>
/// <remarks>
/// The in-memory stores and <see cref="KeyPairSigner"/> give an injected provider a call-scoped
/// private-key copy for signing or key agreement. They wipe that copy when the call exits.
/// Providers are trusted with the contents of the key during the operation. Provider instances
/// used by concurrent callers must support overlapping calls. In particular, ordinary signing
/// calls through <see cref="KeyPairSigner"/> can overlap even when they share one key pair.
/// </remarks>
public interface ICryptoProvider
{
    /// <summary>
    /// Sign data with the algorithm bound to <paramref name="keyType"/>. NIST-curve ECDSA
    /// (P-256, P-384, P-521) signatures are returned in DER form for back-compat. Callers
    /// that need IEEE P1363 (JOSE / COSE / WebAuthn) should use the
    /// <see cref="Sign(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, EcdsaSignatureFormat)"/>
    /// overload.
    /// </summary>
    /// <remarks>
    /// <b>ML-DSA-87</b> (FIPS 204) signs the data itself, not a hash of it, with an empty context, as
    /// RFC 9964 requires for JOSE and COSE. The signature is 4627 bytes. <see cref="DefaultCryptoProvider"/>
    /// mixes fresh random bytes into each one, so two signatures of the same data differ: do not compare
    /// signatures, verify them. The private key is the 32-byte seed.
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot sign:
    /// <see cref="KeyType.X25519"/>, <see cref="KeyType.MlKem1024"/>, or a value outside the enum. <see cref="DefaultCryptoProvider"/>
    /// names <paramref name="keyType"/>, and names <paramref name="privateKey"/> for a private key
    /// that is not valid for the key type.</exception>
    /// <exception cref="CryptographicException">For ML-DSA-87, the random generator or the post-quantum
    /// backend failed.</exception>
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);

    /// <summary>
    /// Verify a signature: DER for NIST-curve ECDSA (P-256, P-384, P-521), and the
    /// algorithm-native format for the other key types, which for secp256k1 is 64-byte compact
    /// <c>R‖S</c>. Use the <see cref="Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, EcdsaSignatureFormat)"/>
    /// overload to verify NIST-curve IEEE P1363 signatures.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>DER is strict.</b> For P-256, P-384 and P-521 a DER signature is accepted only as the
    /// DER encoding of <c>SEQUENCE { INTEGER r, INTEGER s }</c> with <c>r</c> and <c>s</c>
    /// positive, so each <c>(r, s)</c> has exactly one accepted spelling. This method returns
    /// <c>false</c>, and does not throw, for a missing or an extra leading zero byte on <c>r</c> or
    /// <c>s</c> (without its zero byte, a value whose first byte is <c>0x80</c> or more is
    /// negative), a negative or zero value, a length not in its shortest form, any element other
    /// than the two <c>INTEGER</c>s, and any byte after the <c>SEQUENCE</c>.
    /// <see cref="DefaultCryptoProvider"/> applies this rule before the platform verifier runs, so
    /// the answer is the same on every operating system (issue #83).
    /// </para>
    /// <para>
    /// <b>ECDSA signatures are still not unique per message.</b> For every ECDSA key type here
    /// (P-256/384/521 and secp256k1), both <c>(R, S)</c> and <c>(R, n-S)</c> are valid signatures
    /// over the same key and message, and this method accepts both: strict DER fixes how a pair is
    /// written, not which pair. Never treat accepted signature bytes as a unique identifier:
    /// keying a replay cache, deduplication set, or idempotency check on them is defeated by
    /// re-submitting the other signature. Bind replay protection to the message (a nonce, JTI, or
    /// digest), not to the signature.
    /// </para>
    /// <para>
    /// secp256k1 uses fixed-width 64-byte compact <c>R‖S</c> and signing emits low-S, but
    /// verification accepts high-S too, for RFC 8812 ES256K interoperability (issue #23). Neither
    /// RFC 8812 nor FIPS 186-5 imposes a low-S rule; it is a Bitcoin/BIP-62 convention. Protocols
    /// that genuinely require BIP-62/EIP-2 canonical signatures must enforce <c>S ≤ n/2</c>
    /// themselves at their own boundary — as <see cref="KeyInstanceSigner"/> does for recoverable output.
    /// </para>
    /// <para>
    /// <b>secp256k1 public keys.</b> <see cref="DefaultCryptoProvider"/> decodes a secp256k1 key
    /// only in the SEC1 grammar <see cref="KeyTypeExtensions.ToUncompressed"/> accepts: compressed
    /// (33 bytes, prefix <c>0x02</c> or <c>0x03</c>) or uncompressed (65 bytes, prefix <c>0x04</c>).
    /// It returns <c>false</c> for a hybrid encoding (prefix <c>0x06</c> or <c>0x07</c>), even of
    /// the signing key's own point (issue #83).
    /// </para>
    /// <para>
    /// <b>ML-DSA-87.</b> A signature that is not 4627 bytes returns <c>false</c>, like any other signature
    /// that does not verify, and so does one made with a context, because this method always uses an empty
    /// one. A public key that is not 2592 bytes throws, as it does for Ed25519; FIPS 204 §3.6.2 would return
    /// <c>false</c> for that too. <b>A failure of the backend throws <see cref="CryptographicException"/> and
    /// never returns <c>false</c></b>, because then nobody knows whether the signature is valid. Implementers
    /// must keep these two answers apart.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot verify:
    /// <see cref="KeyType.X25519"/>, <see cref="KeyType.MlKem1024"/>, or a value outside the enum. Or, for Ed25519, P-256, P-384,
    /// P-521 or ML-DSA-87, <paramref name="publicKey"/> has a length or SEC1 prefix the key type does not allow.
    /// <see cref="DefaultCryptoProvider"/> names the parameter at fault. It returns <c>false</c> for a
    /// secp256k1 public key it cannot decode, and for a NIST point of the right length that is not
    /// on the curve.</exception>
    /// <exception cref="CryptographicException">For ML-DSA-87, the post-quantum backend failed.</exception>
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    /// <summary>
    /// Sign data with an explicit NIST-curve ECDSA signature format. The other key types
    /// (Ed25519, secp256k1, ML-DSA-87) ignore <paramref name="format"/> and return their
    /// algorithm-native wire format — secp256k1 already returns 64-byte compact (R‖S),
    /// which matches <see cref="EcdsaSignatureFormat.IeeeP1363"/>.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot sign:
    /// <see cref="KeyType.X25519"/>, <see cref="KeyType.MlKem1024"/>, or a value outside the enum. Or <paramref name="format"/> is not
    /// a defined <see cref="EcdsaSignatureFormat"/>. <see cref="DefaultCryptoProvider"/> names the
    /// parameter at fault, <paramref name="format"/> whenever it is one of them, and names
    /// <paramref name="privateKey"/> for a private key that is not valid for the key type.</exception>
    /// <exception cref="CryptographicException">As for the other overload.</exception>
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format);

    /// <summary>
    /// Verify a NIST-curve ECDSA signature in the specified format. A DER signature passed
    /// with <see cref="EcdsaSignatureFormat.IeeeP1363"/> (or vice versa) returns
    /// <c>false</c> — not an exception. The other key types (Ed25519, secp256k1, ML-DSA-87) ignore
    /// <paramref name="format"/>.
    /// </summary>
    /// <remarks>
    /// For secp256k1, <paramref name="format"/> is ignored and the signature is always fixed-width
    /// compact <c>R‖S</c>. For P-256, P-384 and P-521, <see cref="EcdsaSignatureFormat.Der"/> is
    /// strict exactly as on the other overload — one accepted encoding per <c>(r, s)</c>, and
    /// <c>false</c> for any other spelling — and <see cref="EcdsaSignatureFormat.IeeeP1363"/> takes
    /// exactly twice the field length (64, 96 or 132 bytes). As with the other overload, every
    /// ECDSA key type accepts both <c>(R, S)</c> and <c>(R, n-S)</c> over the same key and message,
    /// so signature bytes are still not a unique identifier — see
    /// <see cref="Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// for what that means for replay caches and canonicality-sensitive protocols.
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot verify:
    /// <see cref="KeyType.X25519"/>, <see cref="KeyType.MlKem1024"/>, or a value outside the enum. Or <paramref name="format"/> is not
    /// a defined <see cref="EcdsaSignatureFormat"/>. Or <paramref name="publicKey"/> is refused as by
    /// the other overload. <see cref="DefaultCryptoProvider"/> names the parameter at fault,
    /// <paramref name="format"/> whenever it is one of them.</exception>
    /// <exception cref="CryptographicException">As for the other overload.</exception>
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format);

    /// <summary>
    /// Performs X25519 key agreement and returns an HKDF-SHA256-derived 32-byte key. Convenience wrapper
    /// for the common DIDComm/did:peer use case. Prefer <see cref="DeriveSharedSecret"/> when the caller
    /// needs to apply its own KDF (Concat KDF, HKDF with custom info, KMAC, etc.) or when working with
    /// the NIST P-curves.
    /// </summary>
    byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);

    /// <summary>
    /// Compute the raw ECDH shared secret "Z" between a local private key and a remote public key
    /// on the same curve. No KDF, no truncation, no normalization is applied. Callers are responsible
    /// for applying their own key-derivation function (Concat KDF, HKDF, KMAC, etc.) to the returned
    /// bytes before using them as keying material.
    /// </summary>
    /// <param name="keyType">
    /// One of: <see cref="KeyType.X25519"/>, <see cref="KeyType.P256"/>, <see cref="KeyType.P384"/>.
    /// (P-521 added in issue #61.) Other key types throw <see cref="ArgumentException"/>.
    /// </param>
    /// <param name="privateKey">Raw private key bytes for <paramref name="keyType"/>.</param>
    /// <param name="publicKey">Remote public key, encoded for <paramref name="keyType"/>:
    /// raw 32 bytes for X25519; SEC1 compressed (0x02/0x03 || X) or uncompressed (0x04 || X || Y) for NIST curves.</param>
    /// <returns>The raw ECDH shared secret "Z": 32 bytes for X25519 and P-256; 48 bytes for P-384 (X-coordinate of the shared point).</returns>
    /// <exception cref="ArgumentException">If <paramref name="keyType"/> is not an ECDH-capable curve, or a
    /// key is not one the provider can read for it, such as one with the wrong length or prefix. The
    /// exception names the parameter.</exception>
    /// <exception cref="CryptographicException">If key agreement fails (e.g. a NIST point that is not on the curve, or a low-order X25519 point).</exception>
    /// <remarks>
    /// This is a low-level primitive. Apply a NIST SP 800-56A-conformant KDF (Concat KDF, HKDF, KMAC)
    /// before using the output as keying material. See RFC 7518 §4.6 for the JOSE ECDH-ES binding.
    /// <para>
    /// For implementers: <see cref="CapableInMemoryKeyStore"/> checks the peer key itself before it
    /// calls this method, and passes only the encodings listed above. On a NIST curve,
    /// <paramref name="publicKey"/> is then a point on the curve, with its coordinates in range, and
    /// not the point at infinity. On X25519 it is not a low-order point, but it can have the top bit
    /// set, encode a coordinate at or above p, or lie on the curve's twist: X25519 as RFC 7748
    /// specifies it gives a shared secret for all of these. Other callers promise none of this, so a
    /// provider still validates the key itself.
    /// </para>
    /// <para>
    /// That store therefore reports a <see cref="CryptographicException"/> from this method as
    /// <see cref="KeyStoreError.Unavailable"/>, a failure of the provider. A provider that cannot use
    /// a peer key the store passed, because it does not support the encoding for example, throws
    /// <see cref="ArgumentException"/> naming <paramref name="publicKey"/>, which the store reports as
    /// a fault in the request.
    /// </para>
    /// </remarks>
    byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);
}
