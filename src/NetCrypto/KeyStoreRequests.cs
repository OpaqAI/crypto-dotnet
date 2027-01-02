namespace NetCrypto;

/// <summary>
/// A request to create a new key inside the store, tagged with a caller-minted idempotency key.
/// </summary>
/// <remarks>
/// <para>
/// Replaying this request under the same <see cref="OperationId"/> returns the original result
/// with <see cref="KeyMutationResult.Replayed"/> set, so a retry after a lost acknowledgement
/// cannot double-create (or double-bill).
/// </para>
/// <para>
/// The record refuses a key type outside the <see cref="NetCrypto.KeyType"/> enum itself: the
/// constructor, an object initializer and a <c>with</c> expression that sets it all throw
/// <see cref="ArgumentException"/> naming <c>KeyType</c>, and a refused <c>with</c> leaves the source
/// request unchanged. It validates no other field. <c>default(KeyType)</c> is
/// <see cref="NetCrypto.KeyType.Ed25519"/>, a defined value, so the record cannot tell an unset key
/// type from Ed25519. <see cref="ICapableKeyStore.GenerateAsync"/> still requires a store to refuse
/// an undefined key type, and <see cref="CapableInMemoryKeyStore"/> checks it when the request
/// arrives, for a request built without this accessor.
/// </para>
/// </remarks>
/// <param name="OperationId">The caller-minted idempotency key for this logical operation.</param>
/// <param name="Alias">The alias to create the key under, within the store's namespace.</param>
/// <param name="KeyType">The type of key to create. Must be a member of the enum.</param>
/// <exception cref="ArgumentException"><paramref name="KeyType"/> is outside the
/// <see cref="NetCrypto.KeyType"/> enum, naming <c>KeyType</c>.</exception>
public sealed record KeyGenerateRequest(KeyOperationId OperationId, string Alias, KeyType KeyType)
{
    // Initialized from the constructor parameter and re-validated on init: a property initializer
    // alone is skipped by a with expression, which copies the field and calls the accessor (L11).
    private readonly KeyType _keyType = RequireDefined(KeyType);

    /// <summary>The type of key to create.</summary>
    /// <exception cref="ArgumentException">The value set by the constructor, an object initializer
    /// or a <c>with</c> expression is outside the <see cref="NetCrypto.KeyType"/> enum, naming
    /// <c>KeyType</c>.</exception>
    public KeyType KeyType
    {
        get => _keyType;
        init => _keyType = RequireDefined(value);
    }

    private static KeyType RequireDefined(KeyType keyType) => Enum.IsDefined(keyType)
        ? keyType
        : throw new ArgumentException(
            $"Key type {(int)keyType} is not a defined {nameof(NetCrypto.KeyType)}.", nameof(KeyType));
}

/// <summary>
/// A request to import externally-generated key material, tagged with a caller-minted
/// idempotency key.
/// </summary>
/// <remarks>
/// The material is transferred one way: at acceptance the store reads it once and the
/// caller's <see cref="TransferableKeyMaterial"/> latches permanently unreadable. A replay
/// under the same <see cref="OperationId"/> is recognized from public metadata alone and never
/// reads the secret.
/// </remarks>
/// <param name="OperationId">The caller-minted idempotency key for this logical operation.</param>
/// <param name="Alias">The alias to import the key under, within the store's namespace.</param>
/// <param name="Material">
/// The material to transfer. Consumed by an accepted import; still usable for one retry if the
/// import fails definitively before acceptance.
/// </param>
public sealed record KeyImportRequest(KeyOperationId OperationId, string Alias, TransferableKeyMaterial Material);

/// <summary>
/// A request to destroy a stored key, tagged with a caller-minted idempotency key.
/// </summary>
/// <remarks>
/// The <see cref="InstanceId"/> makes deletion precise: an alias that was already deleted and
/// re-created holds a <em>different</em> key instance, and this request will not destroy it.
/// </remarks>
/// <param name="OperationId">The caller-minted idempotency key for this logical operation.</param>
/// <param name="Alias">The alias to delete, within the store's namespace.</param>
/// <param name="InstanceId">The exact key instance the caller intends to destroy.</param>
public sealed record KeyDeleteRequest(KeyOperationId OperationId, string Alias, KeyInstanceId InstanceId);

/// <summary>
/// A request to sign a single byte string with a stored key, under an explicitly named
/// algorithm and encoding.
/// </summary>
/// <remarks>
/// The store signs the exact supplied bytes under exactly the requested advertised algorithm.
/// A mismatch between the algorithm and the addressed key, or an algorithm the store does not
/// advertise, fails with <see cref="KeyStoreError.Unsupported"/> before any backend work —
/// there is no fallback to a "close enough" curve, hash, or encoding.
/// </remarks>
/// <param name="Alias">The alias of the key to sign with, within the store's namespace.</param>
/// <param name="InstanceId">
/// The key instance the caller believes the alias holds. A stale id — because the alias was
/// deleted and re-created — fails rather than signing under a different key.
/// </param>
/// <param name="Algorithm">
/// The advertised algorithm identifier, which also fixes the observable signature encoding
/// (see <see cref="KeyStoreAlgorithms"/>).
/// </param>
/// <param name="Data">
/// The exact bytes to sign. Hashing, if the algorithm performs any, happens inside the
/// algorithm; nothing is prepended, appended, or canonicalized.
/// </param>
public sealed record KeySignRequest(
    string Alias, KeyInstanceId InstanceId, KeyStoreAlgorithmId Algorithm, ReadOnlyMemory<byte> Data);

/// <summary>
/// A request to sign a caller-supplied 32-byte digest with a stored secp256k1 key, producing a
/// <see cref="RecoverableSignature"/>.
/// </summary>
/// <remarks>
/// <para>
/// The by-reference counterpart to <see cref="Secp256k1Recoverable.Sign"/>, which takes a raw
/// private scalar. The digest is signed as-is: the store applies no hashing, so for EVM flows
/// the caller computes the Keccak-256 digest. The result carries the raw recovery id (0–3); EVM
/// <c>v</c>-encoding stays the wallet layer's job.
/// </para>
/// <para>
/// There is no algorithm identifier: <see cref="KeyStoreOperation.SignDigest"/> selects none,
/// because the key type fixes the curve, there is no pre-hash, and the encoding is
/// <see cref="RecoverableSignature"/>'s. A key of another type is refused with
/// <see cref="KeyStoreError.Unsupported"/> before signing.
/// </para>
/// <para>
/// Like the other request records except <see cref="KeyGenerateRequest"/>, which refuses a
/// <see cref="KeyGenerateRequest.KeyType"/> outside the enum on its own, this one validates
/// nothing itself, so <c>default</c> fields and <c>with</c> expressions can produce any shape. The store validates every field when the request arrives and reports a
/// fault against its <c>request</c> parameter.
/// </para>
/// </remarks>
/// <param name="Alias">The alias of the secp256k1 key to sign with, within the store's namespace.</param>
/// <param name="InstanceId">
/// The key instance the caller believes the alias holds. A stale id, because the alias was
/// deleted and re-created, fails rather than signing under a different key.
/// </param>
/// <param name="Digest32">
/// The digest to sign. Must be exactly 32 bytes. Its content is opaque to the store: an
/// all-zero digest is valid input.
/// </param>
public sealed record KeySignDigestRequest(string Alias, KeyInstanceId InstanceId, ReadOnlyMemory<byte> Digest32);

/// <summary>
/// A request to perform ECDH against a stored key-agreement key and return the raw shared
/// secret Z.
/// </summary>
/// <remarks>
/// No KDF, truncation, or normalization is applied — identical to
/// <see cref="ICryptoProvider.DeriveSharedSecret"/>. Apply a NIST SP 800-56A-conformant KDF
/// (Concat KDF, HKDF, KMAC) before using the result as keying material.
/// </remarks>
/// <param name="Alias">The alias of the key-agreement key, within the store's namespace.</param>
/// <param name="InstanceId">The key instance the caller believes the alias holds.</param>
/// <param name="Algorithm">The advertised ECDH algorithm identifier — see <see cref="KeyStoreAlgorithms"/>.</param>
/// <param name="PeerPublicKey">
/// The peer's public key, encoded for the algorithm: raw 32 bytes for X25519;
/// SEC1 compressed (<c>0x02</c>/<c>0x03</c> ‖ X) or uncompressed (<c>0x04</c> ‖ X ‖ Y) for the
/// NIST curves.
/// </param>
public sealed record KeyAgreementRequest(
    string Alias, KeyInstanceId InstanceId, KeyStoreAlgorithmId Algorithm, ReadOnlyMemory<byte> PeerPublicKey);

/// <summary>
/// A request to recover the shared secret from a KEM ciphertext with a stored key.
/// </summary>
/// <remarks>
/// A ciphertext that was changed, or made for another key, is not refused: the store returns a different
/// secret. See <see cref="ICapableKeyStore.DecapsulateAsync(KeyDecapsulateRequest, CancellationToken)"/>.
/// </remarks>
/// <param name="Alias">The alias of the KEM key, within the store's namespace.</param>
/// <param name="InstanceId">The key instance the caller believes the alias holds.</param>
/// <param name="Algorithm">The advertised KEM algorithm identifier: see <see cref="KeyStoreAlgorithms.MlKem1024"/>.</param>
/// <param name="Ciphertext">
/// The ciphertext, in exactly the length the algorithm fixes: 1568 bytes for ML-KEM-1024. An ML-KEM-1024
/// public key has the same length, so passing one here by mistake gives a secret, not an error.
/// </param>
public sealed record KeyDecapsulateRequest(
    string Alias, KeyInstanceId InstanceId, KeyStoreAlgorithmId Algorithm, ReadOnlyMemory<byte> Ciphertext);
