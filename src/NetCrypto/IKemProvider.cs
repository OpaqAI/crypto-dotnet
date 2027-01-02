using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Key encapsulation (KEM). The sender uses the recipient's public key to make a shared secret and a
/// ciphertext, and the recipient recovers the same secret from the ciphertext.
/// </summary>
/// <remarks>
/// <para>
/// The supported key type is <see cref="KeyType.MlKem1024"/> (FIPS 203). <see cref="DefaultKemProvider"/>
/// is the default implementation. For a key that stays in a key store, use
/// <see cref="ICapableKeyStore.DecapsulateAsync(KeyDecapsulateRequest, CancellationToken)"/> instead of
/// <see cref="Decapsulate"/>.
/// </para>
/// <para>
/// A KEM does not authenticate anyone. Whoever has the public key can make a ciphertext for it, and the
/// recipient does not learn who did.
/// </para>
/// </remarks>
public interface IKemProvider
{
    /// <summary>Makes a fresh shared secret and its ciphertext for the holder of a public key.</summary>
    /// <remarks>
    /// Send the ciphertext and keep the shared secret, which you clear after use. Check first whose key
    /// <paramref name="publicKey"/> is: this method cannot. FIPS 203 allows some keys, such as 1568 zero bytes,
    /// for which anyone who sees the ciphertext can compute the secret, and they are not refused here.
    /// </remarks>
    /// <param name="keyType">A KEM key type: <see cref="KeyType.MlKem1024"/>.</param>
    /// <param name="publicKey">The recipient's public key: 1568 bytes for ML-KEM-1024.</param>
    /// <returns>A new ciphertext and a new secret. Two calls with one key give different ones.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is not a KEM key type, checked first;
    /// or <paramref name="publicKey"/> is not a valid public key for it. For ML-KEM-1024 that is another
    /// length, or a coefficient that is not below 3329 (FIPS 203 §7.2). The exception names the
    /// parameter.</exception>
    /// <exception cref="CryptographicException">The random generator or the backend failed.</exception>
    KemEncapsulation Encapsulate(KeyType keyType, ReadOnlySpan<byte> publicKey);

    /// <summary>Recovers the shared secret from a ciphertext.</summary>
    /// <remarks>
    /// <b>A wrong ciphertext is not an error.</b> A ciphertext that was changed, or made for another key,
    /// gives a different secret of the same length, and nothing says so (FIPS 203 implicit rejection).
    /// Use the secret in an authenticated step, such as an AEAD or a key-confirmation MAC, before you
    /// trust that the two sides share it.
    /// </remarks>
    /// <param name="keyType">A KEM key type: <see cref="KeyType.MlKem1024"/>.</param>
    /// <param name="privateKey">The private key: the 64-byte seed for ML-KEM-1024.</param>
    /// <param name="ciphertext">The ciphertext: 1568 bytes for ML-KEM-1024. A public key has the same
    /// length, so passing one here by mistake gives a secret, not an error.</param>
    /// <returns>The shared secret, 32 bytes for ML-KEM-1024, in a new array. The caller owns it: clear it
    /// with <see cref="CryptographicOperations.ZeroMemory"/> after use. Clearing is best effort, as
    /// <see cref="KeyPair"/> describes.</returns>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is not a KEM key type, checked first;
    /// or <paramref name="privateKey"/> or <paramref name="ciphertext"/> has the wrong length for it. The
    /// exception names the parameter.</exception>
    /// <exception cref="CryptographicException">The backend failed.</exception>
    byte[] Decapsulate(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext);
}
