using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// What <see cref="IKemProvider.Encapsulate"/> returns: a ciphertext to send and a shared secret to keep.
/// </summary>
/// <remarks>
/// The secret is behind a method, not a property, so that serializing this object, or logging its
/// properties, does not write it. It is not cleared for you: clear the array
/// <see cref="GetSharedSecret"/> returns when you have used it. Clearing is best effort, as
/// <see cref="KeyPair"/> describes: the garbage collector may have moved the array and left the old bytes.
/// </remarks>
public sealed class KemEncapsulation
{
    private readonly byte[] _sharedSecret;

    /// <summary>
    /// Holds the two arrays, without copying them. For authors of an <see cref="IKemProvider"/>, who must
    /// not keep or change the arrays afterwards.
    /// </summary>
    /// <param name="ciphertext">The ciphertext, which is public.</param>
    /// <param name="sharedSecret">The shared secret.</param>
    /// <exception cref="ArgumentNullException">Either array is <c>null</c>.</exception>
    public KemEncapsulation(byte[] ciphertext, byte[] sharedSecret)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(sharedSecret);
        Ciphertext = ciphertext;
        _sharedSecret = sharedSecret;
    }

    /// <summary>The ciphertext to send to the recipient. The same array on every read.</summary>
    public byte[] Ciphertext { get; }

    /// <summary>
    /// The shared secret. Never send it. The same array on every call, and the only copy this object holds,
    /// so <see cref="CryptographicOperations.ZeroMemory"/> on it clears the secret here too.
    /// </summary>
    public byte[] GetSharedSecret() => _sharedSecret;
}
