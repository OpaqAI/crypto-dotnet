using NetCid;

namespace NetCrypto;

/// <summary>
/// A public-key-only reference (no private key material).
/// Returned by <see cref="IKeyGenerator.FromPublicKey"/>.
/// </summary>
/// <remarks>
/// Only <see cref="IKeyGenerator.FromPublicKey"/> validates the key. A reference built directly
/// with an object initializer holds whatever bytes it was given, for any <see cref="KeyType"/>:
/// to import a key from outside, use <see cref="IKeyGenerator.FromPublicKey"/>.
/// </remarks>
public sealed class PublicKeyReference
{
    private readonly byte[] _publicKey = [];

    /// <summary>The type of the referenced key.</summary>
    public required KeyType KeyType { get; init; }

    /// <summary>
    /// The raw public key bytes. Defensively copied on both set and get: mutating the returned
    /// array (or the array used to initialize the property) never alters this reference.
    /// </summary>
    public required byte[] PublicKey
    {
        get => (byte[])_publicKey.Clone();
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            _publicKey = (byte[])value.Clone();
        }
    }

    /// <summary>
    /// The public key as a Multikey value: base58btc (<c>z</c>), or base64url (<c>u</c>) for ML-DSA-87, of
    /// the key type's multicodec varint followed by <see cref="PublicKey"/> as held.
    /// </summary>
    /// <remarks>
    /// For a reference from <see cref="IKeyGenerator.FromPublicKey"/>, which holds the form the
    /// multicodec table defines (compressed SEC1 for the EC types),
    /// <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> (or
    /// <see cref="Multikey.Decode(string)"/>) is the strict inverse: it returns this codec and key,
    /// and refuses any other base, a non-minimal varint, a codec that is not a public key type, a
    /// wrong length and an EC key that is not compressed. It does not check the point: pass the
    /// result to <see cref="IKeyGenerator.FromPublicKey"/>. Do not read keys with
    /// <see cref="Multibase.Decode(string)"/>, which reads base58btc, base64url, base32 and base36 (the
    /// last two in either case, mixed case included) for every key type, so several strings decode to one key. A reference built
    /// with an object initializer is encoded as given; for an uncompressed EC key the result is not
    /// a Multikey value, and <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> refuses it.
    /// <para>
    /// <b>ML-KEM-1024.</b> The W3C has not chosen a text form for these keys, so this string may change in a
    /// later version, and did:key does not define them: compare <see cref="PublicKey"/>, and do not publish
    /// the string as a did:key. Encoding one takes milliseconds, so keep the string.
    /// </para>
    /// </remarks>
    public string MultibasePublicKey => MultikeyText.Encode(KeyType, _publicKey);
}
