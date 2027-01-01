using NetCid;

namespace NetCrypto;

/// <summary>
/// The Multikey string of a public key, for the four types that have a <c>MultibasePublicKey</c>:
/// base58btc of the key type's multicodec varint followed by the key bytes as held.
/// </summary>
internal static class MultikeyText
{
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum.</exception>
    internal static string Encode(KeyType keyType, byte[] publicKey) =>
        Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), publicKey), MultibaseEncoding.Base58Btc);
}
