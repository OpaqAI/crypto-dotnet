using NetCid;

namespace NetCrypto;

/// <summary>
/// The Multikey string of a public key, for the four types that have a <c>MultibasePublicKey</c>:
/// the key type's multicodec varint followed by the key bytes as held, in the base its type requires.
/// </summary>
internal static class MultikeyText
{
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum.</exception>
    internal static string Encode(KeyType keyType, byte[] publicKey) =>
        Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), publicKey), BaseOf(keyType));

    // did:key v0.9 gives each key type one base. NetCid's Multikey refuses a key in the other one.
    private static MultibaseEncoding BaseOf(KeyType keyType) =>
        keyType == KeyType.MlDsa87 ? MultibaseEncoding.Base64Url : MultibaseEncoding.Base58Btc;
}
