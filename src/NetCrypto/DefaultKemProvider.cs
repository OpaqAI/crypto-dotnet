namespace NetCrypto;

/// <summary>The default <see cref="IKemProvider"/>: ML-KEM-1024 (FIPS 203).</summary>
/// <remarks>
/// Encapsulation draws its randomness from the platform generator. No parameter supplies it, because
/// whoever knows it knows the secret. NetCrypto clears the copies it makes of the private key and of the
/// random bytes. BouncyCastle, the backend, makes its own, among them an expanded private key on every
/// <see cref="Decapsulate"/>, and has no way to clear them: they stay in managed memory until the garbage
/// collector reuses it.
/// </remarks>
public sealed class DefaultKemProvider : IKemProvider
{
    /// <inheritdoc />
    public KemEncapsulation Encapsulate(KeyType keyType, ReadOnlySpan<byte> publicKey)
    {
        RequireKemKeyType(keyType);
        var (ciphertext, sharedSecret) = MlKem1024.Default.Encapsulate(publicKey);
        return new KemEncapsulation(ciphertext, sharedSecret);
    }

    /// <inheritdoc />
    public byte[] Decapsulate(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
    {
        RequireKemKeyType(keyType);
        return MlKem1024.Default.Decapsulate(privateKey, ciphertext);
    }

    // ML-KEM-1024 is the only KEM here. A second one needs a switch in both methods above.
    private static void RequireKemKeyType(KeyType keyType)
    {
        if (keyType != KeyType.MlKem1024)
            throw RawKeyGuard.UnsupportedOperation(keyType, KeyStoreOperation.Decapsulate);
    }
}
