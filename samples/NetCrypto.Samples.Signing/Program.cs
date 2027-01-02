using NetCrypto;

// ============================================================
// NetCrypto Samples — Signing
// ============================================================
// ICryptoProvider / DefaultCryptoProvider: Sign and Verify for
// every signing-capable KeyType, plus EcdsaSignatureFormat —
// the same P-256 key emitting DER and IEEE P1363 signatures —
// and what is different about ML-DSA-87, the post-quantum one.

try
{
    // Code against the ICryptoProvider interface (not the concrete class) so the
    // crypto backend can be swapped — e.g. for an HSM-backed provider — without
    // touching any calling code. DefaultCryptoProvider is the stock software one.
    ICryptoProvider crypto = new DefaultCryptoProvider();
    IKeyGenerator keyGen = new DefaultKeyGenerator();

    var message = "NetCrypto signing sample"u8.ToArray();

    // -------------------------------------------------------
    // 1. Sign / Verify round-trip for each signing-capable key type
    // -------------------------------------------------------
    Console.WriteLine("=== Sign / Verify per key type ===");

    // X25519 and ML-KEM-1024 are deliberately missing from this list: one is for key
    // agreement and the other for key encapsulation. Every other KeyType supports Sign/Verify.
    KeyType[] signingKeyTypes =
    [
        KeyType.Ed25519,    // EdDSA — fixed 64-byte signature
        KeyType.P256,       // ECDSA over NIST P-256 (JOSE "ES256")
        KeyType.P384,       // ECDSA over NIST P-384 (JOSE "ES384")
        KeyType.P521,       // ECDSA over NIST P-521 (JOSE "ES512")
        KeyType.Secp256k1,  // ECDSA over secp256k1 — 64-byte compact R‖S; signing is low-S
        KeyType.MlDsa87,    // ML-DSA-87 (FIPS 204), post-quantum — fixed 4627-byte signature (section 4)
    ];

    foreach (var keyType in signingKeyTypes)
    {
        // One Sign/Verify API covers every algorithm: the KeyType selects the
        // algorithm, so callers never bind to a specific crypto library.
        // WithPrivateKey lends the private key for one call, without a copy that
        // nobody clears, and `using` clears the key pair.
        using var keyPair = keyGen.Generate(keyType);
        var signature = keyPair.WithPrivateKey(privateKey => crypto.Sign(keyType, privateKey, message));

        // A genuine signature must verify against the matching public key...
        var valid = crypto.Verify(keyType, keyPair.PublicKey, message, signature);

        // ...and must fail once the data changes. Verify reports tampering by
        // returning false — never by throwing — so callers have one code path
        // for "bad signature" regardless of why it is bad.
        var tampered = crypto.Verify(keyType, keyPair.PublicKey, "tampered!"u8, signature);

        Console.WriteLine($"  {keyType,-10}  sig {signature.Length,4} bytes  verify={valid}  tamperedVerify={tampered}");
        Check(valid, $"{keyType} signature verifies");
        Check(!tampered, $"{keyType} rejects tampered data");
    }
    Console.WriteLine();

    // ECDSA signatures are not unique per message. For EVERY ECDSA key type above — P-256/384/521
    // and secp256k1 — (R, S) and (R, n-S) are both valid over the same key and message, and Verify
    // accepts both. DER verification is strict (one accepted encoding per (R, S), section 2), but
    // that fixes how a pair is written, not which pair. So never key a replay cache or dedup set on
    // signature bytes; bind replay protection to the message (nonce/jti/digest) instead. secp256k1
    // signing still emits low-S, and only verification is permissive, for RFC 8812 ES256K interop
    // (issue #23). Bitcoin/EVM protocols that require BIP-62/EIP-2 canonicality must enforce
    // S <= n/2 themselves.

    // -------------------------------------------------------
    // 2. EcdsaSignatureFormat — the SAME P-256 key, two wire formats
    // -------------------------------------------------------
    Console.WriteLine("=== EcdsaSignatureFormat — DER vs IEEE P1363 ===");

    var p256 = keyGen.Generate(KeyType.P256);

    // DER wraps r and s in an ASN.1 SEQUENCE whose length varies (at most 72
    // bytes for P-256, usually 70-72, depending on the leading-zero padding and
    // size of r and s). X.509, CMS, and generic DID proofs expect DER, so it is
    // the library default.
    var derSig = crypto.Sign(KeyType.P256, p256.PrivateKey, message, EcdsaSignatureFormat.Der);

    // IEEE P1363 is the raw concatenation R‖S, each value zero-padded to the
    // curve's field width: exactly 32 + 32 = 64 bytes for P-256. JOSE / JWS
    // (RFC 7515 §3.4), COSE, and WebAuthn mandate this format because the
    // signature is base64url-encoded straight into the token and consumers
    // split it at the midpoint without an ASN.1 parser — that only works when
    // the length is fixed and known from the curve alone.
    var p1363Sig = crypto.Sign(KeyType.P256, p256.PrivateKey, message, EcdsaSignatureFormat.IeeeP1363);

    Console.WriteLine($"  DER        signature: {derSig.Length} bytes (variable — ASN.1 SEQUENCE)");
    Console.WriteLine($"  IEEE P1363 signature: {p1363Sig.Length} bytes (fixed — 2 x 32-byte field width)");
    Check(p1363Sig.Length == 64, "P-256 IEEE P1363 signature is exactly 64 bytes");

    // Verification takes the same format flag: state the format the signature
    // was produced in and the round-trip succeeds.
    var derOk = crypto.Verify(KeyType.P256, p256.PublicKey, message, derSig, EcdsaSignatureFormat.Der);
    var p1363Ok = crypto.Verify(KeyType.P256, p256.PublicKey, message, p1363Sig, EcdsaSignatureFormat.IeeeP1363);

    Console.WriteLine($"  Verify DER   signature as Der       : {derOk}");
    Console.WriteLine($"  Verify P1363 signature as IeeeP1363 : {p1363Ok}");
    Check(derOk, "DER signature verifies as Der");
    Check(p1363Ok, "IEEE P1363 signature verifies as IeeeP1363");

    // DER verification is strict: each (r, s) has exactly one accepted encoding. The
    // same r and s spelled another way — here the SEQUENCE length in long form
    // (0x81 len, valid BER but not DER; a P-256 signature's content is always under
    // 128 bytes, so the short form always applies), or one extra byte after the
    // signature — verify false on every platform, never throw (issue #83).
    byte[] longFormLength = [0x30, 0x81, .. derSig.AsSpan(1)];
    byte[] trailingByte = [.. derSig, 0x00];
    var longFormOk = crypto.Verify(KeyType.P256, p256.PublicKey, message, longFormLength, EcdsaSignatureFormat.Der);
    var trailingOk = crypto.Verify(KeyType.P256, p256.PublicKey, message, trailingByte, EcdsaSignatureFormat.Der);

    Console.WriteLine($"  Verify DER with a long-form length   : {longFormOk} (expected False)");
    Console.WriteLine($"  Verify DER with one trailing byte    : {trailingOk} (expected False)");
    Check(!longFormOk, "a non-canonical DER length does not verify");
    Check(!trailingOk, "DER with a trailing byte does not verify");

    // The spelling issue #83 changed is r or s with its 0x00 sign byte removed. About
    // 3 in 4 P-256 signatures have that byte in r or s, so re-sign (at most 64 times)
    // until one does, then drop the 0x00 and shorten the INTEGER and SEQUENCE lengths.
    // A DER INTEGER whose first byte is 0x80 or more needs the 0x00; without it the value
    // is negative, a different encoding that some platforms' readers accepted.
    var withSignByte = derSig;
    for (var tries = 0; SignByteIntegerAt(withSignByte) < 0; tries++)
    {
        Check(tries < 64, "a P-256 DER signature whose r or s has a sign byte, within 64 signatures");
        withSignByte = crypto.Sign(KeyType.P256, p256.PrivateKey, message, EcdsaSignatureFormat.Der);
    }
    var integerAt = SignByteIntegerAt(withSignByte);
    byte[] signByteRemoved = [.. withSignByte.AsSpan(0, integerAt + 2), .. withSignByte.AsSpan(integerAt + 3)];
    signByteRemoved[1]--;             // the SEQUENCE is one byte shorter,
    signByteRemoved[integerAt + 1]--; // and so is the INTEGER
    var withSignByteOk = crypto.Verify(KeyType.P256, p256.PublicKey, message, withSignByte, EcdsaSignatureFormat.Der);
    var signByteRemovedOk = crypto.Verify(KeyType.P256, p256.PublicKey, message, signByteRemoved, EcdsaSignatureFormat.Der);

    Console.WriteLine($"  Verify DER with a sign byte removed  : {signByteRemovedOk} (expected False; {(integerAt == 2 ? "r" : "s")}'s 0x00 removed)");
    Check(withSignByteOk, "the DER signature with a sign byte verifies");
    Check(!signByteRemovedOk, "r or s without its sign byte does not verify");
    Console.WriteLine();

    // -------------------------------------------------------
    // 3. Cross-format Verify returns false (it never throws)
    // -------------------------------------------------------
    Console.WriteLine("=== Cross-format verification ===");

    // The bytes below are perfectly valid signatures — but presented under the
    // wrong format they cannot be decoded into (r, s), so Verify returns false.
    // Format mismatch is treated like any other invalid signature, keeping a
    // single, predictable failure path for callers.
    var derAsP1363 = crypto.Verify(KeyType.P256, p256.PublicKey, message, derSig, EcdsaSignatureFormat.IeeeP1363);
    var p1363AsDer = crypto.Verify(KeyType.P256, p256.PublicKey, message, p1363Sig, EcdsaSignatureFormat.Der);

    Console.WriteLine($"  Verify DER   signature as IeeeP1363 : {derAsP1363} (expected False)");
    Console.WriteLine($"  Verify P1363 signature as Der       : {p1363AsDer} (expected False)");
    Check(!derAsP1363, "DER bytes do not verify under IeeeP1363");
    Check(!p1363AsDer, "IEEE P1363 bytes do not verify under Der");
    Console.WriteLine();

    // -------------------------------------------------------
    // 4. ML-DSA-87 — post-quantum signatures
    // -------------------------------------------------------
    Console.WriteLine("=== ML-DSA-87 ===");

    // A quantum computer large enough to break Ed25519 and ECDSA does not exist today. For a signature
    // that must still convince someone in many years, ML-DSA-87 is the choice here. The price is size: 64
    // bytes become 4627, and a 32-byte public key becomes 2592. The private key is only the 32-byte seed.
    using var mlDsa = keyGen.Generate(KeyType.MlDsa87);
    var first = mlDsa.WithPrivateKey(seed => crypto.Sign(KeyType.MlDsa87, seed, message));
    var second = mlDsa.WithPrivateKey(seed => crypto.Sign(KeyType.MlDsa87, seed, message));
    var seedLength = mlDsa.WithPrivateKey(seed => seed.Length);

    Console.WriteLine($"  Public key: {mlDsa.PublicKey.Length} bytes, private key: {seedLength} bytes, signature: {first.Length} bytes");
    Check(mlDsa.PublicKey.Length == 2592 && seedLength == 32 && first.Length == 4627, "ML-DSA-87 sizes");

    // DefaultCryptoProvider puts fresh random bytes into each signature, so the same message signed twice
    // gives two different signatures. Both verify. Another provider or a key store may sign without random
    // bytes, and its signatures are as valid. So never compare signatures; verify them.
    Console.WriteLine($"  Same message signed twice gives the same bytes: {first.AsSpan().SequenceEqual(second)} (expected False)");
    Check(!first.AsSpan().SequenceEqual(second), "two ML-DSA-87 signatures of one message differ");
    Check(crypto.Verify(KeyType.MlDsa87, mlDsa.PublicKey, message, second), "the second signature verifies too");

    // FIPS 204 also allows a "context" string. NetCrypto always uses an empty one, as RFC 9964 requires for
    // JOSE and COSE. A signature made elsewhere with a context does not verify here.
    //
    // A signature of the wrong length is a bad signature: false. A public key of the wrong length is a
    // mistake in the call: ArgumentException. And if the post-quantum code itself fails, Verify throws
    // CryptographicException instead of returning false, because then nobody knows the answer.
    Check(!crypto.Verify(KeyType.MlDsa87, mlDsa.PublicKey, message, first.AsSpan(1)), "a 4626-byte signature does not verify");
    try
    {
        crypto.Verify(KeyType.MlDsa87, mlDsa.PublicKey.AsSpan(1), message, first);
        Check(false, "a 2591-byte public key is refused");
    }
    catch (ArgumentException ex) when (ex.ParamName == "publicKey")
    {
        Console.WriteLine($"  2591-byte public key: {ex.GetType().Name}, {ex.ParamName}");
    }
    Console.WriteLine();

    Console.WriteLine("Done! All signing examples completed successfully.");
    return 0;
}
catch (Exception failure)
{
    // Every failure ends here, a failed Check included, after the `using` and `finally` blocks above have cleared
    // their keys. Environment.Exit would skip those blocks, and C# does not promise to run them for an exception
    // that nothing catches.
    Console.Error.WriteLine(failure);
    return 1;
}

// Throws on the first failed expectation, which ends in exit code 1, so an
// automated run of this sample (e.g. in CI) is marked as failed.
static void Check(bool condition, string what)
{
    if (condition) return;
    Console.WriteLine($"  FAILED: {what}");
    throw new InvalidOperationException($"Failed: {what}");
}

// The offset of the first INTEGER, r and then s, whose content starts with a 0x00
// sign byte, or -1 if neither does. A P-256 DER signature is
// 30 len 02 rLen r… 02 sLen s…, with every length in the short form.
static int SignByteIntegerAt(byte[] der)
{
    var sAt = 4 + der[3];
    return der[4] == 0x00 ? 2 : der[sAt + 2] == 0x00 ? sAt : -1;
}
