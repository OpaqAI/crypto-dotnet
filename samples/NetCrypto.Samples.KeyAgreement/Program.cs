using System.Security.Cryptography;
using System.Text;
using NetCrypto;

// ============================================================
// NetCrypto Samples — Key Agreement (ECDH), Key Derivation and ML-KEM
// ============================================================
//
// Two parties — Alice and Bob — agree on a shared key without ever
// sending secret material over the wire. Each side combines its own
// PRIVATE key with the other side's PUBLIC key; ECDH guarantees both
// computations land on the same value. The last section gets to a shared
// key another way: with a KEM, Alice makes the key and a message that only
// Bob's private key turns back into it.
//
// Sections 1 to 5 print the secrets and the keys, so that you can compare the
// two sides, and do not clear them. Do neither in your own code: never print a
// secret, and clear it when you are done, as section 6 does.

try
{
    var keyGen = new DefaultKeyGenerator();
    var crypto = new DefaultCryptoProvider();

    // -------------------------------------------------------
    // 1. X25519 KeyAgreement — the one-call convenience path
    // -------------------------------------------------------
    Console.WriteLine("=== X25519 KeyAgreement (HKDF-SHA256 convenience) ===");

    // Each party generates its own X25519 pair and publishes only the
    // public half. The private half never leaves the party that made it.
    var aliceX = keyGen.Generate(KeyType.X25519);
    var bobX = keyGen.Generate(KeyType.X25519);

    // KeyAgreement runs X25519 ECDH and then HKDF-SHA256 internally,
    // returning a ready-to-use 32-byte key. This covers the common
    // DIDComm/did:peer case where you just need "a good symmetric key".
    var aliceKey = crypto.KeyAgreement(aliceX.PrivateKey, bobX.PublicKey);
    var bobKey = crypto.KeyAgreement(bobX.PrivateKey, aliceX.PublicKey);

    Console.WriteLine($"  Alice derives: {Convert.ToHexString(aliceKey)}");
    Console.WriteLine($"  Bob derives:   {Convert.ToHexString(bobKey)}");
    Check(aliceKey.AsSpan().SequenceEqual(bobKey), "both directions yield the identical 32-byte key");
    Console.WriteLine();

    // -------------------------------------------------------
    // 2. Raw DeriveSharedSecret — X25519
    // -------------------------------------------------------
    Console.WriteLine("=== Raw shared secret Z — X25519 ===");

    // When a protocol (JOSE ECDH-ES, ECDH-1PU, TLS-like designs) mandates
    // its OWN key-derivation step, you need the raw ECDH output "Z" with
    // no KDF applied. That is exactly what DeriveSharedSecret returns —
    // Z is NOT uniformly random and must never be used as a key directly.
    var aliceZx = crypto.DeriveSharedSecret(KeyType.X25519, aliceX.PrivateKey, bobX.PublicKey);
    var bobZx = crypto.DeriveSharedSecret(KeyType.X25519, bobX.PrivateKey, aliceX.PublicKey);

    Console.WriteLine($"  Alice Z ({aliceZx.Length} bytes): {Convert.ToHexString(aliceZx)}");
    Console.WriteLine($"  Bob   Z ({bobZx.Length} bytes): {Convert.ToHexString(bobZx)}");
    Check(aliceZx.AsSpan().SequenceEqual(bobZx), "X25519 raw Z matches on both sides");
    Console.WriteLine();

    // -------------------------------------------------------
    // 3. Raw DeriveSharedSecret — P-256
    // -------------------------------------------------------
    Console.WriteLine("=== Raw shared secret Z — P-256 ===");

    // The same call works on the NIST curves (P-256/P-384), which the
    // X25519-only KeyAgreement convenience does not cover. NetCrypto's
    // P-curve public keys are SEC1 compressed points (33 bytes for P-256);
    // DeriveSharedSecret accepts compressed or uncompressed encodings.
    var aliceP = keyGen.Generate(KeyType.P256);
    var bobP = keyGen.Generate(KeyType.P256);

    var aliceZp = crypto.DeriveSharedSecret(KeyType.P256, aliceP.PrivateKey, bobP.PublicKey);
    var bobZp = crypto.DeriveSharedSecret(KeyType.P256, bobP.PrivateKey, aliceP.PublicKey);

    Console.WriteLine($"  Alice Z ({aliceZp.Length} bytes): {Convert.ToHexString(aliceZp)}");
    Console.WriteLine($"  Bob   Z ({bobZp.Length} bytes): {Convert.ToHexString(bobZp)}");
    Check(aliceZp.AsSpan().SequenceEqual(bobZp), "P-256 raw Z matches on both sides");
    Console.WriteLine();

    // -------------------------------------------------------
    // 3c. Key-store-bound ECDH — ICapableKeyStore.DeriveSharedSecretAsync
    // -------------------------------------------------------
    Console.WriteLine("=== Key-store-bound ECDH (ICapableKeyStore.DeriveSharedSecretAsync) ===");

    // When the recipient's key-agreement private key lives in a key store
    // (an HSM, a cloud KMS), it must never be extracted to run ECDH.
    // DeriveSharedSecretAsync performs the agreement INSIDE the store and
    // returns only the raw Z — byte-for-byte identical to what the extractable
    // DeriveSharedSecret computes above, but the private scalar stays put.
    // This is the encryption-side counterpart to the store's SignAsync.
    using var keyStore = new CapableInMemoryKeyStore(keyGen, crypto);
    // `using`: a transfer the store never accepts is wiped here instead of left for the GC.
    using var bobMaterial = TransferableKeyMaterial.FromKeyPair(bobP);
    var bobInStore = await keyStore.ImportAsync(new KeyImportRequest(
        new KeyOperationId(Guid.NewGuid().ToString("N")), "bob-p256", bobMaterial));
    bobP.Dispose(); // Bob's P-256 key now lives only in the store

    // The request names the key instance the import minted and the ECDH
    // algorithm id for its curve (EcdhX25519, EcdhP256, EcdhP384, EcdhP521);
    // an id that does not match the key is refused before any work is done.
    var bobZstore = await keyStore.DeriveSharedSecretAsync(new KeyAgreementRequest(
        "bob-p256", bobInStore.Info.InstanceId, KeyStoreAlgorithms.EcdhP256, aliceP.PublicKey));
    Console.WriteLine($"  Bob Z via store ({bobZstore.Length} bytes): {Convert.ToHexString(bobZstore)}");
    Check(bobZstore.AsSpan().SequenceEqual(bobZp), "store-bound Z equals the raw DeriveSharedSecret Z (scalar never left the store)");
    Console.WriteLine();

    // -------------------------------------------------------
    // 3b. EcPointValidator — the invalid-curve attack defense
    // -------------------------------------------------------
    Console.WriteLine("=== EcPointValidator.EnsureOnCurve ===");

    // Off-curve (x, y) coordinates from a malicious peer leak your static
    // private key during NIST/secp256k1 ECDH (the invalid-curve attack);
    // RFC 7518 §6.2.2 mandates validating before agreement. NetCrypto's own
    // import paths do this internally — call EnsureOnCurve yourself when a
    // peer key arrives as raw big-endian coordinates (e.g. a JWE "epk").
    var gx = Convert.FromHexString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
    var gy = Convert.FromHexString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8");
    EcPointValidator.EnsureOnCurve(KeyType.Secp256k1, gx, gy); // the secp256k1 generator G — on-curve, returns silently
    Check(true, "a genuine on-curve point (secp256k1 G) passes EnsureOnCurve");

    gy[31] ^= 0x01; // flip one bit of y — (x, y) is no longer a curve point
    try { EcPointValidator.EnsureOnCurve(KeyType.Secp256k1, gx, gy); Check(false, "off-curve point must be rejected"); }
    catch (CryptographicException) { Check(true, "off-curve (x, y) throws CryptographicException before any ECDH runs"); }
    Console.WriteLine();

    // -------------------------------------------------------
    // 4. Z + Concat KDF — the JOSE ECDH-ES recipe
    // -------------------------------------------------------
    Console.WriteLine("=== Concat KDF over Z (JOSE ECDH-ES style) ===");

    // Concat KDF (NIST SP 800-56A §5.8.1) is the KDF that RFC 7518 §4.6
    // mandates for JOSE ECDH-ES. This is what didcomm-dotnet does when it
    // builds a JWE: the "enc" algorithm name and the apu/apv party labels
    // are mixed into the derivation, so the key is cryptographically bound
    // to this algorithm and these two parties — reusing Z for a different
    // algorithm or peer yields a completely different key.
    var algorithmId = Encoding.UTF8.GetBytes("A256GCM"); // JOSE "enc" header value
    var apu = Encoding.UTF8.GetBytes("Alice");           // PartyUInfo: producer
    var apv = Encoding.UTF8.GetBytes("Bob");             // PartyVInfo: consumer
    byte[] suppPubInfo = [0x00, 0x00, 0x01, 0x00];       // keydatalen: 256 bits, big-endian

    var aliceCek = ConcatKdf.DeriveKey(aliceZx, algorithmId, apu, apv, suppPubInfo, ReadOnlySpan<byte>.Empty, keyDataLen: 32);
    var bobCek = ConcatKdf.DeriveKey(bobZx, algorithmId, apu, apv, suppPubInfo, ReadOnlySpan<byte>.Empty, keyDataLen: 32);

    Console.WriteLine($"  Alice CEK: {Convert.ToHexString(aliceCek)}");
    Console.WriteLine($"  Bob CEK:   {Convert.ToHexString(bobCek)}");
    Check(aliceCek.AsSpan().SequenceEqual(bobCek), "Concat KDF yields the same content-encryption key");
    Console.WriteLine();

    // -------------------------------------------------------
    // 5. Z + HKDF — the RFC 5869 alternative
    // -------------------------------------------------------
    Console.WriteLine("=== HKDF over Z (RFC 5869) ===");

    // HKDF is the right choice when you are NOT bound to JOSE — e.g.
    // Noise-style protocols or application-defined session keys. The salt
    // and info play the same binding role as apu/apv above: both sides
    // must use identical values, usually fixed by the protocol spec.
    var salt = Encoding.UTF8.GetBytes("sample-protocol-v1");
    var info = Encoding.UTF8.GetBytes("alice->bob session key");

    var aliceHkdf = Hkdf.DeriveKey(HashAlgorithmName.SHA256, aliceZp, outputLength: 32, salt, info);
    var bobHkdf = Hkdf.DeriveKey(HashAlgorithmName.SHA256, bobZp, outputLength: 32, salt, info);

    Console.WriteLine($"  Alice key: {Convert.ToHexString(aliceHkdf)}");
    Console.WriteLine($"  Bob key:   {Convert.ToHexString(bobHkdf)}");
    Check(aliceHkdf.AsSpan().SequenceEqual(bobHkdf), "HKDF yields the same session key from the P-256 Z");

    // DeriveKey fuses the two RFC 5869 stages; protocols that cache the
    // pseudorandom key and expand it repeatedly (Noise, ratchet designs)
    // call Extract once and Expand per output — the result is identical.
    var prk = Hkdf.Extract(HashAlgorithmName.SHA256, aliceZp, salt);
    var expanded = Hkdf.Expand(HashAlgorithmName.SHA256, prk, outputLength: 32, info);
    Check(expanded.AsSpan().SequenceEqual(aliceHkdf), "Extract then Expand equals the one-call DeriveKey");
    Console.WriteLine();

    // -------------------------------------------------------
    // 6. Key encapsulation — ML-KEM-1024 (FIPS 203)
    // -------------------------------------------------------
    Console.WriteLine("=== Key encapsulation — ML-KEM-1024 ===");

    // ML-KEM is the replacement for ECDH that a quantum computer is not expected
    // to break. It works in one direction: only Bob has a key pair. A private key
    // is a 64-byte seed here, and a public key is 1568 bytes.
    IKemProvider kem = new DefaultKemProvider();
    using var bobKem = keyGen.Generate(KeyType.MlKem1024); // `using` clears the seed

    // The shared secrets, and the keys made from them, are yours to clear. They are
    // declared here so that the finally block below can clear each one, also when a
    // step in between throws.
    byte[] aliceSecret = [], bobSecret = [], wrongSecret = [];
    byte[] aliceSessionKey = [], bobSessionKey = [], bobWrongKey = [];
    try
    {
        // Alice needs only Bob's public key. Encapsulate makes a new shared secret and
        // a ciphertext: she sends the ciphertext and keeps the secret. The secret is
        // behind a method so that logging or serializing the object does not write it.
        KemEncapsulation encapsulation = kem.Encapsulate(KeyType.MlKem1024, bobKem.PublicKey);
        aliceSecret = encapsulation.GetSharedSecret();
        bobSecret = bobKem.WithPrivateKey(seed => kem.Decapsulate(KeyType.MlKem1024, seed, encapsulation.Ciphertext));

        Console.WriteLine($"  Ciphertext: {encapsulation.Ciphertext.Length} bytes; shared secret: {bobSecret.Length} bytes");
        Check(aliceSecret.AsSpan().SequenceEqual(bobSecret), "both sides hold the same secret");

        // A changed ciphertext is NOT an error. Bob gets another secret, and nothing
        // says so. He finds out in the next step, if that step is authenticated.
        var changed = (byte[])encapsulation.Ciphertext.Clone();
        changed[0] ^= 0x01;
        wrongSecret = bobKem.WithPrivateKey(seed => kem.Decapsulate(KeyType.MlKem1024, seed, changed));
        Check(!wrongSecret.AsSpan().SequenceEqual(aliceSecret), "a changed ciphertext gives a different secret, and no exception");

        // So derive a key and use it with an AEAD. The ciphertext goes into the
        // derivation here, which ties the key to this one exchange.
        var kemInfo = Encoding.UTF8.GetBytes("alice->bob ML-KEM session key");
        var kemSalt = Hash.Sha256(encapsulation.Ciphertext);
        aliceSessionKey = Hkdf.DeriveKey(HashAlgorithmName.SHA256, aliceSecret, outputLength: 32, kemSalt, kemInfo);
        bobSessionKey = Hkdf.DeriveKey(HashAlgorithmName.SHA256, bobSecret, outputLength: 32, kemSalt, kemInfo);
        bobWrongKey = Hkdf.DeriveKey(HashAlgorithmName.SHA256, wrongSecret, outputLength: 32, kemSalt, kemInfo);

        // One message under a key used once, so a fixed nonce is safe here.
        var nonce = new byte[12];
        var (sealedText, tag) = AesGcmCipher.Encrypt(aliceSessionKey, nonce, Encoding.UTF8.GetBytes("hello Bob"), []);
        var opened = AesGcmCipher.Decrypt(bobSessionKey, nonce, sealedText, tag, []);
        Check(Encoding.UTF8.GetString(opened) == "hello Bob", "Bob opens Alice's message with the key from his secret");
        try { AesGcmCipher.Decrypt(bobWrongKey, nonce, sealedText, tag, []); Check(false, "the wrong secret must not open the message"); }
        catch (CryptographicException) { Check(true, "with the wrong secret, the AEAD fails: this is where a changed ciphertext shows"); }
    }
    finally
    {
        foreach (var secret in new[] { aliceSecret, bobSecret, wrongSecret, aliceSessionKey, bobSessionKey, bobWrongKey })
            CryptographicOperations.ZeroMemory(secret);
    }

    // A KEM does not say who sent the ciphertext: anyone with Bob's public key can
    // make one. Alice must check that the key is Bob's, and Bob needs a signature
    // or another step to know that it was Alice. To decapsulate with a key that
    // stays in a key store, see the CapableKeyStore sample.
    Console.WriteLine();

    // -------------------------------------------------------
    // The boundary: NetCrypto stops at Z + KDFs. Full ECDH-ES / ECDH-1PU
    // assembly — ephemeral key handling, the JWE "epk" header, Ze ‖ Zs
    // concatenation for 1PU — lives in consumer libraries such as
    // didcomm-dotnet, which compose it from exactly the calls shown here.
    // -------------------------------------------------------
    Console.WriteLine("Done! All key agreement examples completed successfully.");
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

// Prints each expectation and throws on the first failure, which ends in exit code 1, so CI
// catches it. In section 6 the finally block still runs on the way out and clears the secrets.
static void Check(bool condition, string what)
{
    Console.WriteLine($"  {(condition ? "OK" : "FAILED")}: {what}");
    if (!condition)
        throw new InvalidOperationException($"Failed: {what}");
}
