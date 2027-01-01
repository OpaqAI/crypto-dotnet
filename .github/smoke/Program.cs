using System.Security.Cryptography;
using NetCrypto;

// Package smoke test (PRD FR-22): installed from the freshly packed NetCrypto package, it runs
// each backend the package depends on once. Any failure, including an exception, exits non-zero.
var keyGen = new DefaultKeyGenerator();
var crypto = new DefaultCryptoProvider();
var message = "smoke message"u8.ToArray();
var otherMessage = "another message"u8.ToArray();
var failures = 0;

void Check(string what, bool ok)
{
    Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {what}");
    if (!ok)
        failures++;
}

// Every key type: generate, restore, the multicodec code, and what its keys do.
foreach (var keyType in Enum.GetValues<KeyType>())
{
    using var key = keyGen.Generate(keyType);
    using var restored = key.WithPrivateKey(secret => keyGen.FromPrivateKey(keyType, secret));
    Check($"{keyType}: restored from its private key", restored.PublicKey.AsSpan().SequenceEqual(key.PublicKey));

    Check($"{keyType}: multicodec round trip", KeyTypeExtensions.FromMulticodec(keyType.GetMulticodec()) == keyType);

    if (keyType == KeyType.MlKem1024)
    {
        // A KEM key neither signs nor agrees, and has no JWK form.
        var kem = new DefaultKemProvider();
        var sent = kem.Encapsulate(keyType, key.PublicKey);
        var received = key.WithPrivateKey(secret => kem.Decapsulate(keyType, secret, sent.Ciphertext));
        Check($"{keyType}: both sides have the same secret", received.AsSpan().SequenceEqual(sent.GetSharedSecret()));
        continue;
    }

    var (jwkType, jwkPublicKey) = JwkConverter.ExtractPublicKey(JwkConverter.ToPublicJwk(key));
    Check($"{keyType}: JWK round trip", jwkType == keyType && jwkPublicKey.AsSpan().SequenceEqual(key.PublicKey));

    if (keyType != KeyType.X25519)
    {
        var signature = key.WithPrivateKey(secret => crypto.Sign(keyType, secret, message));
        Check($"{keyType}: signature verifies", crypto.Verify(keyType, key.PublicKey, message, signature));
        Check($"{keyType}: signature does not verify for another message",
            !crypto.Verify(keyType, key.PublicKey, otherMessage, signature));
    }

    if (keyType is KeyType.X25519 or KeyType.P256 or KeyType.P384 or KeyType.P521)
    {
        using var peer = keyGen.Generate(keyType);
        var ours = key.WithPrivateKey(secret => crypto.DeriveSharedSecret(keyType, secret, peer.PublicKey));
        var theirs = peer.WithPrivateKey(secret => crypto.DeriveSharedSecret(keyType, secret, key.PublicKey));
        Check($"{keyType}: both sides derive the same secret", ours.AsSpan().SequenceEqual(theirs));
    }
}

// Recoverable secp256k1 over a Keccak-256 digest.
using (var evmKey = keyGen.Generate(KeyType.Secp256k1))
{
    var digest = Keccak256.Hash(message);
    var (signature, recoveryId) = evmKey.WithPrivateKey(secret => Secp256k1Recoverable.Sign(secret, digest));
    var recovered = Secp256k1Recoverable.RecoverPublicKey(digest, signature, recoveryId, compressed: true);
    Check("secp256k1: digest signature recovers the signer", recovered.AsSpan().SequenceEqual(evmKey.PublicKey));
}

// Authenticated encryption, with a changed tag refused.
var random = new DefaultRandomSource();
var contentKey = random.GetBytes(32);
var nonce = random.GetBytes(24);
var (ciphertext, tag) = XChaCha20Poly1305Cipher.Encrypt(contentKey, nonce, message, "header"u8);
Check("XChaCha20-Poly1305 round trip",
    XChaCha20Poly1305Cipher.Decrypt(contentKey, nonce, ciphertext, tag, "header"u8).AsSpan().SequenceEqual(message));
tag[0] ^= 1;
var changedTagRefused = false;
try
{
    XChaCha20Poly1305Cipher.Decrypt(contentKey, nonce, ciphertext, tag, "header"u8);
}
catch (CryptographicException)
{
    changedTagRefused = true;
}
Check("XChaCha20-Poly1305 refuses a changed tag", changedTagRefused);

// Custody: a key generated inside the store signs by reference.
using (var store = new CapableInMemoryKeyStore(keyGen, crypto))
{
    var created = await store.GenerateAsync(new KeyGenerateRequest(
        new KeyOperationId(Guid.NewGuid().ToString("N")), "smoke", KeyType.P256));
    var signature = await store.SignAsync(new KeySignRequest(
        "smoke", created.Info.InstanceId, KeyStoreAlgorithms.Es256P1363, message));
    Check("key store: signature verifies under the advertised key", crypto.Verify(
        KeyType.P256, created.Info.PublicKey, message, signature, EcdsaSignatureFormat.IeeeP1363));
}

Console.WriteLine(failures == 0 ? "Smoke test passed." : $"Smoke test failed: {failures} check(s).");
return failures == 0 ? 0 : 1;
