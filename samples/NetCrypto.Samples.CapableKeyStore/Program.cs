using System.Security.Cryptography;
using NetCrypto;

// ============================================================
// NetCrypto Samples — Capable key store (custody boundary)
// ICapableKeyStore, IKeyStoreCapabilityProvider, CapableInMemoryKeyStore,
// InMemoryKeyStoreBackend, KeyStoreCapabilitySet, KeyStoreCapability,
// KeyStoreOperation, KeyStoreAlgorithms, KeyStoreAlgorithmId,
// KeyStoreNamespaceId, KeyInstanceId, KeyOperationId, KeyMutationKind,
// KeyGenerateRequest, KeyImportRequest, KeyDeleteRequest, KeySignRequest,
// KeySignDigestRequest, KeyAgreementRequest, KeyDecapsulateRequest,
// KeyMutationResult, KeyDeleteResult, KeyMutationOutcome, KeyGeneratedOutcome,
// KeyImportedOutcome, KeyDeletionOutcome, TransferableKeyMaterial,
// KeyInstanceSigner, KeyStoreException, KeyStoreError
// ============================================================
//
// A key store keeps private keys behind a wall: you name a key and ask the
// store to use it, and the key never comes out. A custody backend — a cloud
// KMS, an HSM partition, an encrypted software keystore — needs more than that
// from its interface: you must know what the backend can do before you use it,
// which tenant you are allowed to touch, which *key instance* an alias
// currently holds, how to retry a mutation that may or may not have been
// applied, and which encoding a signature comes back in.
//
// ICapableKeyStore is that interface, and NetCrypto's only key-store contract.
// CapableInMemoryKeyStore is its reference implementation: for tests,
// development, and as the worked example for store authors — NOT production.

try
{
    var keyGenerator = new DefaultKeyGenerator();
    var cryptoProvider = new DefaultCryptoProvider();

    // One backend, two tenants. Sharing the backend is what makes namespace
    // scoping meaningful — over two separate dictionaries it would prove nothing.
    using var backend = new InMemoryKeyStoreBackend();
    using var issuer = new CapableInMemoryKeyStore(
        backend, new KeyStoreNamespaceId("tenant/issuer"), keyGenerator, cryptoProvider);
    using var neighbour = new CapableInMemoryKeyStore(
        backend, new KeyStoreNamespaceId("tenant/neighbour"), keyGenerator, cryptoProvider);

    ICapableKeyStore store = issuer;
    Console.WriteLine($"Namespace: {store.NamespaceId}");

    // -------------------------------------------------------
    // 1. Discover, then act — never probe by failing
    // -------------------------------------------------------
    Console.WriteLine("\n=== 1. Capability discovery ===");

    // GetCapabilitiesAsync comes from IKeyStoreCapabilityProvider. It is
    // side-effect-free, deeply immutable, and its Revision is stable for the
    // lifetime of this store instance.
    KeyStoreCapabilitySet capabilities = await store.GetCapabilitiesAsync();
    Console.WriteLine($"  Revision:     {capabilities.Revision}");
    Console.WriteLine($"  Capabilities: {capabilities.Capabilities.Count}");

    foreach (KeyStoreOperation operation in Enum.GetValues<KeyStoreOperation>())
    {
        var count = capabilities.Capabilities.Count(c => c.Operation == operation);
        Console.WriteLine($"    {operation,-13} {count}");
    }

    // Find() is the "validate, then act" half: no capability means the operation
    // would be refused, so route the key elsewhere instead of failing a round-trip.
    KeyStoreCapability? p256Signing =
        capabilities.Find(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363);
    Console.WriteLine($"  P-256 / es256-p1363 → " +
        $"{(p256Signing is null ? "not advertised" : $"max {p256Signing.MaxInputBytes} input bytes")}");

    // Every algorithm identifier NetCrypto mints. The identifier binds the curve,
    // the hash, AND the observable encoding — which is what makes the JOSE/X.509
    // split reachable for a key that never leaves its store.
    KeyStoreAlgorithmId[] signingAlgorithms =
    [
        KeyStoreAlgorithms.Ed25519,
        KeyStoreAlgorithms.Es256Der, KeyStoreAlgorithms.Es256P1363,
        KeyStoreAlgorithms.Es384Der, KeyStoreAlgorithms.Es384P1363,
        KeyStoreAlgorithms.Es512Der, KeyStoreAlgorithms.Es512P1363,
        KeyStoreAlgorithms.Es256K, KeyStoreAlgorithms.MlDsa87,
    ];
    KeyStoreAlgorithmId[] agreementAlgorithms =
    [
        KeyStoreAlgorithms.EcdhX25519, KeyStoreAlgorithms.EcdhP256,
        KeyStoreAlgorithms.EcdhP384, KeyStoreAlgorithms.EcdhP521,
    ];
    Console.WriteLine($"  Signing ids:   {string.Join(", ", signingAlgorithms.Select(a => a.Value))}");
    Console.WriteLine($"  Agreement ids: {string.Join(", ", agreementAlgorithms.Select(a => a.Value))}");
    Console.WriteLine($"  KEM id:        {KeyStoreAlgorithms.MlKem1024}");

    // -------------------------------------------------------
    // 2. Idempotent generate — a retry is not a second key
    // -------------------------------------------------------
    Console.WriteLine("\n=== 2. Idempotent mutation ===");

    // The operation id is minted by the CALLER and reused across retries of that
    // one logical operation. Mutation identity is (namespace, kind, operation id).
    var signingOperation = new KeyOperationId(Guid.NewGuid().ToString("N"));
    var generate = new KeyGenerateRequest(signingOperation, "signing-key", KeyType.P256);

    KeyMutationResult created = await store.GenerateAsync(generate);
    Console.WriteLine($"  Created  instance={created.Info.InstanceId} replayed={created.Replayed}");

    // The acknowledgement was lost; the caller retries the exact same request.
    KeyMutationResult retried = await store.GenerateAsync(generate);
    Console.WriteLine($"  Retried  instance={retried.Info.InstanceId} replayed={retried.Replayed}");
    Console.WriteLine($"  Keys in namespace: {(await store.ListKeysAsync()).Count}");

    // Reusing the id for a DIFFERENT request is a conflict, not a silent overwrite.
    try
    {
        await store.GenerateAsync(new KeyGenerateRequest(signingOperation, "other-key", KeyType.P256));
        throw new InvalidOperationException("an operation id was accepted for a second request");
    }
    catch (KeyStoreException ex) when (ex.Error == KeyStoreError.IdempotencyConflict)
    {
        Console.WriteLine($"  Conflicting reuse → {ex.Error}");
    }

    // The durable receipt answers "did my mutation land?" without re-issuing it —
    // which matters most for import, where re-issuing means re-sending a secret.
    KeyMutationOutcome? outcome = await store.GetMutationOutcomeAsync(KeyMutationKind.Generate, signingOperation);
    if (outcome is KeyGeneratedOutcome generated)
    {
        Console.WriteLine($"  Receipt  kind={generated.Kind} at={generated.RecordedAt:O}");
        Console.WriteLine($"           alias={generated.Info.Alias} instance={generated.Info.InstanceId}");
    }

    // -------------------------------------------------------
    // 3. Sign with the encoding named in the request
    // -------------------------------------------------------
    Console.WriteLine("\n=== 3. Algorithm- and encoding-bearing signing ===");

    var payload = "the payload to sign"u8.ToArray();

    // A caller that knows only the alias — from configuration, say — first learns
    // which instance it holds through the alias-only GetInfoAsync. Every request
    // after that names the instance; the instance-checked overload re-confirms it
    // (null if the alias has since been rebound to a different key).
    KeyInstanceId signingInstance = (await store.GetInfoAsync("signing-key"))!.InstanceId;
    StoredKeyInfo? info = await store.GetInfoAsync("signing-key", signingInstance);
    Console.WriteLine($"  GetInfoAsync(alias) → instance={signingInstance}");
    Check(signingInstance == created.Info.InstanceId, "it is the instance GenerateAsync minted");

    byte[] joseSignature = await store.SignAsync(
        new KeySignRequest("signing-key", signingInstance, KeyStoreAlgorithms.Es256P1363, payload));
    byte[] x509Signature = await store.SignAsync(
        new KeySignRequest("signing-key", signingInstance, KeyStoreAlgorithms.Es256Der, payload));

    Console.WriteLine($"  es256-p1363 → {joseSignature.Length} bytes (JOSE / COSE / WebAuthn)");
    Console.WriteLine($"  es256-der   → {x509Signature.Length} bytes (X.509 / CMS)");
    Check(cryptoProvider.Verify(KeyType.P256, info!.PublicKey, payload, joseSignature, EcdsaSignatureFormat.IeeeP1363),
        "the P1363 signature verifies as P1363");
    Check(!cryptoProvider.Verify(KeyType.P256, info.PublicKey, payload, joseSignature, EcdsaSignatureFormat.Der),
        "the P1363 signature does not verify as DER");

    // A post-quantum key is used the same way: ask for the algorithm, then sign. Only the sizes change.
    KeyMutationResult postQuantumKey = await store.GenerateAsync(
        new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")), "pq-signing-key", KeyType.MlDsa87));
    byte[] postQuantumSignature = await store.SignAsync(
        new KeySignRequest("pq-signing-key", postQuantumKey.Info.InstanceId, KeyStoreAlgorithms.MlDsa87, payload));
    Console.WriteLine($"  ml-dsa-87   → {postQuantumSignature.Length} bytes");
    Check(cryptoProvider.Verify(KeyType.MlDsa87, postQuantumKey.Info.PublicKey, payload, postQuantumSignature),
        "the ML-DSA-87 signature verifies");

    // An unadvertised combination is refused before any backend work — never
    // downgraded to a "close enough" curve, hash, or encoding.
    try
    {
        await store.SignAsync(new KeySignRequest(
            "signing-key", created.Info.InstanceId, KeyStoreAlgorithms.Es384P1363, payload));
        throw new InvalidOperationException("a P-256 key signed with an algorithm for P-384");
    }
    catch (KeyStoreException ex)
    {
        Console.WriteLine($"  Wrong curve for the key → {ex.Error} (RetryAfter: {ex.RetryAfter?.ToString() ?? "none"})");
    }

    // -------------------------------------------------------
    // 4. Key agreement by reference
    // -------------------------------------------------------
    Console.WriteLine("\n=== 4. Key agreement (raw Z, no KDF) ===");

    var agreementOperation = new KeyOperationId(Guid.NewGuid().ToString("N"));
    KeyMutationResult agreementKey = await store.GenerateAsync(
        new KeyGenerateRequest(agreementOperation, "agreement-key", KeyType.X25519));

    using var peer = keyGenerator.Generate(KeyType.X25519);
    var agreement = new KeyAgreementRequest(
        "agreement-key", agreementKey.Info.InstanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey);
    byte[] z = await store.DeriveSharedSecretAsync(agreement);
    try
    {
        Console.WriteLine($"  PeerPublicKey: {agreement.PeerPublicKey.Length} bytes in the curve's canonical encoding");
        Console.WriteLine($"  Z: {z.Length} bytes — apply Concat KDF / HKDF before use as keying material");
    }
    finally
    {
        // The array is yours, and the store keeps no copy, so clear it when you have your key.
        CryptographicOperations.ZeroMemory(z);
    }

    // An unusable peer key, here a low-order X25519 point, is the request's fault: reject the key, once
    // you know that the algorithm is the peer's. From this store, KeyStoreException with Unavailable
    // would mean that the store or its provider failed. That says nothing about the peer key, so keep the
    // peer, and consider a bounded retry for a transient failure. A store with a remote backend can also
    // raise AccessDenied (stop) or Throttled (wait before you retry), so branch on Error, and honor
    // RetryAfter when it is set.
    try
    {
        await store.DeriveSharedSecretAsync(agreement with { PeerPublicKey = new byte[32] });
        throw new InvalidOperationException("a low-order peer key was accepted");
    }
    catch (ArgumentException ex)
    {
        Console.WriteLine($"  Low-order peer key → refused, naming '{ex.ParamName}'");
    }

    // -------------------------------------------------------
    // 4b. Decapsulation by reference (ML-KEM-1024)
    // -------------------------------------------------------
    Console.WriteLine("\n=== 4b. Decapsulation ===");

    // Not every store can do this. Ask first: a store that cannot advertises no
    // Decapsulate capability, and its DecapsulateAsync throws Unsupported.
    KeyStoreCapability? decapsulation =
        capabilities.Find(KeyType.MlKem1024, KeyStoreOperation.Decapsulate, KeyStoreAlgorithms.MlKem1024);
    if (decapsulation is null)
        throw new InvalidOperationException("the reference store advertises ML-KEM-1024 decapsulation");

    KeyMutationResult kemKey = await store.GenerateAsync(
        new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")), "kem-key", KeyType.MlKem1024));

    // The sender needs no store: encapsulation uses only the public key.
    KemEncapsulation sent = new DefaultKemProvider().Encapsulate(KeyType.MlKem1024, kemKey.Info.PublicKey);

    var decapsulate = new KeyDecapsulateRequest(
        "kem-key", kemKey.Info.InstanceId, KeyStoreAlgorithms.MlKem1024, sent.Ciphertext);
    byte[] sentSecret = sent.GetSharedSecret();
    byte[] receivedSecret = [];
    try
    {
        receivedSecret = await store.DecapsulateAsync(decapsulate);
        bool same = receivedSecret.AsSpan().SequenceEqual(sentSecret);
        Console.WriteLine($"  Ciphertext: {decapsulate.Ciphertext.Length} bytes; same secret: {same}");
        if (!same)
            throw new InvalidOperationException("the store and the sender must hold the same secret");
        // Derive your keys here, while you still have the secret.
    }
    finally
    {
        // Each side owns its copy of the secret and clears it, also when something above throws.
        CryptographicOperations.ZeroMemory(sentSecret);
        CryptographicOperations.ZeroMemory(receivedSecret);
    }

    // The bound is the one length a ciphertext has, so a shorter one is refused
    // too. That is the only ciphertext a store refuses: one that was changed gives
    // a different secret, and your next authenticated step is what fails. Other
    // errors mean what they mean in section 4, so branch on them in the same way.
    try
    {
        await store.DecapsulateAsync(decapsulate with { Ciphertext = sent.Ciphertext.AsMemory(1) });
        throw new InvalidOperationException("a short ciphertext was accepted");
    }
    catch (ArgumentException ex)
    {
        Console.WriteLine($"  {decapsulation.MaxInputBytes - 1}-byte ciphertext → refused, naming '{ex.ParamName}'");
    }

    // -------------------------------------------------------
    // 5. One-way import: the caller stops being able to read the secret
    // -------------------------------------------------------
    Console.WriteLine("\n=== 5. Import ownership transfer ===");

    var externalKey = keyGenerator.Generate(KeyType.Ed25519);
    // `using`: a transfer the store never accepts (a duplicate alias, a cancelled call) is wiped
    // here; the material is the only handle to that copy of the secret.
    using TransferableKeyMaterial material = TransferableKeyMaterial.FromKeyPair(externalKey);
    externalKey.Dispose(); // the caller's own copy is destroyed straight away

    Console.WriteLine($"  Material: keyType={material.KeyType} publicKey={material.PublicKey.Length} bytes " +
        $"consumed={material.IsConsumed}");

    var importOperation = new KeyOperationId(Guid.NewGuid().ToString("N"));
    KeyMutationResult imported = await store.ImportAsync(
        new KeyImportRequest(importOperation, "imported-key", material));

    Console.WriteLine($"  Imported instance={imported.Info.InstanceId}; material consumed={material.IsConsumed}");
    try
    {
        _ = material.PublicKey;
        throw new InvalidOperationException("the transferred material can still be read");
    }
    catch (ObjectDisposedException)
    {
        Console.WriteLine("  The transferred material is permanently unreadable — there is no export path.");
    }

    if (await store.GetMutationOutcomeAsync(KeyMutationKind.Import, importOperation) is KeyImportedOutcome importedOutcome)
        Console.WriteLine($"  Receipt  alias={importedOutcome.Info.Alias} instance={importedOutcome.Info.InstanceId}");

    // TransferableKeyMaterial.FromRawKey is the same transfer from raw bytes.
    // `using` guarantees the secret is destroyed even if the import never happens.
    using (var unused = TransferableKeyMaterial.FromRawKey(
        KeyType.Ed25519, imported.Info.PublicKey, new byte[32]))
    {
        Console.WriteLine($"  FromRawKey also available (consumed={unused.IsConsumed})");
    }

    // -------------------------------------------------------
    // 5b. The other side of the transfer: what a store's acceptance path looks like
    // -------------------------------------------------------
    // Everything above is the *caller's* half. This is the half an ICapableKeyStore implements —
    // including one written outside this library, against an HSM, a KMS, or Vault. The store never
    // receives a getter: it supplies a KeyMaterialReader<T> and NetCrypto hands the material to it
    // exactly once, then zeroizes the buffer and latches the caller's object unreadable, whether or
    // not the reader below succeeded.
    Console.WriteLine("\n=== 5b. The store-side acceptance path ===");

    using var arriving = keyGenerator.Generate(KeyType.Ed25519);
    using var arrivingMaterial = TransferableKeyMaterial.FromKeyPair(arriving);

    // A real custody backend wraps here (AES-KWP under the custodian's wrapping key) and ships the
    // ciphertext. What matters for the contract is the shape: the private bytes are a
    // ReadOnlySpan<byte> that is valid only for this call, and any copy the store keeps is the
    // store's own to zeroize. The reader must not call back into the material it is reading.
    // A real store also derives the public key from these bytes here and rejects a mismatch
    // (README implementor rule 13) — inside the reader is the only place it still can.
    KeyMaterialReader<string> acceptIntoCustody = (keyType, publicKey, privateKey) =>
        $"wrapped {keyType} secret ({privateKey.Length} bytes) for public key of {publicKey.Length} bytes";

    string custodyReceipt = arrivingMaterial.Consume(acceptIntoCustody);

    Console.WriteLine($"  Store read the material once: {custodyReceipt}");
    Console.WriteLine($"  Caller's object afterwards: consumed={arrivingMaterial.IsConsumed}");

    // The replay path. A store that recognizes an already-applied import must NOT read the secret
    // again — but must not leave a live copy with the caller either. Discard() is that: destroy
    // without reading.
    using var replayedKey = keyGenerator.Generate(KeyType.Ed25519);
    using var replayedMaterial = TransferableKeyMaterial.FromKeyPair(replayedKey);
    replayedMaterial.Discard();
    Console.WriteLine($"  Replay path — Discard() destroyed it unread: consumed={replayedMaterial.IsConsumed}");

    // -------------------------------------------------------
    // 6. Namespace scoping is authorization, not naming
    // -------------------------------------------------------
    Console.WriteLine("\n=== 6. Namespace isolation ===");

    Console.WriteLine($"  issuer sees:    {string.Join(", ", (await issuer.ListKeysAsync()).Select(k => k.Alias))}");
    Console.WriteLine($"  neighbour sees: [{string.Join(", ", (await neighbour.ListKeysAsync()).Select(k => k.Alias))}]");

    try
    {
        await neighbour.SignAsync(new KeySignRequest(
            "signing-key", created.Info.InstanceId, KeyStoreAlgorithms.Es256P1363, payload));
        throw new InvalidOperationException("the neighbouring namespace signed with the issuer's key");
    }
    catch (KeyNotFoundException)
    {
        Console.WriteLine("  The neighbouring namespace cannot sign with the issuer's key.");
    }

    // -------------------------------------------------------
    // 7. Instance identity survives alias reuse
    // -------------------------------------------------------
    Console.WriteLine("\n=== 7. Instance identity ===");

    var deleteOperation = new KeyOperationId(Guid.NewGuid().ToString("N"));
    KeyDeleteResult deleteResult = await store.DeleteAsync(
        new KeyDeleteRequest(deleteOperation, "signing-key", created.Info.InstanceId));
    Console.WriteLine($"  Deleted={deleteResult.Deleted} replayed={deleteResult.Replayed}");

    if (await store.GetMutationOutcomeAsync(KeyMutationKind.Delete, deleteOperation) is KeyDeletionOutcome deletion)
        Console.WriteLine($"  Receipt  deleted={deletion.Deleted} instance={deletion.InstanceId}");

    // The alias is recreated, holding a genuinely different key.
    KeyMutationResult recreated = await store.GenerateAsync(new KeyGenerateRequest(
        new KeyOperationId(Guid.NewGuid().ToString("N")), "signing-key", KeyType.P256));
    Console.WriteLine($"  Recreated instance={recreated.Info.InstanceId} (was {created.Info.InstanceId})");

    try
    {
        // A stale reference must fail rather than silently sign under the new key.
        await store.SignAsync(new KeySignRequest(
            "signing-key", created.Info.InstanceId, KeyStoreAlgorithms.Es256P1363, payload));
        throw new InvalidOperationException("a stale KeyInstanceId signed with the recreated key");
    }
    catch (KeyNotFoundException)
    {
        Console.WriteLine("  A stale KeyInstanceId is rejected — alias rebinding cannot go unnoticed.");
    }

    // -------------------------------------------------------
    // 8. Discovery, digest signing and bound signers
    // -------------------------------------------------------
    // Listing, recoverable digest signing and store-backed signers follow the same rule as everything
    // above: a key is named by alias AND instance, so a rebound alias is always noticed.
    Console.WriteLine("\n=== 8. Discovery, digest signing and signers ===");

    // ListKeysAsync is the namespace-wide counterpart of GetInfoAsync(alias): every key in the
    // namespace right now, each with its alias, key type, public key and KeyInstanceId.
    foreach (StoredKeyInfo listed in await store.ListKeysAsync())
        Console.WriteLine($"  {listed.Alias,-14} {listed.KeyType,-11} instance={listed.InstanceId}");

    // Recoverable digest signing is a capability like any other. It selects no algorithm id: the
    // key type fixes the curve, the digest is signed as-is, and the result is a RecoverableSignature.
    KeyStoreCapability? digestSigning = capabilities.Find(KeyType.Secp256k1, KeyStoreOperation.SignDigest);
    Console.WriteLine($"  secp256k1 / {KeyStoreOperation.SignDigest} → " +
        $"{(digestSigning is null ? "not advertised" : $"max {digestSigning.MaxInputBytes} input bytes, no algorithm id")}");

    KeyMutationResult evmKey = await store.GenerateAsync(new KeyGenerateRequest(
        new KeyOperationId(Guid.NewGuid().ToString("N")), "evm-key", KeyType.Secp256k1));

    // The caller computes the digest (Keccak-256 for EVM); the store signs it as-is and returns the
    // raw recovery id 0–3. EVM v-encoding stays the wallet layer's job.
    var digestRequest = new KeySignDigestRequest(
        "evm-key", evmKey.Info.InstanceId, Keccak256.Hash("an EVM signing payload"u8));
    RecoverableSignature evmSignature = await store.SignDigestAsync(digestRequest);
    byte[] recovered = Secp256k1Recoverable.RecoverPublicKey(
        digestRequest.Digest32.Span, evmSignature.Signature64, evmSignature.RecoveryId, compressed: true);
    Console.WriteLine($"  Digest32: {digestRequest.Digest32.Length} bytes → {evmSignature.Signature64.Length}-byte R‖S, " +
        $"recid={evmSignature.RecoveryId}");
    Check(recovered.AsSpan().SequenceEqual(evmKey.Info.PublicKey), "it recovers to the instance's public key");

    // CreateSignerAsync binds a signer to the instance and to one Sign algorithm. The signer is a
    // KeyInstanceSigner: every call names the instance, and it verifies what the store returns
    // against its own copy of the public key before handing it back.
    ISigner boundSigner = await store.CreateSignerAsync("evm-key", evmKey.Info.InstanceId, KeyStoreAlgorithms.Es256K);
    byte[] boundSignature = await boundSigner.SignAsync(payload);
    Console.WriteLine($"  {boundSigner.GetType().Name}: {boundSignature.Length}-byte es256k signature");
    Check(cryptoProvider.Verify(KeyType.Secp256k1, evmKey.Info.PublicKey, payload, boundSignature, EcdsaSignatureFormat.IeeeP1363),
        "the signer's signature verifies");
    if (boundSigner is IRecoverableDigestSigner digestSigner)
    {
        // The contract is a valid signature, not identical bytes: an HSM or KMS may choose a random
        // nonce on every call, so check a signature by what it recovers to. This reference store
        // signs with RFC 6979 nonces, so here the bytes match the request path's as well.
        RecoverableSignature viaSigner = await digestSigner.SignDigestAsync(digestRequest.Digest32);
        byte[] recoveredViaSigner = Secp256k1Recoverable.RecoverPublicKey(
            digestRequest.Digest32.Span, viaSigner.Signature64, viaSigner.RecoveryId, compressed: true);
        Check(recoveredViaSigner.AsSpan().SequenceEqual(digestSigner.PublicKey.Span),
            "via the signer, it recovers to the instance's public key");
        Check(viaSigner.Signature64.AsSpan().SequenceEqual(evmSignature.Signature64),
            "the same bytes as the request path, because this store is deterministic");
    }

    // Delete and recreate the alias. The old signer is bound to the old instance, so it fails
    // instead of signing with the new key.
    await store.DeleteAsync(new KeyDeleteRequest(new KeyOperationId(Guid.NewGuid().ToString("N")), "evm-key", evmKey.Info.InstanceId));
    KeyMutationResult evmKeyAgain = await store.GenerateAsync(new KeyGenerateRequest(
        new KeyOperationId(Guid.NewGuid().ToString("N")), "evm-key", KeyType.Secp256k1));
    try
    {
        await boundSigner.SignAsync(payload);
        throw new InvalidOperationException("the stale signer signed with the recreated key");
    }
    catch (KeyNotFoundException)
    {
        Console.WriteLine("  The stale signer is rejected after the alias was recreated.");
    }

    // A store author returns the same verified signer from their own CreateSignerAsync through the
    // public constructor: the store, the instance's info, and the Sign capability the store
    // advertises for that key type and algorithm. The signer enforces the capability's
    // MaxInputBytes itself, before it copies any data.
    KeyStoreCapability es256kSigning = capabilities.Find(KeyType.Secp256k1, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256K)!;
    var authored = new KeyInstanceSigner(store, evmKeyAgain.Info, es256kSigning);
    RecoverableSignature authoredSignature = await authored.SignDigestAsync(digestRequest.Digest32);
    Console.WriteLine($"  new KeyInstanceSigner(store, info, capability) → recid={authoredSignature.RecoveryId}, " +
        $"key={authored.MultibasePublicKey[..12]}…");

    Console.WriteLine("\nCapable key store sample complete.");
    return 0;
}
catch (Exception failure)
{
    // Every failure ends here, a failed Check included, after the `using` and `finally` blocks on the way have
    // run. Environment.Exit would skip those blocks, and C# does not promise to run them for an exception that
    // nothing catches.
    Console.Error.WriteLine(failure);
    return 1;
}

// Prints each expectation and throws on the first failure, which ends in exit code 1, so scripts/CI notice.
static void Check(bool condition, string what)
{
    Console.WriteLine($"  {(condition ? "OK" : "FAILED")}: {what}");
    if (!condition) throw new InvalidOperationException($"Failed: {what}");
}
