# NetCrypto Samples

Small, self-contained console programs that demonstrate every public surface of
NetCrypto. Each sample is heavily commented, prints what it is doing, and
**exits with code 0 on success** (any assertion failure exits non-zero), so they
double as smoke tests:

```bash
dotnet run --project samples/<Name>
```

e.g. `dotnet run --project samples/NetCrypto.Samples.Keys`.

## Projects

| Project | What it demonstrates |
| --- | --- |
| `NetCrypto.Samples.Keys` | Key generation and restoration via `IKeyGenerator`, public-key references, multibase encoding, Ed25519 → X25519 derivation, public-key validation (EC points on the curve), and why a `KeyPair` cannot be written as JSON. |
| `NetCrypto.Samples.Signing` | `ICryptoProvider` Sign/Verify for every signing-capable `KeyType`, plus `EcdsaSignatureFormat` (DER vs. IEEE P1363) and what is different about post-quantum ML-DSA-87. |
| `NetCrypto.Samples.Signers` | The `ISigner` abstraction: `KeyPairSigner`, a key held inside `CapableInMemoryKeyStore` (`ICapableKeyStore`), its `StoredKeyInfo` and instance id, and `KeyInstanceSigner` — from `CreateSignerAsync(alias, instanceId, algorithm)` and constructed directly, as a store author would — signing without ever touching private key bytes. |
| `NetCrypto.Samples.Hashing` | SHA-2 family hashing (`Hash`) and Ethereum's original `Keccak256`, checked against published test vectors. |
| `NetCrypto.Samples.KeyAgreement` | ECDH key agreement (X25519 and NIST curves) plus HKDF key derivation — Alice and Bob land on the same shared key — including ECDH against a key that never leaves its store (`DeriveSharedSecretAsync` with a `KeyAgreementRequest`), and ML-KEM-1024 key encapsulation with `IKemProvider`. |
| `NetCrypto.Samples.Encryption` | AEAD symmetric encryption (ciphertext + tag + associated data) and AES key wrap, including tamper-detection failure paths. Every key, nonce and IV is drawn from `DefaultRandomSource`. |
| `NetCrypto.Samples.Jwk` | `JwkConverter`: mapping NetCrypto's raw key model to and from RFC 7517 `JsonWebKey`, including the `AKP` form of an ML-DSA-87 key (RFC 9964). |
| `NetCrypto.Samples.EvmSigning` | Recoverable secp256k1 signatures for Ethereum: signing a digest, recovering the public key/address, the raw recovery-id boundary (PRD FR-12), and recoverable digest signing for key-store/HSM-held keys (`SignDigestAsync` with a `KeySignDigestRequest`, and the `IRecoverableDigestSigner` a store's signer implements). |
| `NetCrypto.Samples.CapableKeyStore` | `ICapableKeyStore` — the custody-boundary contract: capability discovery, namespace scoping, immutable `KeyInstanceId`s, idempotent mutations with durable receipts, algorithm/encoding-bearing signing (ML-DSA-87 included), one-way import via `TransferableKeyMaterial` (both halves: the caller's transfer and the store's `Consume`/`Discard` acceptance path), alias-to-instance discovery (`GetInfoAsync(alias)` and `ListKeysAsync`), recoverable digest signing through `KeySignDigestRequest`, ML-KEM-1024 decapsulation through `KeyDecapsulateRequest`, `CreateSignerAsync(alias, instanceId, algorithm)` returning an instance-bound `KeyInstanceSigner`, and the portable `KeyStoreException` taxonomy. |
| `NetCrypto.Samples.DependencyInjection` | `AddNetCrypto()` wiring all default providers into `Microsoft.Extensions.DependencyInjection`, with application code depending only on interfaces; resolving and replacing the random-byte source `IRandomSource`, and why a replacement never reaches key generation; and why no `ICapableKeyStore` is registered. |

## Start here — suggested reading order

1. **Keys** — every other sample starts by generating a key.
2. **Signing** — the core Sign/Verify provider.
3. **Signers** — the signing abstraction the rest of the stack uses.
4. **Hashing** — digests used by signing and EVM samples.
5. **KeyAgreement** — ECDH + HKDF, then ML-KEM-1024.
6. **Encryption** — AEAD ciphers and key wrap.
7. **Jwk** — moving keys across the JOSE wire format.
8. **EvmSigning** — recoverable secp256k1 / Ethereum.
9. **CapableKeyStore** — what a production custody backend must promise, and how a caller
   discovers it before first use. Read **Signers** first; this is its production-grade sibling.
10. **DependencyInjection** — putting it all together in a DI container.
