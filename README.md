# NetCrypto

Unified cryptographic primitives for the NetCid/NetDid library stack: EdDSA, ECDSA
(NIST curves and secp256k1, including recoverable), post-quantum ML-DSA-87 and ML-KEM-1024,
X25519/ECDH, KDFs, AEADs, hashing (including Keccak-256), a key model with
multibase/multicodec encoding, signing and key-store abstractions, and JWK conversion.

NetCrypto is the single home for every cryptographic primitive in the stack, behind
stable interfaces, so that no domain library (`net-did`, `dataproofs-dotnet`,
`credentials-dotnet`, `didcomm-dotnet`) binds directly to a specific crypto backend.

```
dotnet add package NetCrypto
```

> **Stable release.** NetCrypto has been generally available since `1.0.0` and ships as a stable
> package — no `--prerelease` flag is required. `PublicAPI.Shipped.txt` is the authoritative
> contract for every published API; `PublicAPI.Unshipped.txt` holds only surface added since the
> last release and is empty on a tagged release. Semantic versioning applies — additive changes
> bump the minor version, breaking changes the major; any pre-GA `1.0.0-preview.*` packages are
> superseded. See [CHANGELOG.md](CHANGELOG.md) for the release history and the current version.
> See [SECURITY.md](SECURITY.md) for security updates and private vulnerability reporting.

Target framework: **net10.0**. Depends on [`NetCid`](https://www.nuget.org/packages/NetCid)
for multibase/multicodec encoding.

## Quick start

```csharp
using NetCrypto;

var keyGen = new DefaultKeyGenerator();
var crypto = new DefaultCryptoProvider();

using var keyPair = keyGen.Generate(KeyType.Ed25519); // Dispose zeroizes the key material
byte[] signature = keyPair.WithPrivateKey(            // borrow the secret — no heap copy escapes
    privateKey => crypto.Sign(keyPair.KeyType, privateKey, data));
bool valid = crypto.Verify(keyPair.KeyType, keyPair.PublicKey, data, signature);

Console.WriteLine(keyPair.MultibasePublicKey); // z6Mk... (multicodec + base58btc)
```

**A `KeyPair` has no JSON form.** `System.Text.Json` throws `NotSupportedException` when it writes or reads one, also
inside another object, because the JSON would contain the private key. Write `ToPublicJwk()` or `PublicKey` instead. To
export the private key on purpose, use `ToPrivateJwk()` or `WithPrivateKey`, and restore a pair with
`IKeyGenerator.FromPrivateKey`. ML-KEM-1024 keys have no JWK form. Only System.Text.Json refuses. Newtonsoft.Json,
`XmlSerializer`, `DataContractSerializer`, loggers that write an object's properties, and the debugger still get the
private key, so never hand them a `KeyPair`. Code with a source-generated JSON context that was compiled
against 2.x also still writes the private key: recompile it. The [CHANGELOG](CHANGELOG.md) shows how to read a pair that an earlier
version wrote as JSON.

To read a `MultibasePublicKey` back, use `NetCid.Multikey.TryDecode(value, out var codec, out var key)`.
It is the strict inverse, so one key has one string: it refuses any other base, a non-minimal varint,
a non-key multicodec, a wrong length and an EC key that is not compressed. It does not check the
point, so pass `KeyTypeExtensions.FromMulticodec(codec)` and `key` to `IKeyGenerator.FromPublicKey`,
which checks the point for the EC key types, the coefficients for ML-KEM-1024, and the length only for
Ed25519, X25519 and ML-DSA-87. None of these checks shows that someone holds the private key, and some
valid post-quantum keys protect nothing. With 2592 zero bytes for ML-DSA-87, anyone can make a signature that
verifies. With 1568 zero bytes for ML-KEM-1024, anyone who sees a ciphertext can compute its secret. Accept a
key because of where it came from. An ML-DSA-87 key starts with `u` (base64url), as did:key requires for that
type, and every other key with `z` (base58btc).
Do not read keys with `NetCid.Multibase.Decode`: it reads base58btc, base64url, base32 and base36 (the last
two in any case, mixed case included) for every key type, so several strings decode to the same key.

With dependency injection (`Microsoft.Extensions.DependencyInjection`):

```csharp
services.AddNetCrypto(); // TryAdd: your own ICryptoProvider/IKeyGenerator/IKemProvider/IRandomSource
                         // registrations made BEFORE this call win (the swap seam).
```

Keys held in a store — the private key never leaves it, and every operation names the key
instance, so a stale reference fails instead of using a key re-created under the same alias:

```csharp
using var store = new CapableInMemoryKeyStore(keyGen, crypto); // an ICapableKeyStore; tests and dev only

var created = await store.GenerateAsync(new KeyGenerateRequest(
    new KeyOperationId(Guid.NewGuid().ToString("N")), "issuer-key", KeyType.Ed25519));

var info = await store.GetInfoAsync("issuer-key");   // how a caller learns the instance id
byte[] storeSignature = await store.SignAsync(new KeySignRequest(
    "issuer-key", info!.InstanceId, KeyStoreAlgorithms.Ed25519, data));

ISigner signer = await store.CreateSignerAsync(       // a signer bound to that instance
    "issuer-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
```

2.0.0 removed the alias-only `IKeyStore`, `InMemoryKeyStore` and `KeyStoreSigner`. The
[CHANGELOG](CHANGELOG.md) maps every removed member to its replacement. 3.0.0 removed key types and
signature schemes that have no replacement here, and with them renumbered `KeyType.P521`: store a
key type by name, not by number. The CHANGELOG says how to convert numbers stored by 2.x.

Post-quantum signatures with ML-DSA-87 use the same calls as the other key types:

```csharp
using var signingKey = keyGen.Generate(KeyType.MlDsa87);      // 2592-byte public key, 32-byte private key
byte[] pqSignature = signingKey.WithPrivateKey(               // 4627 bytes, different on every call
    seed => crypto.Sign(KeyType.MlDsa87, seed, data));
bool pqValid = crypto.Verify(KeyType.MlDsa87, signingKey.PublicKey, data, pqSignature);
```

NetCrypto always signs with an empty context, as RFC 9964 requires for JOSE and COSE, so a signature made
elsewhere with a context does not verify here.

Post-quantum key exchange with ML-KEM-1024. The recipient makes a key, and the sender uses its public half:

```csharp
IKemProvider kem = new DefaultKemProvider(); // or resolve IKemProvider from the container
using var recipient = keyGen.Generate(KeyType.MlKem1024);

KemEncapsulation sent = kem.Encapsulate(KeyType.MlKem1024, recipient.PublicKey);
byte[] senderSecret = sent.GetSharedSecret();  // keep it; send sent.Ciphertext

byte[] recipientSecret = recipient.WithPrivateKey(
    seed => kem.Decapsulate(KeyType.MlKem1024, seed, sent.Ciphertext)); // the same 32 bytes

// Derive your keys from the secret here. Then clear it: nothing else does.
// CryptographicOperations is in System.Security.Cryptography.
CryptographicOperations.ZeroMemory(senderSecret);
CryptographicOperations.ZeroMemory(recipientSecret);
```

Clear the keys you derive too, and do it all in a `finally` block, so that an exception does not skip it. The
[KeyAgreement sample](samples/NetCrypto.Samples.KeyAgreement/Program.cs) shows this.

**A wrong ciphertext is not an error.** If it was changed, or made for another key, the recipient gets a
different secret, and nothing says so. Derive a key from the secret and use it in an authenticated step, such as an AEAD:
that step fails if the secrets differ. ML-KEM does not say who sent the ciphertext. For a key in a
store, call `DecapsulateAsync` with a `KeyDecapsulateRequest`.

Random bytes for the values you draw yourself — salts, nonces, IVs, challenges:

```csharp
IRandomSource random = new DefaultRandomSource(); // or resolve IRandomSource from the container

byte[] salt = random.GetBytes(16);                // a new array of exactly 16 bytes

Span<byte> nonce = stackalloc byte[AesGcmCipher.NonceSizeBytes];
random.Fill(nonce);                               // into a buffer you already have
```

`DefaultRandomSource` draws from the platform CSPRNG, the generator behind .NET's
`RandomNumberGenerator`. See [Architecture notes](#architecture-notes) for what replacing
`IRandomSource` does and does not change.

## Learning the API: samples

The **primary usage documentation** is [`samples/README.md`](samples/README.md) — ten
standalone, runnable console programs covering 100% of the public API surface
(enforced in CI by `tools/ApiCoverageCheck`). Start with `NetCrypto.Samples.Keys` and
follow the reading order in the samples index.

## Implementing a capable key store

"Sign with the key behind this alias" is enough for an in-memory store and not enough for a
custody backend — a cloud KMS, an HSM partition, an encrypted software keystore — where the
consumer additionally needs to know what the backend can do *before* first use, which tenant it
may touch, which **key instance** an alias currently holds, how to retry a mutation that may or
may not have been applied, and which encoding a signature comes back in.

`ICapableKeyStore : IKeyStoreCapabilityProvider` is that contract, and since 2.0.0 it is
NetCrypto's only key-store interface: the alias-only `IKeyStore` it extended from 1.6.0 to 1.x was
removed (issue #118). It adds no export operation anywhere, no KDF, and no protocol semantics.

An adapter written against 1.x adds the three members issue #117 introduced, none with a default
implementation. Its `GetInfoAsync(alias)`, which it implemented for `IKeyStore`, now implements
`ICapableKeyStore`'s (an explicit `IKeyStore.GetInfoAsync` implementation becomes a public or
explicit `ICapableKeyStore` one), and its other alias-only members belong to no interface any more
and can be deleted. `GetInfoAsync(alias)` returns the info of whatever instance the alias holds,
with that instance's id, or `null` — it is how a caller first learns the id every other request
names. The three new members replace alias-only `IKeyStore` members:

- `SignDigestAsync(KeySignDigestRequest)` signs a 32-byte digest as-is with a stored secp256k1
  key and returns a `RecoverableSignature` (64-byte low-S `R‖S`, raw recovery id 0–3). Advertise
  it as `KeyStoreOperation.SignDigest` with no algorithm id and `MaxInputBytes` 32. A key of
  another type is `Unsupported` before signing; a digest of another length is an argument fault
  naming `request`. Rule 11 below covers its output. The contract is a valid signature that
  recovers to the instance's public key, not the same bytes for a repeated digest, so your
  backend may choose a random nonce on every call; `CapableInMemoryKeyStore` is deterministic
  (RFC 6979). `KeyStoreCapability` refuses a `SignDigest` capability for any key type but
  secp256k1, or with a bound other than 32.
- `CreateSignerAsync(alias, instanceId, algorithm)` returns a signer bound to one instance and one
  `Sign` algorithm. Return `new KeyInstanceSigner(this, info, capability)`, passing the `Sign`
  capability you advertise for the key type and algorithm: the signer refuses data over its
  `MaxInputBytes` before calling you, signs through your request-based members (so a stale
  instance gets `KeyNotFoundException` from you), and checks every signature you return against
  its own snapshot of the public key, after checking its length and before copying it. An EC
  public key may be compressed or uncompressed SEC1; the signer keeps the form you give it, and
  its `MultibasePublicKey` encodes those bytes as given, as `StoredKeyInfo.MultibasePublicKey`
  does, so for an uncompressed key it is not the compressed-key multikey the multicodec table
  defines (not an interoperable Multikey or did:key value).
  Report failures through the taxonomy: the signer passes your `KeyNotFoundException` and
  `KeyStoreException` through unchanged, an `OperationCanceledException` only when the caller's
  token is cancelled, and an `ObjectDisposedException` only from a disposed
  `CapableInMemoryKeyStore`. Anything else you throw, an `ArgumentException` included, reaches
  the caller as `KeyStoreException(Unavailable)` with your exception inside. Throw an
  `OperationCanceledException` itself, never wrapped in an `AggregateException` (as `.Wait()` and
  `.Result` wrap it): the signer passes a cancellation only when it is an
  `OperationCanceledException` and the caller's token is cancelled, so a wrapped one reaches the
  caller as `Unavailable`.
- `ListKeysAsync()` lists every key in the namespace with its alias, key type, public key and a
  `KeyInstanceId` (never `default`). It is how a caller learns the instance an alias holds.

3.0.0 adds a fourth, also without a default implementation (issue #72):

- `DecapsulateAsync(KeyDecapsulateRequest)` recovers the shared secret from an ML-KEM-1024 ciphertext with a
  stored key. **If your backend cannot do this, advertise nothing for it and throw `KeyStoreException` with
  `KeyStoreError.Unsupported`.** If your store forwards to another store, forward this member too, or remove the
  `Decapsulate` capabilities from what you advertise, and `Generate` and `Import` for `KeyType.MlKem1024` too unless
  callers can use those keys some other way. If you support it, advertise it with
  `KeyStoreAlgorithms.MlKem1024` and `MaxInputBytes` 1568, and refuse a ciphertext of any other length as an
  argument fault naming `request`. Nothing else can be wrong with a ciphertext. If your backend can tell that a
  ciphertext did not match the key, do not report or log it: return the secret it gives you. Other failures
  keep the meaning they have for your other operations (rule 10 below): `KeyNotFoundException` for a missing or
  replaced key, `Unsupported` for a key of another type, `AccessDenied`, and `Throttled` with its `RetryAfter`.
  `Unavailable` is for a backend that failed.

`CapableInMemoryKeyStore` is the reference implementation and the contract oracle;
`samples/NetCrypto.Samples.CapableKeyStore` is the worked example.

If you are writing a backend adapter, these rules are the contract — the shape alone is not:

1. **Discovery honesty is bidirectional.** Everything you advertise must work; everything you do
   not advertise must fail with `KeyStoreError.Unsupported` *before* any key creation, signing,
   agreement, or decapsulation. Never silently downgrade the algorithm, curve, hash, or encoding. Discovery is
   side-effect-free and returns a deeply immutable snapshot whose `Revision` is stable for the
   instance lifetime. **A temporary outage is `Unavailable`, never an empty capability set** — an
   empty set is indistinguishable from "this backend can do nothing" and makes callers reroute
   permanently around a backend that is merely down.
2. **Algorithm ids bind the observable encoding.** `es256-der` and `es256-p1363` are the same
   curve and hash but different wire bytes; JOSE/JWS/COSE/WebAuthn mandate the latter, X.509/CMS
   the former. Use the identifiers on `KeyStoreAlgorithms`, and never reuse one of them for
   different bytes. You may advertise identifiers of your own — that is why
   `KeyStoreAlgorithmId` is a string rather than a closed enum.
3. **Instance identity is immutable and never reused.** Mint a fresh `KeyInstanceId` on generate
   and import; make it permanently unusable on delete; yield a *different* one when the alias is
   re-created. This is what makes alias rebinding detectable rather than silent.
4. **Namespace scoping is least-privilege**, on every member. Naming is not authorization.
5. **Mutations are durably idempotent** under `(NamespaceId, KeyMutationKind, KeyOperationId)`.
   Commit the mutation, a canonical request fingerprint, and the receipt atomically. Same id and
   same request replays; same id and a different request is `IdempotencyConflict`. Make the
   fingerprint encoding unambiguous across field boundaries — length-prefix it; a
   delimiter-joined encoding lets an alias containing the delimiter collide with another request.
6. **Cancellation never lies.** Before irreversible acceptance it changes nothing and throws
   `OperationCanceledException`. After acceptance, return success, definite failure, or
   `OutcomeUnknown` — never cancellation as an implied rollback.
7. **Import transfers ownership exactly once,** through `TransferableKeyMaterial`. Your
   acceptance path is `material.Consume(reader)` — you supply a `KeyMaterialReader<T>`, get the
   raw bytes as spans valid only for that call, and the material latches unreadable and zeroizes
   on the way out whether or not your reader succeeded. Copy what you need and own wiping your
   copy; do not let the spans escape, and do not call back into the material from inside the
   reader (a nested `Consume` is refused). A failure before acceptance leaves it usable for
   exactly one retry; a recognized replay must destroy it *without reading it* — that is
   `material.Discard()` — because an `OutcomeUnknown` import is reconciled through
   `GetMutationOutcomeAsync` only, and private material is never resubmitted.
8. *Removed in 3.0.0 with the operations it covered.* The other rules keep their numbers.
9. **Bounds are finite.** Every capability carries a positive `MaxInputBytes`; `null` and `0` are
   not available to mean "unbounded".
10. **Errors are portable.** Surface `KeyStoreException` with the taxonomy (`Unsupported`,
    `IdempotencyConflict`, `AccessDenied`, `Throttled`, `Unavailable`, `OutcomeUnknown`) plus
    `RetryAfter` where the backend gives one, and let no vendor SDK exception type escape. Keep
    argument faults as parameter-named `ArgumentException` — a caller's own mistake must not be
    retried as a backend condition. An unusable peer public key is an argument fault. For the ids in
    `KeyStoreAlgorithms`, that is one with the wrong length or prefix, a NIST point that is out of
    range, off the curve or at infinity, or a low-order X25519 point. Do not test an X25519 key for
    curve membership: RFC 7748 X25519 ignores the top bit, reduces a coordinate at or above p, and
    also works on the curve's twist, so none of these makes a key unusable. For an id of your own,
    make the checks its curve needs. Check the key yourself before you call the backend, because a
    `CryptographicException` from the backend does not say whether the peer key or the backend is at
    fault. If the backend says clearly that it cannot process a usable key, for example in an encoding
    it does not support, that is an argument fault too. A policy denial is `AccessDenied`. Callers use
    the outer `Error` and `RetryAfter` for retry policy. `Unavailable` can represent a permanent
    condition, such as an unusable stored key.

The last four are integrity obligations rather than shape rules. Each was found by an
adversarial pass against an implementation that already looked correct, so none of them is
optional (PRD FR-7b, obligations 11-14):

11. **Produced output must speak for the advertised key.** Length is not identity. Before any
    signature reaches the caller, verify it under the public key you yourself advertise for that
    instance, using a verifier *independent of* the provider that produced it — otherwise a
    provider that forged the signature also blesses it. Failure is `Unavailable`. This covers
    recoverable signatures from `SignDigestAsync(KeySignDigestRequest)` too: check that the
    signature is 64 bytes, the recovery id is 0–3, `S ≤ n/2`, and that it recovers to the
    instance's public key. Check against your own copy of the digest, not the one you handed the
    signer, and copy the signature before you check low-S and recovery. Check a signature's
    length before you copy it: the length its algorithm fixes or, for DER, an upper bound (72,
    104 and 141 bytes for P-256, P-384 and P-521), so an oversized result costs no copy. A shared
    secret, from agreement or decapsulation, has no such check: check its length.
12. **Identifiers and aliases must be well-formed UTF-16.** `Encoding.UTF8` uses replacement
    fallback, so every unpaired surrogate — and U+FFFD itself — encodes to the same three bytes.
    Two distinct identifiers would then share a mutation fingerprint and one caller's mutation
    would silently *replay* another's. Reject at the boundary, with a parameter name.
13. **Import must prove the public key belongs to the private key.** `StoredKeyInfo.PublicKey` is
    the verification identity downstream DID/VC code publishes. Derive the public key from the
    material you just consumed and reject a mismatch before commit; matching `KeyType` and length
    prove nothing. The transfer is spent either way — you have already seen the secret.
14. **A callback must not re-enter what invoked it.** `Monitor` is reentrant, so a provider
    callback would otherwise walk straight through your backend lock. Refuse same-thread
    re-entry. The same applies to your `KeyMaterialReader<T>`: do not call back into the material
    you are reading (NetCrypto refuses a nested `Consume` for you).

For request-based signing and key agreement, `CapableInMemoryKeyStore`
reports stored-key length failures, provider argument faults naming `privateKey`, and
provider-thrown `KeyStoreException` instances as `Unavailable`. The outer exception
has no retry hint. Its inner exception is for diagnosis.

On key agreement, `CapableInMemoryKeyStore` checks the peer public key with the library's own code
before it calls your `ICryptoProvider`, and refuses exactly the keys `DefaultCryptoProvider` refuses.
Two failures of this store tell a caller different things:

- `ArgumentException` naming `request`: the request is at fault, and the same request will be refused
  again. If the alias and ids are valid, the peer key was refused for the algorithm you named. First check
  that the algorithm is the peer's. Then check the encoding: the store takes 32 raw bytes for X25519 and
  SEC1 `0x02`, `0x03` or `0x04` for the NIST curves, and your provider may support fewer. Another encoding
  of the same key may work. If both are right, reject the key.
- `KeyStoreException(Unavailable)`: the store or its provider failed. This is not a verdict on the peer
  key, so do not reject the peer. Consider a bounded retry for a transient failure. The error does not
  say whether it is one, so when you reach the bound, look at the provider and the stored key.

This store never raises `AccessDenied` or `Throttled`, but a store with a remote backend can. Code that
works with any `ICapableKeyStore` branches on `Error`: it stops on `AccessDenied`, and waits before it
retries on `Throttled`. When `RetryAfter` is set, it waits at least that long.

If your provider cannot use a peer key the store accepted, throw `ArgumentException` naming
`publicKey`, and the store reports it against the request. It reports any other exception as
`Unavailable`, `CryptographicException` included, apart from a cancellation the caller asked for and a
disposal of the store or its backend.

Request-based digest signing in this store uses the library's own `Secp256k1Recoverable.Sign`
(RFC 6979, so deterministic) and still checks the result as rule 11 requires. Decapsulation uses the
library's own ML-KEM code, so an `IKemProvider` you register does not reach this store.

### Algorithm identifiers

| Id | KeyType | Operation | Observable encoding |
|---|---|---|---|
| `ed25519` | Ed25519 | Sign | 64-byte EdDSA (RFC 8032) |
| `es256-der` / `es256-p1363` | P-256 | Sign | DER / 64-byte `R‖S` |
| `es384-der` / `es384-p1363` | P-384 | Sign | DER / 96-byte `R‖S` |
| `es512-der` / `es512-p1363` | P-521 | Sign | DER / 132-byte `R‖S` |
| `es256k` | secp256k1 | Sign | 64-byte compact `R‖S` (no DER variant exists) |
| `ml-dsa-87` | ML-DSA-87 | Sign | 4627 bytes (FIPS 204, pure, empty context) |
| `ecdh-x25519` / `ecdh-p256` / `ecdh-p384` / `ecdh-p521` | resp. | KeyAgreement | raw Z: 32 / 32 / 48 / 66 bytes |
| `ml-kem-1024` | ML-KEM-1024 | Decapsulate | 32-byte shared secret, from a 1568-byte ciphertext |

## Algorithm and specification conformance

Every primitive is tested against the test vectors of its governing specification.

The last column is the verdict on the **algorithm** in this project's
[impact report](tasks/pqc-impact-report-20261230.md) of 30 December 2026. It is explained below the table.

| Capability | Algorithm(s) | Backend | Specification | Vectors in test suite | Approval |
|---|---|---|---|---|---|
| Signatures | ML-DSA-87, post-quantum (pure, empty context, hedged) | BouncyCastle | FIPS 204; RFC 9964 for JWK and JOSE use | NIST ACVP; Wycheproof (241 cases); RFC 9964 appendix A | **Adopt** |
| Signatures | EdDSA (Ed25519) | NSec (libsodium) | RFC 8032 | §7.1 TEST 1–3 | End by 2027 |
| Signatures | ECDSA P-256 / P-384 / P-521, DER and IEEE P1363 | .NET BCL | FIPS 186-5 | cross-format + round-trip; strict DER against RFC 6979 A.2.5–A.2.7 published signatures (one accepted spelling per `(r, s)`, checked before the platform verifier) | P-256: end by 2027. P-384, P-521: interim |
| Signatures | ECDSA secp256k1 (SHA-256 prehash, 64-byte compact; low-S signing, low/high-S verification) | NBitcoin.Secp256k1 | SEC 2 / RFC 8812 ES256K | round-trip + high-S interop | End by 2027 |
| Signatures | Recoverable secp256k1 over a caller-supplied digest | NBitcoin.Secp256k1 | SEC 2; raw recovery id (no EVM `v`-encoding) | EIP-155 example vector | End by 2027 |
| Key encapsulation | ML-KEM-1024, post-quantum | BouncyCastle | FIPS 203 | NIST ACVP; Wycheproof (202 cases) | **Adopt** |
| Key agreement | X25519 (+ HKDF-SHA256 convenience) | NSec | RFC 7748 / RFC 5869 | two-party equality | End by 2027 |
| Key agreement | Raw ECDH Z: X25519, P-256, P-384, P-521 | BCL | RFC 7518 §4.6 usage | two-party equality | X25519, P-256: end by 2027. P-384, P-521: interim |
| KDF | Concat KDF | managed | NIST SP 800-56A §5.8.1 | parity tests | Keep |
| KDF | HKDF (SHA-256/384/512) | BCL | RFC 5869 | Appendix A cases 1, 3 | Keep |
| Hashing | SHA-256 / SHA-384 / SHA-512 | BCL | FIPS 180-4 | known answers ("abc", "") | Keep |
| Hashing | **Keccak-256** (original padding `0x01` — *not* SHA3-256) | vendored sponge | Keccak submission / Ethereum | KATs, 1000-input differential vs reference, SHA3 negative control, address KAT | Keep; not a NIST algorithm |
| AEAD | AES-256-GCM (`A256GCM`) | BCL `AesGcm` | NIST SP 800-38D | NIST CAVP vectors | Keep |
| AEAD | AES-256-CBC + HMAC-SHA-512 (`A256CBC-HS512`) | composed from BCL | RFC 7518 §5.2.2 | Appendix B.3 | Keep |
| AEAD | XChaCha20-Poly1305 (`XC20P`) | NSec | draft-irtf-cfrg-xchacha-03 | Appendix A.3 | Keep; not a NIST algorithm |
| Key wrap | AES Key Wrap (`A256KW`) | managed | RFC 3394 | §4.3, §4.6 | Keep |
| Random bytes | CSPRNG output for salts, nonces and IVs (`IRandomSource`) | BCL `RandomNumberGenerator` (CNG on Windows, OpenSSL on Linux, CommonCrypto on macOS) | — | none (the output is random): length, argument, isolation and wiring tests | — |
| Key model | `KeyType` ⇄ multicodec, `MultibasePublicKey` | NetCid | multiformats | golden parity values; `Multikey.TryDecode` round-trip per key type and refusal of other spellings | — |
| Key repr. | JWK ⇄ raw key bytes (all key types except ML-KEM-1024) | Microsoft.IdentityModel.Tokens | RFC 7517; RFC 9964 for ML-DSA-87 | round-trips; RFC 9964 appendix A | — |

**What the approval column means.** The verdicts follow the joint government statement of December 2026 and
NIST's transition schedule, as read on 30 December 2026.

- **Adopt:** the post-quantum target. NIST approves both algorithms, and CNSA 2.0 requires these two sizes.
- **Interim:** acceptable to NIST until the end of 2028, then deprecated, and disallowed for new use after
  2032. Use it only where you cannot use a post-quantum algorithm yet. Of these curves, only P-384 is in CNSA 1.0.
- **End by 2027:** start nothing new on it. NIST disallows new signatures and key establishment with Ed25519 and
  P-256 after 31 December 2027. Its schedule has no row for X25519 or secp256k1, and the report gives them the
  same date.
- **Keep:** not affected.

It is a verdict on the algorithm, not on this code: NetCrypto is not FIPS validated (see
"Security posture" below). Protocols such as did:key, ES256K and Ethereum can still require an algorithm
that is on its way out.

**ECDSA signatures are not unique per message.** For every ECDSA key type above — P-256, P-384,
P-521 and secp256k1 — both `(R, S)` and `(R, n − S)` are valid signatures over the same key and
message, and `Verify` accepts both. Neither FIPS 186-5 nor RFC 8812 imposes a low-S rule; that is
a Bitcoin/BIP-62 convention. Two consequences worth designing around:

- **Never key a replay cache, dedup set, or idempotency check on signature bytes.** Re-submitting
  the other encoding defeats it. Bind replay protection to the message — a nonce, `jti`, or digest.
  DER verification is strict, so each `(R, S)` has exactly one accepted DER spelling (#83), but that
  fixes how a pair is written, not which pair: `(R, n − S)` still verifies.
- **If your protocol requires BIP-62/EIP-2 canonical signatures, enforce `S ≤ n/2` yourself** at
  your boundary. NetCrypto's own `KeyInstanceSigner` does exactly this for recoverable EVM output.

secp256k1 signing remains deterministic and low-S; only verification is permissive, normalizing a
valid high-S signature to its equivalent low-S form before the Bitcoin-oriented backend check so
RFC 8812 ES256K peers interoperate ([#23](https://github.com/OpaqAI/crypto-dotnet/issues/23)).
This aligned secp256k1 with the NIST curves' long-standing behavior rather than introducing a new
one. `Secp256k1Recoverable` is likewise high-S tolerant and documents that recovery hands the
canonicality decision to the caller.

**ML-DSA-87 signatures are not unique either.** `DefaultCryptoProvider` puts fresh random bytes into each one, and
whoever holds the private key can make any number of valid signatures of one message. FIPS 204 designed it so that nobody
else can. The advice is the same:
bind replay protection to the message.

**Compare decoded values, not spellings.** Deny lists, key pinning, replay caches, deduplication and
RFC 7638 JWK thumbprints all compare bytes or text, so they need to know which inputs have one
accepted spelling. Since 2.0.0 ([#83](https://github.com/OpaqAI/crypto-dotnet/issues/83)), NetCrypto
accepts only one spelling of:

- an EC JWK's `x` and `y`: exactly the curve's coordinate width, in unpadded base64url;
- an ML-DSA-87 JWK's `pub`, since 3.0.0: exactly 2592 bytes, in unpadded base64url;
- a NIST-curve DER signature in `Verify`: the DER encoding of its `(r, s)`;
- a multibase key read with `NetCid.Multikey.TryDecode`: the one string
  `MultibasePublicKey` writes for a key in the compressed form the key model stores.

It also no longer accepts the hybrid spelling (`0x06`/`0x07`) of a secp256k1 public key in `Verify`,
`ToUncompressed` and `IsValidEcPoint`. These still have more than one accepted spelling: `(R, S)` and `(R, n − S)` on every ECDSA key type;
a SEC1 key compressed and uncompressed; Ed25519 and X25519 keys, which are checked for length only
(RFC 7748 masks bit 255 of an X25519 key); and anything read with `NetCid.Multibase.Decode`. So bind
replay protection to the signed message, never to signature or key bytes, and compare keys only after
decoding them to one canonical form: for an EC key, `NormalizeToCompressed` and then
`IKeyGenerator.FromPublicKey`, which accepts only a valid compressed point.
[NFR-3](netcrypto-prd.md#nfr-3--input-validation) has the full list.

## Verifying a release

From 3.0.0 on, each GitHub release has a `SHA512SUMS.txt` with a GitHub build attestation. With it you can
check that the package nuget.org serves is the one this repository's release workflow built. You need the .NET 10
SDK and the [GitHub CLI](https://cli.github.com), signed in to any account.

nuget.org adds its signature to the package, so the file's own hash differs from the released one. NuGet's content
hash leaves that signature out. In an empty folder, save this as `content-hash.cs`:

```csharp
#:package NuGet.Packaging@8.0.1
#:package System.Security.Cryptography.Pkcs@10.0.16
using var package = new NuGet.Packaging.PackageArchiveReader(args[0]);
Console.Write(package.GetContentHash(CancellationToken.None));
```

Then run this there in Bash (on Windows, Git Bash), with your version:

```bash
VERSION=3.0.0
curl -fsSO "https://api.nuget.org/v3-flatcontainer/netcrypto/$VERSION/netcrypto.$VERSION.nupkg"
gh release download "v$VERSION" --repo OpaqAI/crypto-dotnet --pattern SHA512SUMS.txt --clobber
HASH=$(dotnet run content-hash.cs "netcrypto.$VERSION.nupkg" | tail -n 1)
gh attestation verify SHA512SUMS.txt --repo OpaqAI/crypto-dotnet --digest-alg sha512 \
  --cert-identity "https://github.com/OpaqAI/crypto-dotnet/.github/workflows/release.yml@refs/tags/v$VERSION" &&
  grep -Fx "# NuGet contentHash of NetCrypto $VERSION: $HASH" SHA512SUMS.txt
```

The package matches only if the last command prints that line. Keep `--cert-identity`: without it, `gh` accepts an
attestation from any workflow on any branch or tag of this repository. To check a `.nupkg` or `.snupkg` from the
GitHub release, give that file to `gh attestation verify` with the same options.

Check a file you downloaded, as above, and not your NuGet packages folder. By then the package has put its own
files there. To build with exactly the file you checked, make its folder the package source for NetCrypto, and
first delete any copy of that version from your packages folder.

What a match means, and what it does not:

- The attestation says that `release.yml`, running at that tag in this repository, built files with these
  SHA-512 digests. It trusts GitHub, which runs the build and vouches for the workflow's identity, and
  Sigstore, which issues the certificate and logs the signature.
- It does not say that the code is free of faults, or that the release was approved: it is made just before
  the publishing job.
- It is **not post-quantum**. SHA-512 covers the files, but the attestation itself is an ECDSA P-256 signature
  over a SHA-256 digest, with ECDSA certificates.
- The steps have had an independent functional review, but no independent attack test: nobody outside the
  project has tried to fool the current version with a package built for that.

2.0.0 and earlier have no attestation. Their `SHA256SUMS.txt` is unsigned, and its package line is the hash
before nuget.org signs the file, so it does not match a download from nuget.org.

## Native code

The NetCrypto package is managed code and ships no native library of its own. Two kinds of native code
still run underneath it: the platform's cryptography behind the .NET base class library, and libsodium,
which NSec.Cryptography uses for Ed25519, X25519 and XChaCha20-Poly1305. NuGet restores libsodium as a
dependency of NSec, so a consumer adds nothing, and the
[platforms NSec supports](https://nsec.rocks/docs/install) are the ones those algorithms run on.

CI builds and tests NetCrypto on linux-x64, linux-arm64, osx-arm64, osx-x64 and win-x64.

### Releasing NetCrypto

Wait for the `build.yml` push run on `main` to succeed for the commit you intend to release, then
tag that commit. GitHub loads `release.yml` from the tagged commit. When that version includes
the admission check, it blocks packing unless the exact tagged commit is on `origin/main`
and has a successful `build.yml` push run on `main`. The metadata check also runs before
packing. These checks catch tagging mistakes only on commits that carry them.

The repository belongs to the `OpaqAI` GitHub organization. `NetCrypto` on nuget.org is owned by
`moisesja` and the `OpaqAI` organization, and `moisesja` runs the publishing process. The GitHub
`v*` tag ruleset names `moisesja` as the sole account allowed to create, update or delete those
tags. The `nuget-release` environment admits `v*` tags and names `moisesja` as its reviewer, who
can approve deployments they start. Administrator bypass is enabled, so any repository admin
(today, the OpaqAI organization admins) can skip that review for a run that reaches the
environment. Admins can also change the ruleset, the environment and the workflows. `main`
currently has no branch protection, and the CI result comes from the `build.yml` at the release
commit. A compromised organization admin credential can therefore still publish.

The NuGet Trusted Publishing policy is what enforces the environment requirement across tagged
commits. Before releasing, confirm the OpaqAI-owned policy matches repository owner `OpaqAI`,
repository `crypto-dotnet`, workflow `release.yml` and environment `nuget-release`, with the exact
package pattern `NetCrypto` for updates to the existing package, and that it is active. Confirm
that no other policy owned by `moisesja` or `OpaqAI` covers `NetCrypto`, that the pre-transfer
policy for `moisesja/crypto-dotnet` is deleted, and that no long-lived API key for the package
remains.
[NuGet Trusted Publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)

Before approving the deployment, verify that the run's head SHA is the intended release commit
on `main` and that `release-metadata` succeeded. By then the `attest` job has published the
attestation, and rejecting the deployment does not remove it. The workflow pushes to NuGet before
creating the GitHub release and attaching its checksums. If the `publish` job fails, retry with
**Re-run failed jobs**. If nuget.org already has the version, the retry goes on only when NuGet's
content hash of it is the one in `SHA512SUMS.txt`. Right after a push nuget.org may not serve the
package yet, and the job stops: wait, then choose **Re-run failed jobs** again. Do not choose
**Re-run all jobs** once the package is on nuget.org. It packs a different file, so `publish` stops
before the GitHub release, and you then need a new version. If a retry finds an existing GitHub
release or draft, verify its tag and assets before completing it manually.
[GitHub deployment environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)

## Architecture notes

- **Single provider, swappable via DI (Posture 1).** `DefaultCryptoProvider` implements
  `ICryptoProvider` for every key type that signs or agrees on a key, and `DefaultKemProvider` implements
  `IKemProvider` for ML-KEM-1024. Consumers with special requirements (e.g. a
  FIPS 140-3-validated module) replace the registration of each one they use — `AddNetCrypto()` uses `TryAdd`,
  so a registration made before it wins. The designated evolution path is a per-`KeyType`
  provider registry behind the unchanged `ICryptoProvider` facade; no registry exists in v1.
- **Random bytes, and where a replacement stops.** `IRandomSource` is for the values a consumer
  draws itself; `AddNetCrypto()` registers `DefaultRandomSource` with `TryAdd`, so one earlier
  registration replaces the source for every library that resolves it. That is the place to
  inject known bytes when a *test* reproduces a published vector, or to plug in a hardware
  generator. Two limits:
  - **Key generation always draws from the platform CSPRNG.** Nothing in NetCrypto except the
    `GetBytes` helper takes an `IRandomSource`, so a replaced registration never reaches
    `DefaultKeyGenerator` or ECDSA signing nonces. For a specific key use
    `IKeyGenerator.FromPrivateKey`; for a key generated by hardware, generate it inside an
    `ICapableKeyStore`.
  - **NetCrypto cannot check what a replacement returns.** Nothing distinguishes a good
    generator's output from a counter's. `GetBytes` guarantees the shape of what you get back —
    exactly the length you asked for, with zeros (not leftover memory) wherever the source wrote
    nothing — and never its quality. NetCrypto ships no deterministic source. A source that
    repeats itself repeats every salt and nonce drawn from it; keep one out of production
    registrations.
  - **A source is trusted code.** It sees the buffer it fills only as a span, which memory-safe
    code cannot keep. A source that uses unverifiable facilities (for example `unsafe` code,
    platform invoke, runtime code generation, or the unsafe helper APIs such as `Unsafe`,
    `MemoryMarshal`, `Marshal` and `GCHandle`) can reach that buffer later and any other memory in
    the process; nothing in a managed library defends against that, and none of the guarantees
    above survive it.
  - **Write a replacement as a class.** A struct is copied each time it is converted to the
    interface, so its state does not advance between `GetBytes` calls.
- **Backend isolation.** No type from NSec, NBitcoin or BouncyCastle appears in
  any public signature (enforced by `Microsoft.CodeAnalysis.PublicApiAnalyzers` with a
  committed `PublicAPI.Shipped.txt`, plus a reflection test). Sanctioned exceptions:
  `NetCid` types and `Microsoft.IdentityModel.Tokens.JsonWebKey`.
- **EC point validation.** `EcPointValidator.EnsureOnCurve(KeyType, x, y)` is the public
  on-curve validation entry point — the invalid-curve-attack defense (RFC 7518 §6.2.2). Point
  *decompression* (`DecompressEcPoint` / `DecompressSecp256k1Point`) is an internal implementation
  detail and is **not** part of the public surface; validating a key never requires it.
- **Key-type dispatch.** Where NetCrypto picks an algorithm, a key length or a point check from a
  `KeyType`, a value outside the enum is refused rather than answered for as if it were a known key
  type. So `IsValidEcPoint((KeyType)99, key)` throws `ArgumentException` instead of returning `true`
  or `false`, and a member added to the enum later is refused until each method handles it. There is no
  `Unspecified = 0` member. Store a key type by name: 3.0.0 removed members of the enum, so the number 5
  means P-521 now, and 6 and 7, which used to be key types, are refused as outside the enum.
- **Boundaries.** EVM `v`-encoding/RLP/transactions, JOSE/JWE/SD-JWT envelopes,
  Data Integrity proofs, ECDH-ES/1PU assembly, and concrete HSM/KMS stores are
  deliberately out of scope — they belong to the consumer layers. `ICapableKeyStore` gives a
  store the *self-description* that makes routing possible; it does not add the routing, and no
  router, profile, or policy machinery ships here.
- **Post-quantum key memory.** NetCrypto clears its own copies of an ML-KEM or ML-DSA seed. BouncyCastle makes
  others, among them an expanded private key every time a private key is generated, imported or used, and offers
  no way to clear them. They stay in memory until the garbage collector reuses it (PRD FR-24 rule 8).
- **Security posture.** None of the wrapped backends is independently audited or
  FIPS-validated; this is documented openly rather than implied otherwise.

## Building from source

```bash
dotnet build NetCrypto.sln
dotnet test NetCrypto.sln
```

CI also checks that every GitHub Action is pinned to a commit, and tests the scripts in `.github`. To run
both, use Python 3.12 to 3.15 and the commands that CI runs:

```bash
python3 -I -m venv --clear .venv-ci
.venv-ci/bin/python -I -m pip install --require-hashes --only-binary :all: -r .github/requirements.txt
.venv-ci/bin/python -I .github/check-pinned-actions.py
.venv-ci/bin/python -I -m unittest discover -s .github -p 'test_check_*.py'
```

On Windows, the first three commands work in PowerShell with `python` for `python3` and
`.venv-ci\Scripts\python` for `.venv-ci/bin/python`. Run the tests on Linux or macOS: some of them replace
`gh` with a script that Windows does not start.

## License

NetCrypto is open source under the [Apache License 2.0](LICENSE) and is sponsored by
[OpaqAI](https://github.com/OpaqAI).
