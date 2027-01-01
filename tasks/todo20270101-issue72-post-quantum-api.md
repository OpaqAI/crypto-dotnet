# Issue #72: public API, encodings and size bounds for ML-KEM-1024 and ML-DSA-87

Branch `feat/post-quantum-api-issue-72`, from `main` at `2ee3267`. Milestone 3.0.0.
Phase 1 was this design. Section 10 was decided on 1 January 2027, and phase 2 builds pull request 1 (section 8):
the groundwork and ML-KEM-1024. ML-DSA-87 is pull request 2, for #70.

Builds on #71 (internal backend, PRD FR-24). Used by #70. Out of scope: hybrids (#152), an ML-KEM JWK
(#153), the algorithm policy (#73), other parameter sets.

## 1. What changed since the issue was written

| The issue says | Now |
|---|---|
| Private keys are 3168 and 4896 bytes, so the 66-byte stack copy is too small | Private keys are seeds: 64 and 32 bytes. Both fit in 66. No heap buffer is needed. |
| `KeyType.P521 = 7` is the precedent for appending a member | 3.0.0 moved P-521 to 5 and retired 6 and 7. New members start at 8 (section 3.1). |
| An ML-DSA-87 multibase key is 3544 characters, a `did:key` 3552 | Those are base58 lengths. did:key v0.9 requires base64url: 3460 and 3468. |
| `PrivateKeyLength` returns 32 for a type it does not list; `BuildCapabilities` lists every enum member | Both fixed in #78. |
| Everything can be additive | The new `ICapableKeyStore` member is not, unless it gets a default body (section 3.3). |

The milestone plan says the new members take 6 and 7, and that a stored 7 would read as ML-DSA-87. This
design does not do that.

## 2. Sizes

| | Public key | Private key (seed) | Ciphertext / signature | Shared secret |
|---|---|---|---|---|
| ML-KEM-1024 | 1568 | 64 (`d ‖ z`) | 1568 | 32 |
| ML-DSA-87 | 2592 | 32 (ξ) | 4627 | none |

Sources: FIPS 203 Table 3 (§8) and §7.1 (the seed may be stored and expanded again); FIPS 204 Table 2 (§4)
and §3.6.3. The expanded private keys (3168 and 4896 bytes) are never accepted or returned.

| Text form | ML-KEM-1024 | ML-DSA-87 |
|---|---|---|
| Multicodec | `mlkem-1024-pub` `0x120d` | `mldsa-87-pub` `0x1212` |
| `MultibasePublicKey` | `z…`, 2145 characters | `u…`, 3460 characters |
| As a `did:key` | not defined by did:key v0.9 | 3468 characters; key id `did:key:u…#vm` is 3471 |
| JWK | none (#153) | `kty: AKP`, `pub` 3456 characters, `priv` 43 characters |

The character counts were measured with NetCid 1.8.0 and `Microsoft.IdentityModel.Tokens` 8.19.1.

## 3. Design

### 3.1 `KeyType` numbers: 8 and 9

`MlKem1024 = 8`, `MlDsa87 = 9`, written explicitly. In 2.0.0, 5 was `Bls12381G1`, 6 was `Bls12381G2` and 7
was `P521` (read from the `v2.0.0` tag). The changelog and PRD FR-1 tell callers that 6 and 7 are refused,
and `RemovedPairingSchemesTests` pins it. Reusing them would turn that refusal into silent acceptance: a stored
2.0.0 generate request for P-521 (7) would create an ML-DSA-87 key. A comment retires 6 and 7, as the comment
on `KeyStoreOperation` does for 4, 6 and 7.

Rejected: 6 and 7, for the reason above.

### 3.2 `IKemProvider`

A new interface with two methods, a default implementation, and a result class. Registered by
`AddNetCrypto()` with `TryAddSingleton`, so an earlier consumer registration wins (FR-9).

- **Parameters** follow `ICryptoProvider`: key type, key, input. The key type is checked first.
- **Result.** `KemEncapsulation` is a sealed class. The ciphertext is a property and the secret is a method.
  - A tuple or `out` parameters would let a caller swap two `byte[]` values without a compile error, and the swap sends
    the secret to the peer.
  - With two properties, the natural "send the result" code, `JsonSerializer.Serialize(encapsulation)`, writes the
    secret next to the ciphertext, and so does a logger that expands objects. This was run: two public properties leak
    the secret. Serializers and loggers do not call methods. `[JsonIgnore]` was rejected because it covers only
    System.Text.Json, and together with `required` it makes the serializer throw.
  - Its constructor takes the two arrays in order. Only provider authors call it. If they swap them, the first
    `Decapsulate` refuses the 32-byte ciphertext.
- **Who owns the secret.** The caller. `GetSharedSecret()` returns the same array on every call, so clearing it clears
  the only copy the object holds. `Decapsulate` returns a new array that the caller clears.
- **Not `IDisposable`.** `using var e = …; return new Cipher(e.GetSharedSecret());` would leave the cipher with an
  all-zero key and no error. An explicit clear does not hide that.
- **A public key passed as the ciphertext** is not detected: both are 1568 bytes. The parameter docs say so.
- **No way to supply randomness.** FIPS 203 §6 says the internal interfaces should not be available to
  applications except for testing. Whoever knows the message `m` knows the secret. FR-23 rule 1 applies.
- **A wrong ciphertext.** `Decapsulate` returns 32 bytes for every 1568-byte ciphertext. If the ciphertext was
  changed or made for another key, the bytes are unrelated to the sender's secret, and nothing says so. FIPS 203
  §6.3 forbids returning the reject flag "in any form". The docs say what the caller sees instead: the next
  authenticated step fails (an AEAD tag, or a key-confirmation MAC, SP 800-227 §4.4).

| Input | Result |
|---|---|
| A key type other than `MlKem1024` | `ArgumentException(keyType)` |
| `Encapsulate`: public key not 1568 bytes, or failing the FIPS 203 §7.2 modulus check | `ArgumentException(publicKey)` |
| `Decapsulate`: private key not 64 bytes | `ArgumentException(privateKey)` |
| `Decapsulate`: ciphertext not 1568 bytes (§7.3) | `ArgumentException(ciphertext)` |
| The platform generator or the backend fails | `CryptographicException` |

Rejected: two more members on `ICryptoProvider`. It would break every provider, and a provider for
signatures often has no KEM. Also rejected: reusing `DeriveSharedSecret`, which has no place for a ciphertext.

### 3.3 Key store: `Decapsulate`

- `KeyStoreOperation.Decapsulate = 8`, `KeyDecapsulateRequest`, `ICapableKeyStore.DecapsulateAsync`,
  `KeyStoreAlgorithms.MlKem1024` (`ml-kem-1024`).
- There is no store operation for encapsulation: it uses only a public key.
- **Bound.** The reference store advertises `MaxInputBytes` 1568 and refuses any other length, shorter ones
  included, with `ArgumentException(request)`. `KeyStoreCapability` gets no new rule beyond requiring an algorithm id:
  it does not check the bound of a `Sign` or `KeyAgreement` id either, and a store may define its own id.
- **Order of checks** is `DeriveSharedSecretAsync`'s: null, alias, instance id, store disposed, algorithm,
  capability, length, cancellation, copy, lock, key lookup, key type matches the algorithm, work.
- **Faults.** The only fault in the ciphertext is its length, and the store checks that before the key is read. So
  when the reference store's own call into the ML-KEM code fails, the error is `KeyStoreError.Unavailable`, never an
  argument fault. This is #110's split, and simpler, because no ciphertext of the right length can be refused. A missing
  or stale key, a key of another type, cancellation and disposal keep the answers they have in `DeriveSharedSecretAsync`.
  So do `AccessDenied` and `Throttled` in a store with a remote backend (FR-7b rule 10; corrected after the first
  external review).
- **What a store can check.** Only that the secret is 32 bytes. There is no verifier: with implicit rejection, a
  wrong secret from a broken backend looks like a right one. NFR-6.2 cannot be met for this operation, as for key
  agreement, and the contract says so. A store must not report that a ciphertext "did not match".
- **The reference store uses the library's own ML-KEM code**, not an injected `IKemProvider`, as it does for
  `SignDigest`. Its constructors do not change, and there is no foreign result to distrust. An internal test hook,
  like `RecoverableSignOverride`, lets a test make the decapsulation fail. A replaced
  `IKemProvider` registration therefore does not reach `CapableInMemoryKeyStore`; the docs say so. It is the
  store for tests and development, and an application with its own KEM module writes a store over it.
- **Stores that predate the member.** With no default body (the recommendation), they do not compile against
  3.0.0 until they add the method. 3.0.0 already makes every implementer edit: it removed members and request
  types. With a default body that refuses, a decorator that forwards its inner store's capabilities but not
  the new member would advertise `Decapsulate` and then refuse it, which breaks the discovery rule
  (FR-7b rule 1) at run time instead of at compile time. The wallet platform has stores that merge or forward
  capabilities (`RoutedCustodyKeyStore`, `HybridCustodyKeyStore`). PRD FR-7b says of today's members "None has a
  default implementation".
- A store without the operation advertises nothing for it and throws `KeyStoreError.Unsupported`.

### 3.4 ML-DSA-87 signing

- **Through the existing methods.** `ICryptoProvider.Sign` and `Verify`, `ISigner`, `KeyPairSigner`,
  `KeySignRequest` with `KeyStoreAlgorithms.MlDsa87` (`ml-dsa-87`), `CreateSignerAsync` and `KeyInstanceSigner`.
  `EcdsaSignatureFormat` is ignored, as for Ed25519.
- **Pure ML-DSA, empty context, hedged.** There are no options.
  - Context: RFC 9964 §5 requires the empty string for JOSE and COSE, and nothing in the stack uses another one.
    A context can be added later as a new type without breaking anything.
  - Hedged is the FIPS 204 §3.4 default. The same section says that implementing only the hedged variant is enough
    for interoperability, and that the deterministic one should not be used where side channels are a concern. So two
    signatures of the same message differ.
  - HashML-DSA is left out. RFC 9964 §7.2 does not support it, and its signatures do not verify as ML-DSA.
- **Verify** returns `false` for a signature that is not 4627 bytes and throws `ArgumentException(publicKey)` for a
  key that is not 2592, as Ed25519 does here. FIPS 204 §3.6.2 says to return `false` for both. Throwing for the key is a
  deliberate difference: it never reports a signature as valid, and FR-26 records it.
- **A backend failure** is `CryptographicException` from `Sign` and from `Verify`. `Verify` must not turn it into
  `false`: that would report a broken backend as a forged signature. The ECDSA path does return `false` for a
  `CryptographicException`, so the docs on `ICryptoProvider` have to state the ML-DSA rule.
- **Store bound:** the existing 1 MiB. The signature length is exactly 4627 in the algorithm table.

Rejected: `MlDsaSignatureOptions` now (issue item 7). It would add overloads to `ICryptoProvider`, `ISigner` and
the store request for values nobody passes, and a context that is set on one side only looks like a bad signature.

### 3.5 Lengths, buffers and bounds

- `PrivateKeyLength`, `IsValidKeyLength` and every other switch get explicit arms. No default arm answers (#78).
- `KeyPair.WithProviderKey` keeps its stack buffer. Its size becomes a named constant, 66, and a test requires it to
  equal the largest `PrivateKeyLength` of any member, so a larger key cannot be added without changing it.
- `TransferableKeyMaterial` needs no code: it reads the two length tables.
- The 256-byte agreement bound stays. `Decapsulate` has its own.
- Seeds have common lengths. A 32-byte value fits Ed25519, X25519, P-256, secp256k1 and ML-DSA-87, and a 64-byte
  Ed25519 "expanded" key fits ML-KEM-1024. Length cannot tell them apart. An import with the wrong type is refused
  only where a public key comes with it, as in a store import.
- **Aliases stay at 512 bytes** and are short handles. See section 10.

### 3.6 Public-key validity

`IsValidEcPoint` and `FromPublicKey` run the FIPS 203 modulus check for ML-KEM-1024. For ML-DSA-87 they check the
length, and every 2592-byte string decodes (FIPS 204 Algorithm 23). `NormalizeToCompressed` returns the array it was
given, and `ToUncompressed` names `keyType`, as for Ed25519. The name `IsValidEcPoint` does not fit these types, but
callers use it as "is this a usable key of this type", and net-did does so for every type it reads. A `null` key throws
`ArgumentNullException`, as for Ed25519.

The other dispatchers:

| Member | Answer for the new types |
|---|---|
| `EcPointValidator.EnsureOnCurve` | A documented no-op, as for Ed25519: it takes coordinates, not a key. Its docs point to `FromPublicKey`. |
| `KeyStoreCapability` | `Decapsulate` requires an algorithm id |
| The store's bound per operation | `Decapsulate` is 1568 |
| `RawKeyGuard.UnsupportedOperation` | Its own message for a KEM key asked to sign, and for another key asked to decapsulate |
| `KeyInstanceSigner` | Checks the ML-DSA-87 key length, and refuses an ML-KEM-1024 key |

### 3.7 Multikey

One internal helper replaces the same line in `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` and
`KeyInstanceSigner`. It picks base64url for ML-DSA-87 and base58btc for the rest, and encodes the bytes as held.

- ML-DSA-87: did:key v0.9 requires the `u` header for `0x1212`, and NetCid refuses the `z` form.
- ML-KEM-1024: `z`. The W3C has not chosen a form (w3c/cid#179), so the docs say that this string may change in a
  later version, and that code should store and compare `PublicKey`. did:key v0.9 does not list ML-KEM, so the
  docs also say not to publish it as a `did:key`.
- Encoding 1570 bytes as base58 took about 5 ms per call here; base64url took 2 µs. `MultibasePublicKey` computes
  the string on every read, and `KeyPair` does so under its lock. The helper runs outside the lock on a copy, and the
  docs say to keep the string rather than read the property in a loop.

Places that assume `z` and change: the XML docs of the four properties and of `ISigner.MultibasePublicKey`;
README lines 40 and 328; the comments in the Keys and Signers samples; concept lines 78 and 210; PRD FR-1 and NFR-3;
`DefaultKeyGeneratorTests` line 125, `MultikeyRoundTripTests` and `NistPublicKeyNormalizationTests`.

### 3.8 JWK

- **ML-DSA-87** (RFC 9964 §3 to §5): `kty` `AKP`, `alg` `ML-DSA-87`, `pub`, and for a private JWK `priv`, the
  32-byte seed. `Crv`, `X`, `Y` and `D` stay null.
- `ExtractPublicKey` requires that exact `alg` and a `pub` of 2592 bytes. Every refusal is `ArgumentException(jwk)`
  and repeats nothing from the JWK. It reads `alg` and `pub` once each.
- **Mismatched halves.** `ToPrivateJwk` derives the public key from the seed and refuses a pair whose public half
  differs, with `ArgumentException(publicKey)`: RFC 9964 §7.4 says mismatched parameters can lead to private-key
  compromise. The other key types write what the pair holds, and that does not change here. On the way in there is no
  private-JWK import for any type: a caller decodes `priv` and uses `FromPrivateKey`, which derives the public half, or
  a store import, which compares both halves.
- `ExtractPublicKey` ignores `priv`, as it ignores `d` today, and the docs say the result is only the JWK's claim.
- **ML-KEM-1024:** `ToPublicJwk` and `ToPrivateJwk` throw `ArgumentException(keyType)`. An `AKP` JWK with any other
  `alg` is refused like any unsupported one.

### 3.9 Generation

`DefaultKeyGenerator` draws the seed (64 or 32 bytes, one call) from its fixed `DefaultRandomSource` and derives the
public key through #71's classes. FR-23 rule 1 changes from "one managed draw" to three.

## 4. Public API

```csharp
public enum KeyType
{
    // Ed25519 … P521 = 0 … 5, unchanged.

    /// <summary>ML-KEM-1024 key-encapsulation key (FIPS 203). The private key is the 64-byte seed d ‖ z.</summary>
    // 6 and 7 meant other key types before 3.0.0 (#151). Do not reuse them.
    MlKem1024 = 8,

    /// <summary>ML-DSA-87 signing key (FIPS 204). The private key is the 32-byte seed ξ.</summary>
    MlDsa87 = 9,
}

/// <summary>
/// Key encapsulation: the sender uses the recipient's public key to make a shared secret and a ciphertext, and the
/// recipient recovers the same secret from the ciphertext.
/// </summary>
public interface IKemProvider
{
    /// <summary>Makes a fresh shared secret and its ciphertext for the holder of a public key.</summary>
    /// <remarks>Send the ciphertext. Keep the shared secret, and clear it after use. This does not prove whose key
    /// <paramref name="publicKey"/> is: check that first.</remarks>
    /// <exception cref="ArgumentException">keyType is not a KEM key type, or publicKey is not a valid
    /// encapsulation key for it. Names the parameter.</exception>
    /// <exception cref="CryptographicException">The random generator or the backend failed.</exception>
    KemEncapsulation Encapsulate(KeyType keyType, ReadOnlySpan<byte> publicKey);

    /// <summary>Recovers the shared secret from a ciphertext. The caller owns the array and clears it.</summary>
    /// <remarks><b>A wrong ciphertext is not an error.</b> A ciphertext that was changed, or made for another key,
    /// gives a different secret of the same length. Use the secret in an authenticated step, such as an AEAD or a
    /// key-confirmation MAC, before you trust the peer.</remarks>
    /// <exception cref="ArgumentException">keyType is not a KEM key type, or privateKey or ciphertext has the wrong
    /// length for it. Names the parameter.</exception>
    /// <exception cref="CryptographicException">The backend failed.</exception>
    byte[] Decapsulate(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext);
}

/// <summary>The default <see cref="IKemProvider"/>: ML-KEM-1024 (FIPS 203).</summary>
public sealed class DefaultKemProvider : IKemProvider { /* the two methods */ }

/// <summary>What <see cref="IKemProvider.Encapsulate"/> returns: a ciphertext to send and a secret to keep.</summary>
public sealed class KemEncapsulation
{
    /// <summary>Holds the two arrays, without copying them. For provider authors.</summary>
    /// <exception cref="ArgumentNullException">Either array is null.</exception>
    public KemEncapsulation(byte[] ciphertext, byte[] sharedSecret);

    /// <summary>The ciphertext to send to the recipient. Public.</summary>
    public byte[] Ciphertext { get; }

    /// <summary>The shared secret. Never send it. Returns the same array on every call: clear it with
    /// CryptographicOperations.ZeroMemory when you have used it. A method, so that serializing this object
    /// does not write the secret.</summary>
    public byte[] GetSharedSecret();
}

public enum KeyStoreOperation
{
    /// <summary>Recover the shared secret from a KEM ciphertext with a stored key.</summary>
    Decapsulate = 8,
}

public static class KeyStoreAlgorithms
{
    /// <summary>ML-DSA-87 (FIPS 204), pure, empty context: 4627-byte signature. Two signatures of the same data
    /// differ.</summary>
    public static KeyStoreAlgorithmId MlDsa87 { get; } = new("ml-dsa-87");

    /// <summary>ML-KEM-1024 (FIPS 203) decapsulation: 1568-byte ciphertext, 32-byte shared secret.</summary>
    public static KeyStoreAlgorithmId MlKem1024 { get; } = new("ml-kem-1024");
}

/// <summary>A request to recover the shared secret from a KEM ciphertext with a stored key.</summary>
/// <param name="Ciphertext">The ciphertext, exactly the length the algorithm fixes: 1568 bytes for ML-KEM-1024. A
/// public key has the same length and is not detected.</param>
public sealed record KeyDecapsulateRequest(
    string Alias, KeyInstanceId InstanceId, KeyStoreAlgorithmId Algorithm, ReadOnlyMemory<byte> Ciphertext);

public interface ICapableKeyStore
{
    /// <summary>Recovers the shared secret from a KEM ciphertext with a stored key. The caller owns the array and
    /// clears it.</summary>
    /// <remarks>A wrong ciphertext is not an error, as for <see cref="IKemProvider.Decapsulate"/>. A store cannot
    /// tell, and must not report that a ciphertext did not match. It checks the ciphertext's length before it uses the
    /// key. Every other failure keeps the meaning it has for the other operations.</remarks>
    /// <exception cref="ArgumentNullException">request is null.</exception>
    /// <exception cref="ArgumentException">The alias, instance id or algorithm id is invalid, or the ciphertext does not
    /// have the length the algorithm fixes.</exception>
    /// <exception cref="KeyNotFoundException">The alias holds no key in this namespace, or holds a different
    /// instance.</exception>
    /// <exception cref="KeyStoreException">The algorithm is not advertised or does not match the key (Unsupported), or
    /// the backend refused the caller or failed.</exception>
    Task<byte[]> DecapsulateAsync(KeyDecapsulateRequest request, CancellationToken ct = default);
}
```

`CapableInMemoryKeyStore` implements the new member. No other public signature changes. The docs of
`ICryptoProvider.Sign` and `Verify` gain the ML-DSA-87 rules in section 3.4.

## 5. Draft requirements

The draft as designed. `netcrypto-prd.md` is what counts: FR-25 is there in full, and FR-26 as a summary that lands with
#70, which takes its criteria from here.

### FR-25 — ML-KEM-1024 key encapsulation

`KeyType.MlKem1024 = 8`; `IKemProvider`, `DefaultKemProvider` and `KemEncapsulation`; `KeyStoreOperation.Decapsulate
= 8`, `KeyDecapsulateRequest`, `ICapableKeyStore.DecapsulateAsync` and the id `ml-kem-1024`. FIPS 203 over the FR-24
backend. Private keys are 64-byte seeds.

- [ ] Generate, `FromPrivateKey` and `FromPublicKey` give a 1568-byte public key and a 64-byte private key.
- [ ] `Encapsulate` returns a 1568-byte ciphertext and a 32-byte secret, and `Decapsulate` recovers that secret. Two
  calls with one key give different ciphertexts and secrets.
- [ ] Private keys of 0, 32, 63, 65 and 3168 bytes, and ciphertexts of 0, 1567, 1569 and 1088 bytes, are
  `ArgumentException` naming `privateKey` or `ciphertext`.
- [ ] A public key of 1567 or 1569 bytes, or with any coefficient of 3329 or more, is `ArgumentException(publicKey)`
  from `Encapsulate` and `FromPublicKey`, and `false` from `IsValidEcPoint`.
- [ ] A ciphertext with one bit changed gives a 32-byte secret that differs from the sender's, with no exception,
  and the same one each time. The store behaves the same.
- [ ] `DecapsulateAsync`: the advertised bound is 1568; 1567 and 1569 bytes are `ArgumentException(request)` before the
  key is read; an unadvertised id, or a key of another type, is `Unsupported`; a missing or stale key is
  `KeyNotFoundException`; a backend failure is `Unavailable`.
- [ ] A `Decapsulate` capability without an algorithm id is refused, by constructor and by `with`.
- [ ] `JsonSerializer.Serialize` of a `KemEncapsulation` contains the ciphertext and not the secret.
- [ ] `MultibasePublicKey` is 2145 characters starting with `z`, and `Multikey.TryDecode` reads it.
- [ ] Every JWK conversion refuses the type, naming `keyType`.

### FR-26 — ML-DSA-87 signatures

`KeyType.MlDsa87 = 9` and the id `ml-dsa-87`, through the existing signing API. FIPS 204, pure, empty context, hedged.
Private keys are 32-byte seeds.

- [ ] Generate, `FromPrivateKey` and `FromPublicKey` give a 2592-byte public key and a 32-byte private key.
- [ ] Signatures are 4627 bytes and verify through `DefaultCryptoProvider`, `KeyPairSigner`, the store and
  `KeyInstanceSigner`, with both `EcdsaSignatureFormat` values. Two signatures of one message differ.
- [ ] `Verify` returns `false` for a signature of 0, 4626 or 4628 bytes, a changed signature, message or key, and a
  signature made with a non-empty context. It throws `ArgumentException(publicKey)` for a key of 2591 or 2593 bytes
  (FIPS 204 §3.6.2 would return `false`), and `CryptographicException`, never `false`, when the backend fails.
- [ ] Private keys of 0, 31, 33, 64 and 4896 bytes are `ArgumentException(privateKey)`.
- [ ] A store result of 4626 or 4628 bytes, or one that does not verify, is refused (NFR-6).
- [ ] `MultibasePublicKey` is 3460 characters starting with `u`. `Multikey.TryDecode` reads it and refuses the same key
  as `z…`.
- [ ] The JWK is `AKP` with `alg` and `pub`; the private JWK adds a 43-character `priv`. RFC 9964's ML-DSA-87 example
  (appendix A, all-zero seed) gives the published `pub`, and its JWS signature verifies.
- [ ] `ToPrivateJwk` refuses a pair whose halves do not match, naming `publicKey`.
- [ ] `ExtractPublicKey` refuses an `AKP` JWK with `alg` null, `ML-DSA-65`, `ML-KEM-1024` or `ml-dsa-87`, with `pub`
  missing, malformed, or 2591 or 2593 bytes. Each names `jwk`.

### Existing requirements to amend

| Where | Change |
|---|---|
| FR-1 | Eight key types (also in its criteria), values 8 and 9, 6 and 7 retired for good; `MultibasePublicKey` is `z` or `u`; NetCid 1.8.0 |
| FR-3, FR-6, FR-8, FR-9 | ML-DSA arms; generation and import; `AKP`; the `IKemProvider` registration |
| FR-7b | The operation, the two ids, the "six key types" list, the finite-bounds and cancellation rules; rule 11 says a decapsulated secret is checked for length only |
| FR-18 | Which copies the library clears, and what stays in BouncyCastle's memory (#71 documents it) |
| FR-23 rule 1 | Three managed draws, two of them new seeds |
| NFR-3, NFR-6.3 | One string per key, in the base its type requires; the lengths 64 and 32; 66 tied to the length table |

## 6. Tests

- **Every dispatcher, every member:** two rows in `KeyTypeDispatchTests`, with new columns for "no JWK" and for the
  private JWK member (`d` or `priv`). Add 6 and 7 to its values outside the enum.
- **Vectors through the public API.** NIST's ML-KEM-1024 decapsulation and ML-DSA-87 signing files publish the expanded
  private key, not the seed, and 14 of the 15 NIST verification cases use a context. So most NIST files can run only on
  #71's internal classes. Through the public API: NIST key generation (seeds are published), RFC 9964's example, and
  Wycheproof at `cb2308fa39a7451e03405ef4796d62dc9924d82d` (Apache-2.0). Its `mlkem_1024_test.json` has 162 valid cases
  with seed, ciphertext and secret, and 40 with a seed or ciphertext of the wrong length. Its `mldsa_87_verify_test.json`
  has 234 cases without a context (69 valid, 165 invalid); 4 of the invalid ones have a 2591- or 2593-byte key, where the
  expected answer here is `ArgumentException(publicKey)`.
- **Boundary sizes** in FR-25 and FR-26, and one byte each side in `TransferableKeyMaterial`, the provider-key copy and
  the store.
- **Buffer size:** 66 equals the largest `PrivateKeyLength`.
- **Multikey:** for every member, the four properties equal `NetCid.Multikey.Encode` for the same key.
- **Registration:** `AddNetCrypto()` before and after a consumer's `IKemProvider`.
- **Store:** order of checks, cancellation, disposal, wrong instance, a stale instance, and a failing backend.
  `CapabilityHonestyTests` exercises `Decapsulate`. The advertised set grows from 25 entries to 28 in the first pull request and 31 in the second.
- **Secrets cleared:** the store's ciphertext copy needs none; the private JWK's byte copy and both seed draws do.
- **External store project:** `WrappingExternalKeyStore` implements the member, without access to internals.
- **Messages** carry no input bytes and no JWK text.
- **Existing tests that change:** `KeyModelParityTests` expects 6 key types. `JwkConverterMessageTests` converts every key
  type to a JWK, and expects `OKP, EC` in the message that will also name `AKP`.
- **Existing docs that become false:** "32 for the other supported types" in `KeyPairSigner` and
  `CapableInMemoryKeyStore` (ML-KEM-1024 is 64), and "the other key types ignore format" lists on `ICryptoProvider`.
- **Each new test fails** with the code it guards undone.
- **Samples:** an ML-KEM exchange with an AEAD, ML-DSA signing, and the store operation (`ApiCoverageCheck` requires it).

## 7. Existing consumers

Breaking in 3.0.0:

1. Every `ICapableKeyStore` implementation must add `DecapsulateAsync` (decided, section 10).
2. `KeyTypeExtensions.FromMulticodec` and `JwkConverter.ExtractPublicKey` return new key types for input they used to
   refuse. Code that relied on the refusal as an allow-list now has to check the type.
3. `MultibasePublicKey` can start with `u`.
4. A `switch` over `KeyType` or `KeyStoreOperation` with a default arm now reaches that arm. Loops over the enum see
   two more members, one of which can neither sign nor agree.
5. The reference store advertises six more capabilities, so its `Revision` changes.

`ICryptoProvider` and `IKeyGenerator` get no new members. An older implementation should refuse the new key types;
`CapableInMemoryKeyStore` reports that as `Unavailable`, as for any generator or provider that fails.

Found by reading the sibling repositories. All of them pin NetCrypto 2.0.0 or older, so nothing changes until they upgrade:

- **net-did** needs changes before it can upgrade:
  - did:key resolution (`DidKeyMethod`), did:peer (`Numalgo0Handler`, `Numalgo2Handler`) and
    `DefaultVerificationMethodResolver` have no list of allowed types. They accept what `FromMulticodec` and
    `IsValidEcPoint` accept. They would take an ML-KEM key, which did:key would list under all four signing
    relationships, and ML-DSA-87 in the forbidden `z` form. They refuse the correct `u` form.
  - `DidDocumentSerializer.WriteJwk` writes a fixed list of members without `pub`, so an ML-DSA-87 JWK would be
    published without its key and without an error. It never writes `priv`.
  - `BuildMultibasePublicKey` always writes `z`.
- **opaqai-wallet-platform**: six production stores must add the member (`EnvelopeKeyStore`,
  `EnvelopeKeyAgreementStore`, `RoutedCustodyKeyStore`, `HybridCustodyKeyStore`, `LocalCustodyProvider`,
  `VaultCustodyProvider`), with a sample base class and eleven test doubles. `NetCryptoCapableSurfaceGate` pins the
  2.0.0 surface.
- **dataproofs-dotnet**: `KeyTypeMapper` and `JwsSigner` throw for unknown types. Two test stores.
- **didcomm-dotnet**: uses the key id as the alias by default, and already documents the 512-byte limit and the
  `kidToAlias` mapping. One test store.
- **zcap-dotnet**: `MultibaseCodec` refuses `u`.

## 8. Pull requests for #72 and #70

`KeyTypeDispatchTests` already refuses a `KeyType` member that cannot be generated, imported, stored and encoded. So
"types in #72, operations in #70" would leave key types on `main` that nothing can use. Split by algorithm instead:

1. **#72: groundwork and ML-KEM-1024, end to end.** NetCid 1.8.0; the Multikey helper; the buffer constant; FR-25 and
   FR-26 in the PRD (FR-26 marked as landing with #70); then the key type, provider, store operation, encoding, samples.
2. **#70: ML-DSA-87, end to end**, based on the first. The key type, signing arms, store id, `AKP`, `u`, samples, the
   README conformance table with an approval column, and public vectors for both algorithms on all five RIDs.

ML-KEM goes first because recorded traffic is already exposed (#70). #72 stays open until the second pull request
merges, because two of its boxes need ML-DSA-87 sizes. Both wait for #71 to merge, and the second needs #155 (PR #160),
which changes `KeyPairSigner` and the store's `SignAsync`.

Rejected: a third pull request for the groundwork alone. It is about four small edits and is easier to judge next to the
type that needs it. It goes in its own commits.

## 9. Order of work (phase 2)

1. [x] Merge #71's branch forward once its seam is pushed (`896dd15`).
2. [x] NetCid 1.8.0. 1.7.0 and 1.8.0 change nothing in `Multibase`, `Multicodec` or `Multikey` that the six existing types
   use; run the full suite on the upgrade alone.
3. [x] Multikey helper and buffer constant, with no change in behavior.
4. [x] `MlKem1024`: failing dispatch row first, then lengths, multicodec, generator, validity, JWK refusal.
5. [x] `IKemProvider`, its default and the registration.
6. [x] Store operation, capability rules, external-store test project.
7. [x] Vectors, boundary tests, samples, docs, PRD, changelog.
8. [x] `input-validation-sweep`, then `adversarial-pass` by an independent agent.
9. [x] Pull request 1, ML-KEM-1024.
10. [ ] The same steps for `MlDsa87` in pull request 2 (#70).

## 10. Choices, decided 1 January 2027

1. **Every store must implement `DecapsulateAsync`.** Decided by the owner. There is no default body.
2. **No ML-DSA context for now.** A default: the owner was told it would go ahead unless they objected, and they did not.
   It is not an explicit approval.
3. **The reference store keeps its 512-byte alias limit.** A default, told to the owner in the same way. An ML-DSA-87 key
   id (3471 characters) does not fit, but the limit is the reference store's own, the alias is a storage name, and
   didcomm-dotnet already offers a map from ids to aliases. Raising it to 4096 would put 3.5 KB names in every request,
   log line and error.

## 11. Needed from #71: all three are there

Checked in `src/NetCrypto/MlKem1024.cs` at `896dd15`, merged forward.

1. The modulus check can be called without encapsulating: `MlKem1024.IsValidPublicKey`.
2. Keys are named `privateKey` and `publicKey`, so the exceptions name what the public caller passed. The store also
   recognizes a bad imported key by the name `privateKey`.
3. A secret that comes with a refused result is cleared.

## 12. Not confirmed

- The timing behavior and validation status of the backend: #71's review.
- Which form the W3C will choose for an ML-KEM Multikey.
- That #71's seam stays as merged: its pull request (#161) is still in review.
- Whether any consumer outside the sibling repositories stores key types by number.

## Review

**Design review, 1 January 2027.** An independent agent checked the draft at `741a8d1` against the code, the standards and
the sibling repositories. It reported eleven findings. Each was checked against the source, and all were accepted:

- The result type leaked the secret when serialized, and the `DecapsulateAsync` contract called every later failure
  `Unavailable`. Both are fixed above.
- Added: the ML-DSA backend-failure rule, the store's test hook, the needs in section 11, the dispatcher table in 3.6, the
  tests and docs that change, and the missing consumers.
- The draft's rule on `KeyStoreCapability` bounds was dropped rather than repaired.
- Corrected: the FIPS 204 §3.6.2 reading and the Wycheproof counts.

**Phase 2, pull request 1, 1 January 2027.** ML-KEM-1024 is in, as FR-25 describes it. All runs below were on macOS arm64;
the pull request's checks cover Linux and Windows.

*Gates.* The Release build has no warning. 3,428 + 51 tests pass (3,477 + 51 after the merge of #155), all ten samples exit 0, `ApiCoverageCheck` is clean, and
the README's script checks, its hash program and the package contents check pass. The NetCid 1.8.0 upgrade was tested alone
first (3,038 tests).

*Guards undone one at a time.* 52 cases, and each makes at least one test fail. One of the first 44 survived: no test passed
`null` to `IsValidEcPoint` for ML-KEM. The last eight come from the attack's findings below.

*Input validation sweep.* 188 calls with absent, wrong-shape and valid-looking input across every public member that takes
the new type. One mismatch, older than this change: `KeyStoreCapability` names `algorithm` where its parameter is
`Algorithm`. Left as it is.

*Adversarial pass.* An independent agent attacked `4e9fa9f` and completed. It found no way to forge, recover, leak or
confuse a key or a secret, and no wrong exception type. Its nine findings, all low or informational unless noted:

| | Finding | Answer |
|---|---|---|
| 1 | Six behaviors were right but no test held them: a broken stored key, two check orders, no extra copy of the secret, mismatched ML-KEM halves, the exact failure message | Tests added, each shown to fail with its guard undone |
| 2 | `pinned: true` in `KeyPair` is untested, and a test comment says wrongly that it cannot be observed | Older than this change; follow-up |
| 3 | The garbage collector can leave a copy of a returned secret | Documented as best effort |
| 4 | `JsonSerializer.Serialize(keyPair)` writes the private key, now also an ML-KEM seed (low to medium) | Confirmed; older than this change; follow-up |
| 5, 6 | A hostile backend could dispose the store during a call, or write through the seed span | Not reachable: the store runs the library's own fixed backend (FR-24 rule 5) |
| 7 | Four documentation passages did not mention ML-KEM | Fixed |
| 8 | Printing a `StoredKeyInfo` encodes the long Multikey string | Documented |
| 9 | A forwarding store that drops `Decapsulate` would still offer to make keys nobody can use | Changelog and README say to drop those too |

What it tried that found nothing:
- A hostile backend: 8 result sizes, 23 exception types, and a missing or older BouncyCastle.
- State changes during a call, and a race of 10,827 rounds: 319,693 secrets, none from a cleared seed or another key.
- Caller memory changed during a call, in both directions.
- 6,625 checks of exception type, parameter and order, among them every one of the 1,024 coefficients.
- Capabilities: the 36 advertised combinations work, and 433 others are `Unsupported`.
- Secrets in JSON, `ToString()` and messages of the new types.
- Telling implicit rejection from success by time: 92.53, 92.52 and 92.54 µs.
- Randomness: a registered source is never called, and 6,000 encapsulations differ.
- 24 other spellings of a public key, all refused.
- Consumer stores written from the changelog's instructions.

Not tested by it: Linux, Windows, x64, what stays on the stack, finer side channels, and what NuGet does when an application
already uses another version of BouncyCastle. The review of #161 then found that what the documents said about that was
too broad. FR-24 has the corrected table.

*Changed after `4e9fa9f`.* On this branch: tests, documentation and comments only, and no statement in `src/`. The merge of
#71's branch (`aea051a`) then brought #155, which changes `SignAsync` in the reference store and in `KeyPairSigner`. It
merged without a conflict.

*Decapsulation against the copy rule of #155 (NFR-6 rule 3).* Two copies are needed only where the store compares the
result with the request. Decapsulation has nothing to compare, so one copy of the ciphertext is enough, as for the peer key
in key agreement. The secret is returned without a copy, on purpose: the library's own code made the array, and another
copy would be one that nobody clears. NFR-6 now says both. Two tests hold them: one counts the reads of the caller's
memory, and the other requires the backend's own array.

**Update for the first external review, 1 January 2027.** #161 is final for its re-review at `2ae3c0a`, and that revision is
merged in here.

*Conflicts.* `CHANGELOG.md`, `netcrypto-prd.md` and `tasks/lessons.md`. #161's corrected text about restoring BouncyCastle
replaces the old one. The two lessons of this branch are L68 and L69 now, because #161 uses L67. `src/` merged without a
conflict.

*Repaired here: the release smoke test.* `.github/smoke/Program.cs` writes a JWK and signs with a key of every type. An ML-KEM
key can do neither, so the program threw at `610ea65`, and the release would have stopped there. No pull request check runs
it. It was found while building #70. It now encapsulates and decapsulates with such a key.

*Documented: keys for which anyone can compute the secret.* FIPS 203 allows such keys, for example 1568 zero bytes, and there are
more of them than one check could name, so the library refuses none. FR-25 rule 2, the docs of `Encapsulate`, `FromPublicKey`
and `IsValidEcPoint`, the README and the changelog say that the caller has to know whose key it is. A test computes the
secret from the ciphertext alone.

*Which revision each adversarial pass covers.* The pass above attacked `4e9fa9f`, which already held #161's `201e40e`. This is
everything in `src/` that changed after it:

| Commit | What changed in `src/` | Who attacked or reviewed it |
|---|---|---|
| `87c9ed8`, `610ea65` | XML docs and comments only | No attack needed |
| `8aa2b35`, `70c9725`, `d9ddd70` (#155) | `SignAsync` in the reference store and in `KeyPairSigner`: copies of the data and the signature | Reviewed in #160. The pass on #161 at `55845bd` also looked at the seam beside this code |
| `c5e4f36` (#161) | The backend refuses a result made without asking for the random bytes | Attacked on #161 at that commit |
| `8693bdb` (#161) | A disposed generator does not count as a draw; a secret is cleared when its operation fails | Attacked on #161 at that commit |
| `83c22e1`, the merge of #161, and the commit after it | No statement beyond taking both sides. XML docs in `IKemProvider`, `IKeyGenerator` and `KeyTypeExtensions` | No attack needed |

No pass has attacked the merged revision as a whole. The pull request has the test runs on it.

*The tests of both branches against each other.* After the merge, 11 guards were undone where they meet: the fixed backend
and the shared instances, a front of the generator's own, both checks of the draw, the cleared secrets, the copies, and a refusal
of the zero key. Each made a test fail. So the loosened `RandomSourceWiringTests` and the seam tests still hold.

**Answer to the first external review, 1 January 2027.** The [review](https://github.com/OpaqAI/crypto-dotnet/pull/163#pullrequestreview-6586698489)
of `c5d59e0` found three things, all valid. No statement in `src/` changed, only XML docs in `ICapableKeyStore` and
`CapableInMemoryKeyStore`.

- [x] *Advice for store authors.* The changelog, the README and FR-25 rule 7 told every store to report any failure after the
  length check as `Unavailable`. That is right only for the reference store's own call into the ML-KEM code. FR-7b rule 10
  now has the whole rule for decapsulation, and the README, the changelog, the interface docs, FR-25 and section 3.3 agree with it.
- [x] *What the Wycheproof cases reach.* All 202 reach the provider and 182 the store. The other 20 have a seed of the wrong
  length, so there is no key to store. FR-25, the fixture's record and the test's docs say so, and `TheVectorFile_…` checks
  the 20 and 20. New: a public key passed as the ciphertext, through the store. That case and the changed ciphertext now run twice,
  through the provider and through the store, each time against the expected secret.
  Three changed behaviors show that the tests work: a store that refuses the public key, a store that answers a repeated
  ciphertext differently, and a provider that does. Each made the new assertions fail.
- [x] *Samples that did not clear secrets.* `KeyAgreement` clears its three ML-KEM secrets and three derived keys in a `finally`
  block, and its key pair with `using`. `CapableKeyStore` clears both copies of the decapsulated secret the same way, and now
  also the ECDH secret of its section 4. The README example clears both secrets. The older ECDH sections of `KeyAgreement` keep
  theirs, because they print them and use them again in later sections. The sample now says so and tells readers not to do either.
