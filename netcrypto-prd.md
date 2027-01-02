# NetCrypto — Product Requirements Document (PRD)

**Repository:** `crypto-dotnet` · **Package / root namespace:** `NetCrypto`
**Status:** Draft for approval · **Date:** 2026-06-09
**Precedes:** implementation. **Preceded by:** `netcrypto-concept.md` (approved 2026-06-09).
**Source of migrated code:** `github.com/moisesja/net-did`, branch `main` (paths below are relative to that repo).

---

## 0. How to use this document (instructions to implementing agents)

1. Requirements are numbered `FR-*` (functional) and `NFR-*` (non-functional). Each has **Acceptance criteria** that are binary — they pass or fail with no judgment call. Do not consider an FR complete until every criterion passes.
2. Where an FR says **migrate**, the source of truth is the existing file in `net-did`. Behavior parity is mandatory: do not "improve" migrated logic, rename members, change exception types, or alter wire formats unless the FR explicitly says so. The migrated unit tests are the parity oracle.
3. Where an FR says **new**, implement strictly against the cited specification and its test vectors. Never invent test vectors; use the ones cited.
4. Work in phases (§8). Do not begin a phase before the previous phase's gate passes.
5. Anything in §7 (out of scope) must not appear in the deliverable, even as "helpful extras."

---

## 1. Deliverable inventory

| Artifact | Requirement |
|---|---|
| Git repository `crypto-dotnet` | Source-only; no compiled binaries committed (enforced: FR-20) |
| NuGet package `NetCrypto` | Single package; contains the managed assembly and no native library (since 3.0.0, issue #151) |
| Projects | `src/NetCrypto/NetCrypto.csproj`, `tests/NetCrypto.Tests/NetCrypto.Tests.csproj` |
| CI | `build.yml` (PR/push), `release.yml` (tag-triggered pack & publish) |
| Docs | `README.md` with spec-conformance appendix; XML doc comments on all public members |
| Examples | `samples/` — standalone runnable console programs covering 100% of the public API (FR-17); the learning path for developers, separate from tests |

### 1.1 Repository layout (exact)

```
crypto-dotnet/
├── src/NetCrypto/
│   ├── NetCrypto.csproj
│   └── (all types — single root namespace NetCrypto)
├── tests/NetCrypto.Tests/
├── samples/               (FR-17 — one console project per API area; see layout there)
│   ├── NetCrypto.Samples.Keys/
│   ├── NetCrypto.Samples.Signing/
│   ├── NetCrypto.Samples.Signers/
│   ├── NetCrypto.Samples.CapableKeyStore/
│   ├── NetCrypto.Samples.KeyAgreement/
│   ├── NetCrypto.Samples.Hashing/
│   ├── NetCrypto.Samples.EvmSigning/
│   ├── NetCrypto.Samples.Encryption/
│   ├── NetCrypto.Samples.Jwk/
│   └── NetCrypto.Samples.DependencyInjection/
├── tools/ApiCoverageCheck/ (FR-17 — checks that the samples use the whole public API)
├── .github/workflows/build.yml
├── .github/workflows/release.yml
├── Directory.Build.props  (central versioning: $(NetCryptoVersion); nullable enable; TFM net10.0)
├── README.md
├── LICENSE                (copy the license used by net-did/net-cid)
└── .gitignore
```

### 1.2 Package metadata

- `PackageId`: `NetCrypto`. Root namespace and assembly name: `NetCrypto`.
- TFM: `net10.0`. `Nullable`: enable. `AllowUnsafeBlocks`: not set (the library has no unsafe code).
- Description: "Unified cryptographic primitives for the NetCid/NetDid library stack: EdDSA, ECDSA (NIST + secp256k1, incl. recoverable), ML-DSA-87, X25519/ECDH, ML-KEM-1024, KDFs, AEADs, hashing (incl. Keccak-256), key model, signing and key-store abstractions, and JWK conversion."

### 1.3 NuGet dependencies (closed list)

`NetCid`, `NSec.Cryptography`, `NBitcoin.Secp256k1`, `BouncyCastle.Cryptography`, `Microsoft.IdentityModel.Tokens`, `Microsoft.Extensions.DependencyInjection.Abstractions`, `Microsoft.SourceLink.GitHub` (PrivateAssets=All).

**Ruling on `BouncyCastle.Cryptography`:** added in 3.0.0 as the backend for ML-KEM-1024 and ML-DSA-87, because no other backend here provides them on all five supported RIDs (FR-24, issue #71). `src/` uses it for those two algorithms and nothing else, in one file. It is managed code under the MIT license with no dependencies of its own. The package reference hides its compile assets, so it reaches consumers as a run-time dependency and its types do not become visible in their code.

**Ruling on `Microsoft.IdentityModel.Tokens`:** retained for v1. `JwkConverter` and `KeyPair.ToPublicJwk()/ToPrivateJwk()` return `Microsoft.IdentityModel.Tokens.JsonWebKey` today; parity wins. Modern versions (8.x) use `System.Text.Json`, so NFR-2 is not violated. Replacing it with a native JWK model is a possible v2 item, not v1.

**Acceptance criteria (AC-1):**
- [ ] `dotnet list src/NetCrypto package` shows exactly the packages above (plus transitive).
- [ ] No reference to `Newtonsoft.Json` appears in the dependency graph (`dotnet list package --include-transitive | grep -i newtonsoft` is empty).
- [ ] `git ls-files | grep -E '\.(dll|so|dylib)$'` returns empty (source-only repo).

### 1.4 Reference implementations (read before implementing)

Two sibling repositories by the same author (same licensing) already implement much of this PRD. Consult them before writing code; for migration FRs they are the source of truth, and for new-primitive FRs they are proven starting points whose core logic and test vectors may be ported.

| Concern | Reference | How to use it |
|---|---|---|
| All Phase-A migrations (FR-1…FR-9) | `github.com/moisesja/net-did` — `src/NetDid.Core/Crypto/`, `Jwk/`, interface files, and `tests/NetDid.Core.Tests/` | **Source of truth.** Move verbatim per the FR rules; tests are the parity oracle |
| A256GCM (FR-13) | `github.com/moisesja/didcomm-dotnet` — `src/DidComm.Core/Crypto/Aead/AesGcmAead.cs` + `tests/.../Aead/AesGcmAeadTests.cs` | Proven BCL-backed wrapper; port logic and IO-contract tests |
| A256CBC-HS512 (FR-14) | same repo — `Crypto/Aead/AesCbcHmacSha512.cs` + tests | Implements RFC 7518 §5.2.2 exactly: key split, AL block, 32-byte truncated tag, `FixedTimeEquals`, tag-before-decrypt. Its test file carries the Appendix B.3 vector verbatim — port both |
| A256KW (FR-15) | same repo — `Crypto/KeyWrap/AesKeyWrap.cs` + tests | RFC 3394 §2.2 implementation with the §4.6 vector in tests; PRD additionally requires the §4.3 vector |
| XC20P (FR-16) | same repo — `Crypto/Aead/XChaCha20Poly1305Aead.cs` + tests | Thin pass-through to NSec `AeadAlgorithm.XChaCha20Poly1305` (handles NSec's combined `ciphertext‖tag` buffer split) |
| Boundary illustration (do NOT port) | same repo — `Crypto/Kdf/Ecdh1PuKdf.cs`, `EcdhEsKdf.cs` | Shows the consumer side: DIDComm composes ECDH-ES/1PU from `ConcatKdf` + raw shared secrets. This stays in didcomm-dotnet (§7); it is the usage NetCrypto's KDF/`DeriveSharedSecret` surface must serve |

**Porting caveats for agents:** the didcomm-dotnet types are `internal` and shaped to its `IAead` interface (instance classes with `Name`/`KeySizeBytes` metadata for JWE-header dispatch). NetCrypto's public API shape is defined by FR-13…FR-16, not by `IAead` — port the algorithm core and the test vectors, not the interface. Keep didcomm-dotnet's input-validation messages' *rigor*, not necessarily their text.

---

## 2. Functional requirements — migration (Phase A)

> Global rule for FR-1 … FR-9: **namespace mapping** is `NetDid.Core` → `NetCrypto`, `NetDid.Core.Crypto` → `NetCrypto`, `NetDid.Core.Crypto.Kdf` → `NetCrypto`, `NetDid.Core.Jwk` → `NetCrypto`. Type names, member names, signatures, exception types, and XML docs are otherwise preserved verbatim except where an FR states a change.

### FR-1 — Key model

Migrate `KeyType` (enum: Ed25519, X25519, P256, P384, Secp256k1, P521, with the values 0 to 5 since 3.0.0; see "Enum values" below), `KeyTypeExtensions` (`GetMulticodec`, `FromMulticodec`, a full map to `NetCid.Multicodec` constants), `KeyPair`, `PublicKeyReference`, `StoredKeyInfo`, `EcdsaSignatureFormat` (Der=0, IeeeP1363=1, docs preserved). 3.0.0 adds two key types, `MlKem1024 = 8` (FR-25) and `MlDsa87 = 9` (FR-26).

**Acceptance criteria:**
- [ ] All six types compile in namespace `NetCrypto` with public surface byte-identical to source (verified by API-surface diff, NFR-1).
- [ ] `MultibasePublicKey` on `KeyPair`/`PublicKeyReference`/`StoredKeyInfo` produces output identical to net-did for the same inputs (parity test: fixed Ed25519 key → expected `z6Mk…` string captured from net-did before migration).
- [ ] Round-trip test per key type: `GetMulticodec` → `FromMulticodec` is identity for all 8 members; `FromMulticodec(unknown)` throws `ArgumentException` naming `codec` (issue #113).
- [ ] **Reading a `MultibasePublicKey` back (issue #83, owner decision D4).** NetCrypto adds no
  decoder: `NetCid.Multikey.TryDecode` is the strict inverse of `MultibasePublicKey`. For every
  member of `Enum.GetValues<KeyType>()`, a generated key's `MultibasePublicKey` on `KeyPair`,
  `KeyPairSigner`, `PublicKeyReference` and `StoredKeyInfo` decodes to `GetMulticodec()` and
  `PublicKey`. It is base64url (`u`) for ML-DSA-87 and base58btc (`z`) for every other type, and
  `Multikey.TryDecode` refuses an ML-DSA-87 key in base58btc (FR-26). For one fixed Ed25519 key, the same
  bytes in base32 (`b`, `B`), base36 (`k`, `K`) and base64url (`u`) are read by `NetCid.Multibase.Decode` (control) and refused by
  `Multikey.TryDecode`, as are mixed-case base32/base36 bodies, a non-minimal multicodec varint,
  surrounding whitespace or a byte-order mark, a `Z` prefix and a leading zero byte. An uncompressed
  EC key held by a `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` or `KeyInstanceSigner` is
  encoded as given and refused by `Multikey.TryDecode`. `Multikey.TryDecode` does not check the
  point: a P-256 or secp256k1 `x` with no curve point decodes, and
  `IKeyGenerator.FromPublicKey` refuses it, naming `publicKey`. The XML docs of every
  `MultibasePublicKey` say to decode with `Multikey.TryDecode` or `Decode`, to follow it with
  `FromPublicKey`, and not to read keys with `Multibase.Decode`. These tests pin NetCid 1.8.0's
  behavior.

**Key-type dispatch (issue #78, 2.0.0).** A switch over `KeyType` in `src/` gives each member it can
receive an explicit arm, and its default arm throws: an `ArgumentException` naming the parameter that
carries the key type (NFR-3). The reference store's internal per-algorithm lookups
(`KeyStoreAlgorithmTable.SignatureLengthOf` and `SharedSecretLengthOf`, the store's capability bound
per operation) throw `ArgumentOutOfRangeException` for an entry they do not know. No default arm
answers "valid", "nothing to check" or a key length for a value it does not know, so a member appended
to the enum is refused until each switch handles it, instead of passing as a
curve-less 32-byte key. `CapableInMemoryKeyStore` advertises Generate and Import for an
explicit list of members, not for every value of the enum. Every member keeps the answers it had
before #78: only the answers for values outside the enum changed, and each arm made explicit
answers what the default arm answered for its members.

**Enum values.** No `Unspecified = 0` member is reserved, as #78 item 5 suggested (owner decision D5,
2026-12-13). `default(KeyType)` stays `Ed25519`, so a record cannot tell an unset key type from
Ed25519; a caller that needs that distinction carries it itself. 3.0.0 removed the two members that
held 5 and 6, and the owner accepted that `P521` moves from 7 to 5 rather than being pinned (issue
#151, 2026-12-31). So 5 changed meaning and 6 and 7 are outside the enum. The changelog tells callers
to store key types by name. The first five members keep 0 to 4. **6 and 7 are not reused.** A new member
takes the next number from 8 on, written explicitly: `MlKem1024` is 8 and `MlDsa87` is 9.
Reusing 7 would turn a stored 2.x generate request for a P-521 key into one for a key of the new type.

- [ ] **Keys of a removed type are refused like any unsupported key (issue #151).** With literal inputs
  (the two multicodec codes, a genuine Multikey of each type, JWKs under `OKP` and `EC` with the
  removed curve names in several spellings, public and private, the numbers 6 and 7, and the removed
  algorithm ids), every path that takes a key in throws the exception type, parameter name and message
  it gives for an unsupported value nobody ever defined. So do the operation numbers 4, 6 and 7. NetCid
  still decodes both Multikeys, so the refusal is `FromMulticodec`'s. A key of the removed type that
  held 5, read back as 5, is refused for its length wherever it is imported or used. `MultibasePublicKey`
  does not refuse it, because it encodes the key an object holds without checking it: the string names
  P-521 over 48 bytes, and `Multikey.TryDecode` refuses it. A stored `KeyGenerateRequest` with 5 holds
  no key material, so it asks for a P-521 key, also through the default `JsonStringEnumConverter`, which
  still accepts numbers. `JsonStringEnumConverter<KeyType>(allowIntegerValues: false)` refuses it, and
  still reads a stored capability whose key type was converted. The changelog tells callers about each,
  and gives the 2.x numbers to translate from.

- [ ] One test, driven by `Enum.GetValues<KeyType>()` and values outside the enum (−1, 6, 7, one past
  the largest member, `int.MaxValue`), runs every dispatcher. Each member gets the answers its
  expectation row states, cross-checked against `DefaultKeyGenerator` output; each value outside the
  enum is refused with the contracted parameter name; and a member with no row fails the test, listing
  what every dispatcher did with it (shown by appending a temporary member, issue #78).

**No JSON form for a `KeyPair` (issue #165, 3.0.0).** System.Text.Json throws `NotSupportedException` when it writes or
reads a value as a `KeyPair`, or writes one declared as `object`, also inside another object. Before 3.0.0 it wrote the
private key in base64. The owner chose to refuse rather than to write the public half only, because an application that
stores keys this way would then lose the private key without noticing.

1. An attribute on `KeyPair` names `KeyPairJsonConverter`, which always throws. It reads neither the pair nor the
   JSON, and writes nothing. Its messages contain no key bytes and name what to use instead: `ToPublicJwk()`,
   `PublicKey`, `ToPrivateJwk()`, `WithPrivateKey` and `IKeyGenerator.FromPrivateKey`. System.Text.Json adds the JSON path
   to the message, and when it reads, that path can contain a dictionary key from the JSON.
2. The converter is public, sealed and hidden from editor completion. System.Text.Json's source generator has to create
   it from the consumer's project. With an internal converter a generated context does not compile for a list of pairs,
   and in two configurations it leaves the pair out of the JSON without an error.
3. System.Text.Json decides when it asks the converter. It handles `null` itself, as for any type. It goes by the declared
   type, so a pair declared as `IDisposable` is written as `{}`. It leaves out a pair in a field or a tuple unless it is told
   to include fields. When it reads, it skips a property that it has no way to set, such as a get-only one that no
   constructor parameter fills. If a constructor parameter does fill the property, it asks the converter and the pair is
   refused. None of the cases that leave the pair out writes the key, and NetCrypto cannot turn them into errors. A pair
   as a dictionary key is refused by System.Text.Json itself, with its own message.
   **A source-generated context compiled against 2.x still writes the private key, and still reads a pair.** The
   generator copied the contract of `KeyPair` into that assembly, and the copy does not ask the converter. NetCrypto
   cannot prevent it while `PrivateKey` is public. The docs say to recompile.
4. An application's own converter, in the serializer options or on its own property, or its own contract for `KeyPair`
   comes first. That is the application's decision, and NetCrypto does not prevent it.
5. Newtonsoft.Json, `XmlSerializer`, `DataContractSerializer`, loggers that write an object's properties, and the
   debugger still get the private key from `PrivateKey`. The docs say so.
6. `PrivateKey` is the only public property of NetCrypto that returns a private key or a shared secret. Every other
   type keeps one behind a method, where serializers and loggers do not look. The `JsonWebKey` from
   `ToPrivateJwk()` does contain the private key and can be written as JSON: it is the way to export one.

- [ ] For every member of `Enum.GetValues<KeyType>()`, System.Text.Json refuses a pair in both directions: by itself, in a
  record, a list, an array and a dictionary, and as a field with fields included. Writing is also refused as `object`, in
  an anonymous type, a tuple with fields included and a `JsonNode`. So it is with a resolver modifier, and with
  source-generated contexts in a project that sees only the public API. Two different pairs give the same message, and no
  output contains the private key.
- [ ] The compiled `Read` and `Write` do nothing but throw `NotSupportedException` with a fixed text (read from the
  assembly).
- [ ] No other public type that holds the key writes it, and a test lists every public property that returns bytes.
- [ ] When it reads, a pair in a get-only property that a constructor parameter fills is refused, with the path of the
  property. A get-only property that nothing fills is skipped, and the object keeps its own pair.
- [ ] The changelog has a program that reads the JSON that 1.0.0 to 2.0.0 wrote. A test compiles and runs it as published, on
  what 2.0.0 wrote for each of its eight key types. It restores the six that still exist with the right key type,
  P-521 from the number 7 included, also when the stored public key is uncompressed, and refuses 5 and 6.
- [ ] The program refuses a P-256, P-384 or P-521 pair that a preview of 1.0.0 wrote with a private key one byte short, and
  restores it with a zero byte in front, as the changelog says.

### FR-2 — Core crypto interfaces

Migrate `ICryptoProvider` (both `Sign`/`Verify` overload pairs, `KeyAgreement`, `DeriveSharedSecret`) and `IKeyGenerator`, with XML docs intact.

**Acceptance criteria:**
- [ ] Interfaces exist in `NetCrypto` with identical member signatures (API-surface diff).
- [ ] XML doc comments preserved (spot-check: `DeriveSharedSecret` remarks still cite RFC 7518 §4.6).

### FR-3 — `DefaultCryptoProvider`

Migrate verbatim, including: Ed25519 (NSec, 32-byte seed private keys), NIST ECDSA P-256/384/521 with DER↔IEEE-P1363 handling (`DSASignatureFormat` mapping), secp256k1 (SHA-256 prehash, 64-byte compact R‖S), X25519 `KeyAgreement` (HKDF-SHA256 wrapper) and `DeriveSharedSecret` (X25519 and **all three** NIST curves P-256/P-384/P-521 — per the source switch in `DefaultCryptoProvider.DeriveSharedSecret`; P-521 is in active use by didcomm-dotnet's ECDH paths), SEC1 point validation/decompression (`EcPointValidator`, BigInteger curve constants). For secp256k1, signing remains deterministic and low-S; general verification normalizes a valid high-S signature to its low-S equivalent before the Bitcoin-oriented backend check so RFC 8812 ES256K signatures interoperate (issue #23). Canonicality-sensitive Bitcoin/EVM callers must enforce low-S at their own protocol boundary. Since 3.0.0 the provider also signs and verifies with ML-DSA-87 (FR-26).

**Acceptance criteria:**
- [ ] All net-did tests under `tests/NetDid.Core.Tests/Crypto/` covering this class migrate (namespaces re-pointed only) and pass unmodified in assertion content.
- [ ] Cross-format test: P-256 signature produced as DER verifies as DER and fails (returns `false`, no throw) when verified as IeeeP1363, and vice versa.
- [ ] Two-party agreement test per ECDH-capable type (X25519, P-256, P-384, P-521): independently generated pairs derive byte-identical shared secrets from both sides; a non-ECDH key type (e.g. Ed25519) throws `ArgumentException` naming `keyType`.
- [ ] A key type that cannot sign, X25519, ML-KEM-1024 or a value outside the enum, makes both `Sign` overloads and both `Verify` overloads throw `ArgumentException` naming `keyType`. The overloads that take a format check it first, so an undefined format is named `format` whatever else is wrong. `KeyPairSigner.SignAsync` over this provider reports the same exception for such a key pair, whatever the length of its private key (issue #113). For a value outside the enum it does so before invoking any provider, since such a value has no key length (issue #78); an X25519 or ML-KEM-1024 key of the right length still reaches the provider, which refuses it.
- [ ] Ed25519 sign/verify validated against RFC 8032 §7.1 test vectors (TEST 1–3 minimum: secret key, public key, message, expected signature).
- [ ] secp256k1 signing emits low-S; verification accepts both a valid low-S compact signature and its high-S `(R, n-S)` equivalent through both overloads. Zero/out-of-range scalars, malformed lengths, wrong data, and wrong keys still return `false` without leaking backend exceptions (issue #23).
- [ ] secp256k1 `Verify`, through both overloads, accepts a public key only in FR-19's SEC1
  grammar: compressed (33 bytes, `0x02`/`0x03`) or uncompressed (65 bytes, `0x04`). The hybrid
  encoding (`0x06`/`0x07` ‖ X ‖ Y) of the signing key's own point, with the prefix parity matching
  Y and a signature valid for that point, returns `false`, while the compressed and uncompressed
  forms of the point verify the same signature. Tests cover both prefixes deterministically (G,
  private scalar 1, and −G, private scalar n − 1). The key is checked and parsed on one private
  copy through FR-19's shared gate (issue #83).
- [ ] **Strict DER (issue #83, owner decision D3).** NIST-curve ECDSA verification with
  `EcdsaSignatureFormat.Der`, and the four-argument `Verify`, accepts a signature only if it is the
  DER encoding of `SEQUENCE { INTEGER r, INTEGER s }` with `r > 0` and `s > 0`, byte for byte, so
  each `(r, s)` has one accepted spelling. The check runs after the public-key import, so a
  malformed key is still `ArgumentException(publicKey)`, and before the platform verifier, on a
  private copy of the signature, so the answer does not depend on the operating system. Each of the
  following returns `false` and never throws, on P-256, P-384 and P-521 where the property exists:
  the sign byte removed from `r` or `s`; an extra leading zero on `r` or `s`; a long-form `SEQUENCE`
  or `INTEGER` length where the short form applies, and a two-octet length; trailing bytes (1, 2
  and 16 bytes, all-zero and non-zero fills, and a 1 MiB tail); a third `INTEGER`. These rows are
  built from the RFC 6979 A.2.5–A.2.7 published signatures, so their decoded `(r, s)` is the valid
  pair and only the strictness rule can refuse them. Also refused: a single `INTEGER`, a negative
  value, `r = 0`, `s = 0`, empty and one-byte input, 1 MiB of zeros. The canonical published
  signature and its `(R, n − S)` twin verify. The strict reader agrees with a
  `System.Formats.Asn1` oracle (decode in DER mode, require positive values, re-encode, compare
  bytes). Signatures from `Sign` with `Der` verify, including sign-padded values and, on P-521,
  values shorter than the field. The tests have no OS-specific skip or branch. IEEE P1363 is
  unchanged.
- [ ] No type from NSec/NBitcoin appears in any public signature (NFR-1).

### FR-4 — KDFs

Migrate `ConcatKdf.DeriveKey` (NIST SP 800-56A Concat KDF) verbatim. Additionally (**new, small**): expose `Hkdf` static helper wrapping BCL `System.Security.Cryptography.HKDF` for `Extract`/`Expand`/`DeriveKey` with SHA-256/384/512, so consumers don't reach into the BCL with inconsistent parameter conventions.

**Acceptance criteria:**
- [ ] `ConcatKdf` parity tests migrate and pass.
- [ ] `Hkdf` validated against RFC 5869 Appendix A test case 1 (SHA-256: IKM `0x0b`×22, salt `0x00..0x0c`, info `0xf0..0xf9`, L=42 → expected OKM per RFC) and test case 3 (zero-length salt/info).
- [ ] `Extract`, `Expand` and `DeriveKey` throw `ArgumentException(hashAlgorithm)` for a
  `HashAlgorithmName` other than `SHA256`, `SHA384` or `SHA512` (compared by `Name`, ordinally). The
  message names those three and does not repeat the caller's name (issue #139, NFR-3).

### FR-5 — Removed

Removed in 3.0.0 (issue #151) with everything it specified. The number is not reused.

### FR-6 — Key generation

Migrate `DefaultKeyGenerator` verbatim: `Generate`/`FromPrivateKey`/`FromPublicKey` for all 6 key types it had (incl. secp256k1 33-byte compressed public keys), `DeriveX25519FromEd25519`, `DeriveX25519PublicKeyFromEd25519` (birational map, 32-byte input validation with the existing `ArgumentException` message). The three key methods also take ML-KEM-1024, whose private key is the 64-byte seed (FR-25), and ML-DSA-87, whose private key is the 32-byte seed (FR-26).

**Acceptance criteria:**
- [ ] Migrated tests pass unmodified.
- [ ] Per signing key type: `Generate(t)` → sign/verify round-trip via `DefaultCryptoProvider` succeeds. ML-KEM-1024 keys encapsulate and decapsulate (FR-25).
- [ ] Ed25519→X25519 derivation: key-pair path and public-only path produce the same X25519 public key for the same Ed25519 input; derived pair performs successful `KeyAgreement` against an independently generated X25519 pair.
- [ ] `Generate` and `FromPrivateKey` throw `ArgumentException` naming `keyType` for a value outside the enum (issue #113). `FromPublicKey` names `publicKey` for every invalid input, an undefined key type included, as `IKeyGenerator` documents.
- [ ] NIST EC public-key import through `FromPublicKey` requires compressed SEC1. An
  uncompressed input can be converted with `NormalizeToCompressed`, which checks both
  coordinates before encoding the validated point (FR-19, issue #129).

### FR-7 — Signing and key-store abstractions

Migrate `ISigner` and `KeyPairSigner` verbatim, including null-argument guards and the HSM-first
doc language. The key store is FR-7b's `ICapableKeyStore`, and the store-backed signer is its
`KeyInstanceSigner`.

**2.0.0 removed the alias-only key-store layer (issue #118).** `IKeyStore`, its reference
implementation `InMemoryKeyStore`, and `KeyStoreSigner` were migrated from net-did in Phase A and are
gone. So are the alias-only members `CapableInMemoryKeyStore` implemented for `IKeyStore`. Each has
a request-based replacement on `ICapableKeyStore` that names the key instance (FR-7b). The one
alias-only member that survives is `GetInfoAsync(alias)`, which moved onto `ICapableKeyStore`,
because it is how a caller first learns the instance an alias holds. The CHANGELOG's 2.0.0 entry
maps every removed member to its replacement. Store-held key agreement, added to `IKeyStore` by
issue #11 (1.1.0), is `DeriveSharedSecretAsync(KeyAgreementRequest)`: raw Z, no KDF, and the
private scalar never leaves the store.

**Cancellation (issue #48, 2.0.0):** `KeyPairSigner` honors its token on both signing methods. It
checks the token after the signer's disposal check, and for `SignDigestAsync` after the
digest-length and key-type checks too. The key type comes from the key pair's public metadata.
The check comes before the key snapshot or signing begins. A token cancelled by then throws
`OperationCanceledException`, and nothing is signed. A cancelled token takes precedence over a
fault revealed while taking the snapshot. One example is a key pair its owner
disposed elsewhere. `KeyInstanceSigner` adds no check of its own. It passes its token to the store
on both signing paths, so the store's order applies, including the store's disposal reported
before the cancellation (FR-7b).

**Disposal during signing (issue #127, 2.0.0).** Both `KeyPairSigner` signing methods validate
and snapshot the private key into fixed-size stack storage under the pair's lock, then release
the lock before signing. `KeyPair.Dispose` can complete once the snapshot is taken, while
signing or digest recovery is still in progress. An in-flight call may still return a valid
signature. Each method wipes its private scratch buffer on every exit from signing. An injected
`ICryptoProvider` can see overlapping calls from ordinary signers sharing one pair. Either
signing method can throw `ThreadInterruptedException` while waiting to take the pair's lock.
FR-12b covers the digest path's public-half snapshot and result verification. The in-memory
key-store backend gate continues to serialize operations on its stored pairs.

**The data and the signature (issue #155, 3.0.0).** `KeyPairSigner.SignAsync` copies both, as NFR-6.3
specifies: the injected provider never receives the caller's buffer, and the caller never receives
the provider's array. The signer checks neither the shape of the provider's result nor the signature:
NFR-6 rule 1 names this member as its exception.

**Acceptance criteria:**
- [ ] Migrated tests (incl. `tests/NetDid.Core.Tests/KeyStore/`) pass unmodified, except those
  for the members 2.0.0 removed, which are deleted or ported to their request-based replacements
  (issue #118).
- [ ] `KeyPairSigner.SignAsync` output verifies via `ICryptoProvider.Verify` for Ed25519 and P-256.
- [ ] `KeyPair.Dispose` completes while an ordinary signing call is blocked inside its provider.
  On release, the signature verifies against the original public key. A later signing attempt
  throws `ObjectDisposedException` (issue #127).
- [ ] A recording `ICapableKeyStore` double proves `KeyInstanceSigner` never reads private key
  material: reading its metadata calls nothing, and one signature is exactly one request naming the
  signer's alias, instance id and algorithm, on both signing paths.
- [ ] `DeriveSharedSecretAsync(KeyAgreementRequest)` returns a Z byte-for-byte identical to
  `ICryptoProvider.DeriveSharedSecret` for the extractable equivalent, from either side, across
  **X25519, P-256, P-384, P-521**, without exposing the private scalar; a key that cannot do ECDH
  is `KeyStoreException(Unsupported)` under every agreement id, and an unknown alias
  `KeyNotFoundException`, both before the provider is called; a peer key of the wrong length is an
  `ArgumentException` naming `request` on every curve.
- [ ] A token cancelled before the call makes `KeyPairSigner.SignAsync` and `SignDigestAsync` throw `OperationCanceledException` carrying that token, before the private key is taken out of the key pair (so `SignAsync` never invokes the provider): a key pair the signer does not own, which its owner disposed elsewhere, still reports the cancellation rather than the pair's disposal. A disposed signer is still reported first, and for `SignDigestAsync` so are a digest that is not 32 bytes and a key that is not secp256k1. A token cancelled while the provider runs does not stop a successful call. `KeyInstanceSigner` with a cancelled token reaches neither the provider nor the digest producer, and over a disposed store reports the store's `ObjectDisposedException` rather than the cancellation. Each test fails with its check reverted or moved (issue #48).

### FR-7b — Capability-bearing key-custody surface (`ICapableKeyStore`, 1.6.0, issue #26)

The contract a **production custody backend** — cloud KMS, HSM partition, encrypted software
keystore — needs in order to sit behind one key-store interface without its consumer inventing a
parallel signer surface downstream. Driver: the OpaqAI wallet platform's custody port, whose
dependency gate audited 1.4.0 and 1.5.0 and found the alias-only `IKeyStore` unable to back a
production custody boundary. Since 2.0.0 (issue #118) `ICapableKeyStore` is NetCrypto's only
key-store interface.
Every item below is a **generic property of key-custody backends**, not wallet-domain semantics.

Sibling of FR-12b, and subject to the same **NFR-6** obligations: this is a delegating surface,
so backend *output* is validated as strictly as backend input on every routed member.

**Shape** (1.6.0 shipped it as a derived interface of `IKeyStore`; 2.0.0 added three members
(issue #117), removed `IKeyStore` and moved its alias-only `GetInfoAsync` here (issue #118), so an
implementation written against 1.x must add the three #117 members; its `GetInfoAsync(alias)` now
implements this interface's, and its other alias-only members belong to no interface any more):

- `IKeyStoreCapabilityProvider` — `GetCapabilitiesAsync(ct)`.
- `KeyStoreCapabilitySet(Revision, Capabilities)` + `KeyStoreCapability(KeyType, Operation,
  Algorithm?, MaxInputBytes)` + `enum KeyStoreOperation { Generate, Import, Sign, KeyAgreement,
  SignDigest, Decapsulate }` (`SignDigest` was added in 2.0.0, issue #117, as 5, and keeps that number.
  3.0.0 removed the operations that held 4, 6 and 7, issue #151. Those numbers are not reused, so
  `Decapsulate`, added in 3.0.0 by issue #72, is 8). `KeyStoreCapabilitySet.Find(keyType, operation, algorithm)` is the
  validate-then-act lookup.
- Identity value types, each a validating `readonly record struct` over a string:
  `KeyStoreNamespaceId`, `KeyInstanceId`, `KeyOperationId`, `KeyStoreAlgorithmId`.
- `KeyStoreAlgorithms` — the identifier table below.
- Requests: `KeyGenerateRequest`, `KeyImportRequest`, `KeyDeleteRequest`, `KeySignRequest`,
  `KeyAgreementRequest`, (2.0.0, issue #117)
  `KeySignDigestRequest(Alias, InstanceId, Digest32)`, and (3.0.0, issue #72)
  `KeyDecapsulateRequest(Alias, InstanceId, Algorithm, Ciphertext)`. Like `KeySignRequest`, the last two
  validate nothing themselves; the store validates every field at entry and names `request`. `KeyGenerateRequest` checks
  its enum property itself (2.0.0, issue #78): `KeyType` refuses a value outside the enum in the
  constructor and on the `init` accessor, so the constructor, an object initializer and a `with`
  expression that sets the property each throw an `ArgumentException`
  naming the property, and a refused `with` leaves its source unchanged. System.Text.Json builds
  it through the constructor, so deserializing such a value throws that `ArgumentException`, not a
  `JsonException`. It validates no other field, and keeps its positional member order for
  `ToString` and serialization. The reference store still checks the value at entry, naming
  `request`, for a request built around the accessor.
- Results and receipts: `KeyMutationResult(Info, Replayed)`, `KeyDeleteResult`, `enum KeyMutationKind`, abstract
  `KeyMutationOutcome` with the closed set `KeyGeneratedOutcome` / `KeyImportedOutcome` /
  `KeyDeletionOutcome`. Closed means closed to other assemblies except a friend assembly named in
  `InternalsVisibleTo` (today only `NetCrypto.Tests`, keyed on the name alone because NetCrypto is
  not strong-named) (2.0.0, issue #118): the base has a
  `private protected abstract` member that only NetCrypto can implement, because an unsealed
  record's synthesized copy constructor must stay `protected` (CS8878) and would otherwise let
  another assembly derive. A generate or import result, and its receipt, carry the instance id once:
  as `Info.InstanceId`. Until 2.0.0 they also had an `InstanceId` of their own, which nothing
  checked against the info's; issue #118 removed it (owner decision). The delete receipt has no
  info, so its `InstanceId` stays. Every receipt's constructor refuses a `default`
  `OperationId`, and the delete receipt's a `default` `InstanceId`, as an `ArgumentException`
  naming the parameter; the result and the generate and import receipts refuse an info whose
  instance id is `default`; their id properties have no setter, so a `with` expression only copies
  the checked values. With System.Text.Json's defaults the result and the generate and import
  receipts therefore no longer write a top-level `InstanceId` (a wire-format change from 1.x; a
  1.x reader gets `default(KeyInstanceId)` for it); the delete receipt's shape is unchanged.
- `TransferableKeyMaterial` — one-way, single-use import owner with **no** private-key getter,
  format, or export surface. Its one sanctioned read is the store-side `Consume<T>` accessor
  (with the `KeyMaterialReader<T>` delegate and `Discard()`), **public since 1.7.0** — while it
  was internal the only import-capable store that could exist was the in-assembly
  `CapableInMemoryKeyStore`, so no third party could implement the contract's import half at
  all (issue #28).
- `KeyStoreException` + `enum KeyStoreError { Unsupported, IdempotencyConflict, AccessDenied,
  Throttled, Unavailable, OutcomeUnknown }`, with `RetryAfter`.
- `ICapableKeyStore : IKeyStoreCapabilityProvider` — `NamespaceId`, the three
  request-bearing mutations, `GetMutationOutcomeAsync`, `GetInfoAsync(alias, instanceId)`,
  `SignAsync(KeySignRequest)`, `DeriveSharedSecretAsync(KeyAgreementRequest)`,
  (2.0.0, issue #117) `SignDigestAsync(KeySignDigestRequest)`,
  `CreateSignerAsync(alias, instanceId, algorithm)` and `ListKeysAsync()`, (2.0.0, issue #118)
  the alias-only `GetInfoAsync(alias)`, and (3.0.0, issue #72) `DecapsulateAsync(KeyDecapsulateRequest)`.
  None has a default implementation.
  - **Every store must implement `DecapsulateAsync`** (owner decision, 2027-01-01). A store that cannot
    decapsulate advertises no `Decapsulate` capability and throws `KeyStoreException(Unsupported)`. With a
    default body that refuses, a store that forwards another store's capabilities, but not the new member,
    would advertise an operation it then refuses (rule 1), and nothing would say so at compile time.
  - `GetInfoAsync(alias)` returns the info of whatever instance the alias holds, always with that
    instance's id, or `null` when the alias holds no key in the namespace; invalid alias →
    `ArgumentException(alias)`. It cannot detect a rebinding by itself; a caller compares the
    returned id with the one it holds, or uses `GetInfoAsync(alias, instanceId)`. Both overloads
    default their token, so RS0026 is suppressed on the interface: `GetInfoAsync(alias, default)`
    binds to the alias-only overload (with `default` as the token no default argument is filled
    in), while any expression typed as `KeyInstanceId` binds to the checked one and is validated.
    Through `ICapableKeyStore` this changes recompiled 1.x source: there the interface declared only
    the checked overload, so `GetInfoAsync(alias, default)` bound to it and threw
    `ArgumentException(instanceId)`. The CHANGELOG documents it; callers write `GetInfoAsync(alias)`
    for discovery and `GetInfoAsync(alias, instanceId: id)` for the check.
- `KeyInstanceSigner : ISigner, IRecoverableDigestSigner` (2.0.0, issue #117) — the signer
  `CreateSignerAsync(alias, instanceId, algorithm)` returns, bound to one key instance and one
  `Sign` algorithm. Its constructor `(ICapableKeyStore store, StoredKeyInfo info,
  KeyStoreCapability capability)` is public so a third-party store can return it too, passing the
  `Sign` capability it advertises for the key type and algorithm. It does not call the store. It
  checks a non-null instance id, a well-formed alias, a defined key type, a public key it can
  verify against, and a `Sign` capability for that key type whose id is one of the table's `Sign`
  ids for that key type. For P-256, P-384, P-521 and secp256k1 the public key must be a valid SEC1
  point on the curve, compressed or uncompressed (a hybrid encoding is refused), and the signer
  keeps the form it is given, so its `PublicKey` and `MultibasePublicKey` match the info. Its
  `MultibasePublicKey` encodes those bytes as given, as `StoredKeyInfo.MultibasePublicKey` does,
  so for an uncompressed key it is not the compressed-key multikey the multicodec table defines,
  and not an interoperable Multikey or did:key value. For Ed25519 (32 bytes) and ML-DSA-87 (2592 bytes) the
  length is all it checks. It snapshots all of it, the capability's
  `MaxInputBytes` included. See rule 11 for what it verifies.
- `StoredKeyInfo` carries the key's `KeyInstanceId InstanceId`; value equality and hash include it.
  1.6.0 added it as an optional `KeyInstanceId?`, because infos from the alias-only members had no
  instance. Since 2.0.0 (issue #118) it is `required` and non-nullable, and its `init` accessor
  refuses `default` with an `ArgumentException` naming `InstanceId`, so neither an initializer nor
  a `with` expression can produce an info without an instance.

**Algorithm identifier table.** The identifier binds curve, hash, **and observable encoding** —
this is what makes `EcdsaSignatureFormat` (FR-3) reachable for a key that never leaves its store.

| Id | KeyType | Operation | Observable encoding |
|---|---|---|---|
| `ed25519` | Ed25519 | Sign | 64-byte EdDSA (RFC 8032) |
| `es256-der` / `es256-p1363` | P256 | Sign | DER / 64-byte `R‖S` |
| `es384-der` / `es384-p1363` | P384 | Sign | DER / 96-byte `R‖S` |
| `es512-der` / `es512-p1363` | P521 | Sign | DER / 132-byte `R‖S` |
| `es256k` | Secp256k1 | Sign | 64-byte compact `R‖S` — **no DER variant exists** |
| `ml-dsa-87` | MlDsa87 | Sign | 4627 bytes (FIPS 204, pure, empty context) |
| `ecdh-x25519`, `ecdh-p256`, `ecdh-p384`, `ecdh-p521` | resp. | KeyAgreement | raw Z (32/32/48/66) |
| `ml-kem-1024` | MlKem1024 | Decapsulate | 32-byte shared secret, from a 1568-byte ciphertext |

A third-party store may advertise identifiers of its own — `KeyStoreAlgorithmId` is a string
precisely so that it can — but must never reuse one of these for different observable bytes.

**Semantics (normative — the contract, not just the shape):**

1. **Discovery honesty is bidirectional.** Every advertised `(KeyType, Operation, Algorithm,
   MaxInputBytes)` tuple must actually work; every unadvertised combination fails with
   `KeyStoreException(Unsupported)` **before** key creation, signing, agreement, or decapsulation — never a
   silent downgrade of algorithm, curve, hash, or encoding. Discovery is side-effect-free, safe
   to call repeatedly, and returns a deeply immutable snapshot whose `Revision` is stable for the
   instance lifetime; capability changes require a new instance. A temporary backend outage is
   `Unavailable`, **never** an empty set. `SignDigest` (issue #117) selects no algorithm id: the
   key type fixes the curve, the digest is signed as-is, and the encoding is
   `RecoverableSignature`'s, so its capability carries `Algorithm = null`, like Generate and
   Import. A key of a type the store does not advertise `SignDigest` for (in the reference store,
   every type but secp256k1) is `Unsupported` before anything is signed.
2. **Algorithm ids bind the observable encoding.** `SignAsync(KeySignRequest)` signs the exact
   supplied bytes under exactly the requested advertised algorithm; a mismatch between the
   request's algorithm and the addressed key fails before backend work.
3. **Instance identity is immutable and never reused.** Generate and import mint a fresh
   `KeyInstanceId`; delete makes it permanently unusable; re-creating the alias yields a
   different one. This generalizes to the whole surface the alias-rebinding defense FR-12b first
   applied to recoverable signatures, where it was possible without an id only because a
   recoverable signature encodes its own signer.
4. **Namespace scoping is least-privilege.** An instance sees only its `NamespaceId`, on every
   member; the namespace is part of mutation identity.
5. **Mutations are durably idempotent.** Identity is `(NamespaceId, KeyMutationKind,
   KeyOperationId)`. The store atomically commits mutation + collision-resistant **canonical**
   request fingerprint + outcome receipt. Same id and same request → the original logical result
   with `Replayed = true`; same id and a different request → `IdempotencyConflict`. The
   fingerprint encoding must be unambiguous across field boundaries (length-prefixed, not
   delimiter-joined) so no two distinct requests can collide. Receipts survive restart and
   multiple nodes for ≥ 24 h, and never less than the configured retry horizon.
   `GetMutationOutcomeAsync` is side-effect-free and returns `null` **only** when the backend can
   definitively prove no acceptance was retained; "I cannot tell" is `Unavailable`.
6. **Cancellation never lies.** Before irreversible acceptance, cancellation has no effect on
   state (`OperationCanceledException`). After acceptance begins, the call returns success,
   definite failure, or `OutcomeUnknown` — never cancellation as an implied rollback. An
   `OutcomeUnknown` generate or delete may be reconciled by exact replay or by the outcome
   reader; an `OutcomeUnknown` **import** is reconciled through the outcome reader **only** —
   private material is never resubmitted.
7. **Import transfers ownership exactly once.** `TransferableKeyMaterial` is a dedicated,
   exclusive, disposable owner with no getter/format/export surface, holding the secret in a
   pinned buffer per FR-18. The store's acceptance path is `Consume<T>`, which reads the material
   at most once and destroys it on the way out — it is public (1.7.0) because an out-of-assembly
   `ICapableKeyStore` must be able to perform the read that transfers ownership. Publishing it
   adds no export format and no second read, but it does make a live instance a **bearer
   secret**: the read is available to whoever holds the instance, including anything a
   `KeyImportRequest` is routed through. Callers construct it as late as possible and hand it
   straight to the store they mean to trust. Before acceptance, failure leaves the still-usable
   owner with the caller (exactly one retry); at acceptance — including accepted-but-ack-lost — the caller's object
   becomes permanently unreadable and the buffer is zeroized, leaving no extra plaintext copy. A
   recognized **replay destroys the material without reading it**, so the "never resubmit private
   material" rule holds even on the retry path. Import support is optional: a store that does not
   advertise `Import` never sees material.
8. Removed in 3.0.0 with the operation it covered (issue #151). The other rules keep their numbers.
9. **Bounds are finite.** Every capability carries a positive finite `MaxInputBytes` — `null` and
   `0` are not available to mean "unbounded". What it measures is per operation: alias UTF-8
   length for Generate/Import, `Data` for Sign, `PeerPublicKey` for KeyAgreement,
   `Ciphertext` for Decapsulate, and `Digest32` for SignDigest. A digest is always exactly
   32 bytes, so the reference store advertises 32, and a digest of any other length is a
   parameter-named `ArgumentException` naming `request`. `KeyStoreCapability` refuses a SignDigest
   capability no store can honor (PR #125 review): one for a key type other than secp256k1 names
   `KeyType`, and one whose `MaxInputBytes` is not 32 names `MaxInputBytes`, at construction (key
   type first) and on the `init` accessors of `Operation`, `KeyType` and `MaxInputBytes`, where
   the exception names the property being set.
   A KEM ciphertext has one length per algorithm too. The reference store advertises 1568 for
   `ml-kem-1024` and refuses any other length, shorter ones included, naming `request`.
   `KeyStoreCapability` requires an algorithm id for a Decapsulate capability, as for Sign and
   KeyAgreement, and like those it does not check the bound, because a store may have ids of its own.
   Oversize input fails **before** backend work, as a parameter-named `ArgumentException` (NFR-3
   governs shape faults; the taxonomy governs backend conditions).
10. **Errors are portable.** Routed operations surface `KeyStoreException` with the taxonomy
    above (plus `RetryAfter` where the backend communicated one); **no vendor SDK, native, or
    platform exception type leaks**, and the original is preserved as `InnerException`. Argument
    faults remain parameter-named `ArgumentException`/`ArgumentNullException` per NFR-3 — a
    caller's own mistake must not be retried as a backend condition, so an unusable peer public key
    is a parameter fault, not `Unavailable`. For the ids in `KeyStoreAlgorithms`, unusable means the
    wrong length or prefix; on a NIST curve, a point that is out of range, off the curve or the
    identity; on X25519, a low-order point. X25519 ignores the top bit, reduces a coordinate at or
    above p and also works on the curve's twist (RFC 7748), so none of these makes an X25519 key
    unusable. A store that advertises an agreement id of its own makes the checks that id's curve
    needs. The store decides **from the key itself, before it calls its provider**. A
    `CryptographicException` does not say which side is at fault, so once the peer key has passed,
    that exception is a backend failure, `Unavailable`, as it is on a path whose only caller input is
    opaque bytes (issue #110). A backend that says unambiguously that it cannot process a usable key,
    for example in an encoding it does not support, still gives a parameter fault. A policy denial is
    `AccessDenied`. A cancellation claim is honored only when the caller's token was actually
    cancelled.
    Callers apply retry policy to the outer error code and retry hint, and treat the inner exception
    as diagnostic only. They stop on `AccessDenied`, wait before they retry on `Throttled`, and
    consider a bounded retry of `Unavailable` for a transient failure. The code does not say whether
    the failure is transient, and it can be permanent, as an unusable stored key is, so the bound
    matters. When `RetryAfter` is set, they wait at least that long. On agreement, a backend failure is
    not a verdict on the peer key, so the caller does not reject the peer because of it.
    On decapsulation the only fault a ciphertext can have is its length, which the store checks before
    it uses the key. A store never reports that a ciphertext did not match the key. That does not turn
    every later failure into `Unavailable`. A missing or replaced key is `KeyNotFoundException`, a key
    of another type is `Unsupported`, a denial is `AccessDenied`, and a rate limit is `Throttled` with
    its `RetryAfter`, as for every other operation. `Unavailable` is for a backend that failed.

**Integrity obligations the FR-7b gates added** (each is NFR-6 applied to this surface; all four
were found by the adversarial pass or the NFR-3 sweep against a first implementation that looked
correct):

11. **Produced output must speak for the advertised key.** Length is not identity. Before any
    signature reaches the caller, the store verifies it under the public key it itself advertises
    for that key instance, through a verifier **independent of the injected provider** — otherwise
    a provider that forged the signature would also bless it. Failure is `Unavailable`. The
    provider gets its own temporary private-key copy and its own copy of the data, both as specified
    by NFR-6.3, so `SignAsync` verifies against a copy of the data the provider has never had (issue
    #155, 3.0.0). No managed library can
    stop code that computes its way to memory it was not handed (`Unsafe.Subtract` needs no `unsafe`
    keyword and no reflection); an injected provider is trusted not to.
    Pairs generated through `GenerateAsync(KeyGenerateRequest)` and imported through
    `ImportAsync(KeyImportRequest)` are likewise independently re-derived from their private half
    before commit; matching `KeyType` and public-key length alone cannot prove the halves belong
    together. Key agreement and decapsulation have no verifier at all: their secrets are checked for
    length only, so NFR-6.2 cannot be met for them. A KEM makes this harder to notice, because a wrong
    secret from a broken backend looks like the normal answer to a wrong ciphertext (FR-25).
    **Recoverable output is covered too (issue #117).** Before `SignDigestAsync(KeySignDigestRequest)`
    returns, the store checks the result: a 64-byte `R‖S`, a recovery id in 0–3, `S ≤ n/2`, and
    recovery, through `Secp256k1Recoverable.RecoverPublicKey`, to the public key the store
    advertises for the instance. A result that fails is `Unavailable`. In the reference store the
    producer is the library's own `Secp256k1Recoverable.Sign` (RFC 6979, low-S), not the injected
    `ICryptoProvider`, and the check still runs: against the store's own copy of the digest, with a
    separate copy handed to the producer, and on a copy of the produced signature. Every pair the
    store holds was checked before it was stored, so the check guards the producer and the store's
    own state; tests reach it through an internal producer seam and by planting a malformed entry
    in the backend. A failure inside the producer (such as a stored scalar that is not valid)
    is `Unavailable` too, with the original as `InnerException`; its `OperationCanceledException`
    passes only when the caller's token is cancelled, and its `ObjectDisposedException` only when
    the store or backend is disposed (rule 10).
    `KeyInstanceSigner` treats its store as untrusted, since the store may be a third-party KMS or
    HSM adapter. It re-checks against its own construction-time snapshot of the public key and
    never re-reads the key from the store. `SignDigestAsync` applies the same four checks against
    the signer's own copy of the digest; `SignAsync` verifies the store's signature with the
    algorithm's encoding through a private `DefaultCryptoProvider`, never through the store, so a
    store that lies in both its signature and its info still fails. Both check the length of the
    store's result before copying it (PR #125 review: a 16 MiB response used to cost a 16 MiB
    copy): on `SignAsync` the exact length the algorithm fixes or, for a DER id, an upper bound of
    72, 104 or 141 bytes (`SEQUENCE { INTEGER r, INTEGER s }` with a leading zero on each; for
    P-521 the longest real signature is 139 bytes), and on `SignDigestAsync` 64 bytes. They then
    verify the copy, and a failure is `CryptographicException` (FR-12b parity). The reference
    store applies the same table, held once in the library, to its provider's signature before
    copying it, and reports a DER result over the bound as `Unavailable`. Because it
    verifies, the signer accepts only the `Sign` ids in the table above, each for its own key
    type; a store with ids of its own supplies its own `ISigner` for them. On the ordinary path a
    valid high-S secp256k1 signature verifies (FR-3, RFC 8812 interoperability) and is returned as
    the store produced it; low-S is required on the recoverable path only. The signer returns
    whatever valid signature the store produced, so it is deterministic exactly when the store is
    (FR-12b). The signer refuses
    `SignAsync` data over its capability's `MaxInputBytes` itself, naming `data`, before it copies
    anything or calls the store, and on `SignDigestAsync` it checks the digest length and key type
    itself. Those faults, and its `CryptographicException` for a `null` task or a signature that
    fails its checks, are its own and are never reclassified. What the store throws,
    synchronously or through its task, is classified by origin, as rule 10 classifies a
    provider's exceptions (owner decisions Q4 and Q5, PR #125 review). `KeyNotFoundException` (the
    stale-instance outcome) and `KeyStoreException` (the taxonomy, `RetryAfter` included) pass
    through as the same instance. `OperationCanceledException` passes only when the caller's token
    is cancelled, whatever token it carries. `ObjectDisposedException` passes only when the signer
    can see that the store is disposed, which it can for a `CapableInMemoryKeyStore` only (that
    store or its backend is disposed); from any other store, including one that wraps a disposed
    `CapableInMemoryKeyStore`, it is a claim the signer cannot check, so neither it nor a
    cancellation reaches the caller when such a store reports a disposal, even with the caller's
    token cancelled. Everything else — an `ArgumentException` of any subtype (every part of a request the caller supplies has already
    passed the signer's checks, so the store is refusing something the signer was built with, or
    misreports), an `AggregateException` (never unwrapped, even when it holds only a cancellation
    of the caller's cancelled token), any other exception, and a cancellation or disposal that did
    not pass — is `KeyStoreException(Unavailable)` with the store's exception as `InnerException`
    and a null `RetryAfter`.
12. **Identifiers and aliases must be well-formed UTF-16.** `Encoding.UTF8` uses replacement
    fallback, so every unpaired surrogate — and U+FFFD itself — encodes to the same three bytes.
    Any identifier that reaches a UTF-8 encoding (the mutation fingerprint, a backend's wire
    format) would then be indistinguishable from a different identifier, and one caller's mutation
    would silently *replay* another's rather than conflicting. Rejected at the boundary with a
    parameter name; well-formed surrogate pairs stay legal.
13. **Import must prove the public key belongs to the private key.** `StoredKeyInfo.PublicKey` is
    the verification identity downstream DID/VC code publishes. The store derives the public key
    from the transferred secret and rejects a mismatch before commit; the transfer is spent either
    way, because the store has already seen the secret. Both `TransferableKeyMaterial.FromRawKey`
    and `FromKeyPair` refuse undefined key types and wrong-length material at construction, before
    it ever crosses the boundary. The transfer factories check the type and lengths. The transfer's
    public key is caller-supplied metadata. The reference store verifies correspondence to the
    derived public key before committing a fresh import (#59).
14. **A callback must not re-enter what invoked it, and untrusted callback code must not run
    under a private lock.** `Monitor` is reentrant, so a provider callback would otherwise pass
    straight through the backend lock — and a nested delete zeroizes the pinned buffer an
    in-flight private-key borrow is still reading. Re-entry on the same thread is refused. The
    same rule governs the import reader that 1.7.0 published (`KeyMaterialReader<T>` via
    `Consume`): a reader that calls `Consume` again on the material it is reading — or a
    concurrent `Consume` from another thread while a read is live — is refused, because the second
    read would both break read-exactly-once (the read counter reaches 2) and zeroize the buffers
    the live read is borrowing, leaving the accepting store to commit an **all-zero key**.
    Beyond re-entry, `Consume` runs the reader with the material's own lock **released**: the
    reader is now arbitrary out-of-assembly code that will take the store's lock, so holding the
    material lock across the call would splice it into the application's lock order, and an
    ordinary two-lock cycle (a read under the store lock racing a `Dispose` under the store lock)
    would deadlock — stranding the secret un-wiped in the pinned buffer. The lock guards only the
    state transitions and the wipe. Where it guards the latch and the wipe (the cleanup after a
    read, `Dispose` and `Discard`), `Thread.Interrupt` cannot end the wait for it (FR-18 item 6,
    2.0.0, issue #122). Before that, an interrupt in the cleanup left a finished read with
    `_reading` set and the material neither latched nor wiped, so a retry was refused as re-entry
    and `Dispose` deferred to a wipe that never came. The claim before the read stays interruptible, and an
    interrupt there leaves the material unread. Both hazards became reachable only when 1.7.0 published
    `Consume`; while it was internal the sole caller was the reference store, whose reader neither
    re-enters nor takes a conflicting lock.

**Reference implementation.** `CapableInMemoryKeyStore` implements all of it end to end, over a
shared `InMemoryKeyStoreBackend` (keys keyed by `(namespace, alias)`, mutation ledger keyed by
`(namespace, kind, operationId)`). Since 2.0.0 it is NetCrypto's only key store: the alias-only
`InMemoryKeyStore` it was built beside in 1.6.0 was removed (issue #118). Sharing the backend across instances is what makes namespace isolation and
receipt durability testable at all — over separate dictionaries both claims are vacuous. Of the
taxonomy it produces `Unsupported`, `IdempotencyConflict`, and `Unavailable`; it never produces
`AccessDenied`, `Throttled`, or `OutcomeUnknown`, because it has no remote call to be denied,
throttled, or lost and its commit is a single locked write. It advertises Generate and Import for
an explicit list of the eight key types, not for every value of the enum, so a member appended to
`KeyType` is `Unsupported` there until it is listed (issue #78, FR-1).

Request-based digest signing (issue #117) reports every failure inside its producer as
`Unavailable` (rule 11), and the key-type refusal as `Unsupported`. A stored public key whose
length its key type does not allow makes `CreateSignerAsync(alias, instanceId, algorithm)` report
`Unavailable` rather than an argument fault, because no argument of the call is wrong. Generate and
import check that length before they store a key, so this guards the store's own state.

For request-based signing and key agreement, the reference store reports
stored-key length failures, provider argument faults naming `privateKey`, and provider-thrown
`KeyStoreException` instances as `KeyStoreException(Unavailable)` with the original as
`InnerException` and a null outer `RetryAfter`. Signing data
is bounded by the store before delegation. A provider argument fault naming it also
surfaces as `Unavailable`. A provider argument fault naming the agreement peer (`publicKey`)
surfaces as `ArgumentException(request)`, so a provider whose device accepts fewer encodings than
the store can still refuse one.

**Peer public keys in the reference store (issue #110, 3.0.0).** `DeriveSharedSecretAsync` decides
whether the peer key is usable before it calls the injected provider, with the library's own code. It
refuses exactly the keys `DefaultCryptoProvider.DeriveSharedSecret` refuses, whatever provider is
injected, as `ArgumentException(request)`, and the provider never sees them. On P-256, P-384 and
P-521 the check reads the SEC1 point and validates it; the curves have cofactor 1, so a point on the
curve is usable with every valid private key. On X25519 it runs the library's own agreement with a
fixed public scalar: RFC 7748 clamps every scalar to 8m with 0 < m < 2^252, below the large prime
order on the curve and on its twist, so whether the result is zero depends on the peer key alone. The
store checks its own copy of the bytes before the provider receives them, so nothing the provider
writes to them affects the check. A provider `CryptographicException` after that is `Unavailable` with
the original as `InnerException` and a null `RetryAfter`, and so is a failure of the check itself. The
check runs once the key has been read and its type matched to the algorithm, before the private key is
copied for the provider. So an invalid request, a disposal, a cancellation, a missing key and a key of
another type are each reported ahead of an unusable peer key, and a stored private key of the wrong
length after it.

**Generator output in the reference store (issue #39, 2.0.0).** The request-based
`GenerateAsync(KeyGenerateRequest)` and `ImportAsync(KeyImportRequest)` never keep the instance
the key generator returned, whether it was generated or derived from the imported material. As
soon as the generator returns a pair, the store copies it, in one borrow, into a pair that only
the store references, and validates the copy. What it validates is what it stores. In that borrow,
before it allocates anything, it checks the pair's key type, and the lengths of both halves
against the algorithm table for the requested type. A pair of another type or shape is refused
as `Unavailable` without a copy, so generator output cannot choose the size of the pinned copy
the store makes under its backend lock. Before the call returns, it disposes the generator's
instance on every path, the successful one included (FR-18). It does so before it validates the
copy, while the copy is still under cleanup: disposing waits for the instance's lock, which the
generator can hold, and an interrupt does not end that wait (FR-18 item 6). A generator may keep its instance and
dispose it, write to it, or return it again, and none of that reaches a key these members
stored. An
instance returned again after the store disposed it cannot be copied and is refused as
`Unavailable`. Request calls on one backend run the generator under that backend's lock, so a
second call can get the instance only after the first has disposed it, and is refused. Two stores
over different backends can each copy one instance before either disposes it, and each keep a copy
of the same key. The store does not track instance identity across backends, and no store can
detect equal bytes in two different instances. The store's copy is disposed on every path on which the backend does
not end up holding it, including:
- a copy that fails validation, or an import whose transferred public key does not match;
- the store or backend disposed by the generator before the commit.

An interrupt while the store waits to retire the generator's instance, or, on import, while
`TransferableKeyMaterial.Consume` waits to latch and wipe the material, does not end that wait, and
the instance or the material is still wiped; the interrupt stays pending on the thread (FR-18
item 6).

The injected `TimeProvider` is read before the generator runs (#114, next paragraphs), so no copy
exists yet when it throws or disposes the store.

Both members run the generator under the backend lock. It can dispose the store or its backend
there, because the re-entry guard does not refuse `Dispose`. So both re-check disposal after the
generator has returned and before they commit: a call whose generator disposed the store or
backend and returned reports `ObjectDisposedException` and commits nothing. On an import this comes after acceptance, so
the material is spent and no receipt is written, as for any failure after acceptance (rule 7).
The time provider runs under the same lock, before the generator; "Clock reads in the reference
store" below covers it.

**Clock reads in the reference store (issue #114, 2.0.0).** Rule 5 records an outcome for every
mutation that takes effect, and the receipt's `RecordedAt` comes from the injected
`TimeProvider`. So each request-based mutation reads the clock before it changes anything. A call
reads it at most once, under the backend lock, after its replay lookup, its token check and, on
generate and import, its duplicate-alias check. A replay, an already-cancelled call and a
duplicate alias do not read it.
- generate reads it before the generator runs;
- import reads it before acceptance, that is before the store reads the secret (it reads the
  public metadata earlier, before the lock);
- delete reads it before it removes or wipes the key.

Then it checks store disposal, backend disposal and the caller's token again, in the order every
entry point uses. The clock is injected code that can dispose either under the lock, and it may run
long enough for the caller to cancel. Nothing has changed yet, so a token cancelled while the clock
ran is honored with `OperationCanceledException` (rule 6), if the store and backend are still live;
a clock that also disposed either one gets `ObjectDisposedException`. Whatever the clock does, the mutation
itself changes nothing and records nothing unless the clock returns a time, the store and backend
are still live, and the caller's token is not cancelled.

A clock that throws without disposing anything leaves the mutation with no effect. No key is
generated. Import material is unread and still the caller's, so the caller can retry with it
(rule 7). The key a delete addressed is still stored, unwiped and usable. A retry under the same
operation id is then a fresh attempt, not a replay.

A clock that disposes the store or its backend and then returns, or throws
`ObjectDisposedException`, gets `ObjectDisposedException`. One that disposes and then throws
something else gets what the table below gives for that exception. Disposal has its own effects:
the disposed store answers no retry, and a disposed backend has already wiped every key it held,
the delete's target included.

Before 2.0.0, delete read the clock after it had removed and wiped
the key. A throwing clock left that delete with no receipt, and a retry reported
`Deleted = false` for an operation that did delete. Import read the clock after acceptance, so a
throwing clock spent the material of a call that stored nothing.

The clock's exceptions are classified the way the request-based signing and
agreement paths classify a provider's (#46):

| What the clock throws | Reported as |
|---|---|
| `OperationCanceledException`, with the caller's token cancelled | passes through; the mutation has changed nothing, so the cancellation is honest |
| `OperationCanceledException`, with the token not cancelled | `Unavailable` |
| `ObjectDisposedException`, with the store or its backend disposed | passes through; the disposal re-check reports the same |
| `ObjectDisposedException`, with both live | `Unavailable` |
| `KeyStoreException` | a new `Unavailable`; the clock's error code and `RetryAfter` describe the clock, not the store |
| the re-entry refusal, for a clock that calls back into the store | `Unavailable` |
| anything else | `Unavailable` |

The two pass-through conditions are checked by exception filters. Every `Unavailable` keeps the
original as `InnerException` and has a null `RetryAfter`. The clock takes no caller input, so
nothing it throws is an argument fault. The key-generator wrappers on
the generate and import paths (#39) differ on the two pass-through rows: they report a
generator's `OperationCanceledException` or `ObjectDisposedException` as `Unavailable` in every
case. No other member reads the clock. `GetMutationOutcomeAsync` returns stored receipts.

**Cancellation in the reference store (issue #48, 2.0.0).** Rule 6 governs the three mutations:
they check the token after the replay lookup and before they change anything, so a recognized
replay is still answered. Since #114 they read the injected clock after that check, so they check
the token again once the clock returns, at the last point before acceptance (see "Clock reads in
the reference store"). Every other member checks the token after the checks
the store makes on the call itself. That covers discovery, `GetMutationOutcomeAsync`, both
`GetInfoAsync` overloads, `ListKeysAsync`, `SignAsync`, `SignDigestAsync(KeySignDigestRequest)`,
`DeriveSharedSecretAsync`, `DecapsulateAsync` and `CreateSignerAsync(alias, instanceId, algorithm)`.
The store's own checks are arguments, store disposal, algorithm,
capability, and `MaxInputBytes`. The token check
comes before the store copies the input for the provider, reads a stored key, generates a key
or invokes a provider. So an already-cancelled call returns without waiting for the backend
lock. At that check a disposed backend is reported before the cancellation, as on the mutation
paths. Discovery is the exception, because it never touches the backend: it checks only the
store's own disposal before the token.

Every path that takes the backend lock, the three request-based mutations included, checks
disposal first thing under it: store disposal, then backend disposal. Every lock-taking member
except those three mutations made the same checks before the lock, so this repeats them. The
request-based mutations check only store disposal before the lock. A store or backend disposed
while the call waited is therefore reported before anything is read or changed, and on a
mutation before the replay lookup. Most lock-taking members then check the token immediately,
so a token cancelled while the call waited is honored. The three request-based mutations take
that token check differently: after the replay lookup. A cancelled token throws
`OperationCanceledException`, and the call has no effect. Transferred import material stays
unread. So the store's checks on the call itself take precedence over cancellation. Faults found
only once the key has been looked up are not reached: an unknown alias or stale instance, a stored
key that cannot perform the operation (for `SignDigestAsync`, a key that is not secp256k1; for `CreateSignerAsync`, a key
whose type does not match an advertised algorithm), or an unusable peer public key. An
algorithm `CreateSignerAsync` does not advertise at all is the store's own check and is reported
ahead of the cancellation. Providers, the digest producer and the ML-KEM code take no token. Once one is
invoked, the store does not stop the call for cancellation. On the request-based members,
rule 10 also applies (to the digest producer too): a provider's own `OperationCanceledException` passes through only when
the caller's token really was cancelled.

**Boundary — what this deliberately does not add:** no export operation anywhere; no KDF and no
protocol semantics (`DeriveSharedSecretAsync` still returns raw Z); no router/profile/policy machinery — which store handles which key is downstream
composition. A paged `ListKeysAsync` is out of scope and tracked separately.

**Acceptance criteria:**
- [ ] Every advertised sign tuple round-trips against the `ICryptoProvider` oracle, every
  advertised agreement tuple produces a Z byte-for-byte equal to the extractable equivalent, and the
  advertised decapsulation tuple recovers an encapsulated secret.
- [ ] A curated set of unadvertised tuples (wrong curve for the id, an id from another operation,
  case variants, an encoding variant that does not exist) each throws `Unsupported` **before**
  mutation, with store contents asserted unchanged.
- [ ] `es256-p1363` output verifies under `IeeeP1363` and **fails** under DER, and the converse;
  P-384/P-521 widths are 96/132; `es256k` is always 64-byte compact.
- [ ] Delete → recreate alias → the stale `KeyInstanceId` fails sign, agreement and decapsulation
  (`KeyNotFoundException`), returns `null` from `GetInfoAsync`, and deletes nothing; the current
  instance still works; ids never repeat across the backend lifetime.
- [ ] Two instances over one backend with disjoint namespaces: cross-namespace get/list/sign/
  agree/decapsulate/delete/`CreateSignerAsync` **and the alias-only `GetInfoAsync`** all fail; the same
  `KeyOperationId` in two namespaces does not collide.
- [ ] Same id + same request → same logical result with `Replayed = true` and exactly one key;
  same id + different request → `IdempotencyConflict`; the fingerprint is unambiguous across
  field boundaries (an alias containing a plausible delimiter cannot collide); the ledger
  survives a store "restart" over the same backend; receipts read back per kind.
- [ ] Accepted import latches the material unreadable and zeroizes its buffer (FR-18 probe
  pattern); a failure before acceptance leaves it usable for exactly one retry; a replayed import
  never **reads** the material (asserted with a counting accessor); no member exposes private
  bytes (reflection assertion over the public surface).
- [ ] Cancellation before acceptance → `OperationCanceledException` with **no key and no
  receipt**; an import cancelled before acceptance leaves the material usable.
- [ ] A token cancelled before the call makes `SignAsync`,
  `DeriveSharedSecretAsync`, both `GetInfoAsync` overloads and `GetMutationOutcomeAsync` throw
  `OperationCanceledException`, and makes each request-based mutation throw the caller's
  cancellation with no effect: nothing generated, import material unread, no key removed or
  wiped, no receipt. The provider and key generator are not invoked, as counting doubles assert.
  A token cancelled while the call waits for the backend lock is honored the
  same way, on every member that re-checks it. In both cases an unknown alias reports the
  cancellation, not `KeyNotFoundException`, `null` or `false`. These members return an
  already-cancelled call while another call holds the lock instead of queueing behind it. The
  request-based mutations do queue, because they answer a replay under the lock.
- [ ] The store's own faults still take precedence over cancellation: an over-bound input, an
  unadvertised algorithm, an invalid alias, instance id, digest or key type, null import
  material, and a disposed store or shared backend. Disposal counts whether it happened before the call or
  while the call waits for the lock. That second case is checked on every path that takes the
  lock, the mutations included, and the call stores no key, writes no receipt and reads no
  import material. A store disposed while a replay waits answers no replay. A request generate
  or import of an alias that already exists reports the disposal, not the duplicate alias, and
  the generator does not run. A request generate interrupted while it waits for the lock
  generates nothing and has no effect. A
  store that owns its backend is marked disposed before its `Dispose` waits for the lock to
  dispose that backend. So a call waiting for the lock reports the disposal whichever of the two
  gets the lock first.
- [ ] A token cancelled while the provider runs does not stop a successful call. On the
  request-based paths, a provider's own cancellation surfaces only when the caller's token was
  cancelled. Each test above fails with its check reverted or moved (issue #48).
- [ ] Request-based generate and import (issue #39):
  - A pair of the wrong type or the wrong shape (a public or private half of another length,
    including a 1 MiB one) is refused as `Unavailable` before any store-owned copy is allocated,
    and the generator's instance is wiped. A copy that fails validation (mismatched halves) is
    wiped. When the thread is interrupted while it waits to retire the generator's instance,
    whose lock the generator holds, the wait continues: the instance is wiped once the generator
    lets go, the call stores its copy, and the interrupt is still pending afterwards (#122). On
    import the same holds when the thread is interrupted in the material's cleanup, whose lock
    another thread holds, and the material is consumed and wiped. A 1 MiB half
    costs the refusing call's thread far less than 1 MiB of allocation.
  - After a successful generate or import, the generator's instance is wiped, and the stored key
    is the store's copy and still signs.
  - A generator that returns an instance again after the store has disposed it gets
    `Unavailable`, and cannot wipe or share the stored key.
  - When the generator disposes the store or the backend and returns, the call gets
    `ObjectDisposedException`, nothing is committed, and the copy is wiped.
  - A request-based generate of an existing alias never runs the generator.
  - Each test fails with its fix reverted or under an isolating mutant.
- [ ] Clock reads in the request-based mutations (issue #114):
  - A throwing clock on generate, import or delete gives `Unavailable`, with the clock's exception
    as `InnerException` and a null `RetryAfter`. The generator is not run, import material is
    unread, the addressed key is still stored, unwiped and signing, and no receipt is written.
  - A retry under the same operation id after the clock recovers takes effect, records its outcome
    with the clock's time and reports `Replayed = false`. An import retry uses the same material
    object. A further call with the same request replays the outcome; for import that call carries
    new material holding the same key, because the retry spent the first.
  - A successful mutation reads the clock exactly once: a clock that fails from its second read on
    does not disturb it. Two successive mutations on one store record their own readings. A
    replay, an already-cancelled token and, on generate and import, an existing alias are answered
    without reading the clock, and with their own result or exception.
  - A clock that throws `OperationCanceledException` after the caller's token was cancelled, or
    `ObjectDisposedException` after it disposed the store or backend, has that exception pass
    through. The cancellation passes whichever token it carries: the caller's, none, or another
    cancelled one. A cancellation the caller did not request (no token, a cancelled token that is
    not the caller's, or the caller's token while it is live), the clock's own disposal, a
    `KeyStoreException` from the clock and a clock that calls back into the store give
    `Unavailable`. So does any other exception the clock throws after it cancelled the caller's
    token or disposed the store or backend. An `ArgumentException` from the clock, and a
    `KeyStoreException(Unavailable)` with a retry hint, give a new `Unavailable` with a null
    `RetryAfter`. In none of these cases does the mutation
    itself change anything or record a receipt. When the clock disposed the backend, the delete's
    target stays wiped and the backend holds no key.
  - A generator's `OperationCanceledException` after it cancelled the caller's token, and its
    `ObjectDisposedException` after it disposed the store or backend, give `Unavailable`, on
    generate and on import.
  - A clock that cancels the caller's token and returns gets `OperationCanceledException`
    carrying that token, with no effect and no receipt: the generator is not run, the material is
    unread, and the delete target is still stored and signs. A clock that also disposes the store
    or backend gets `ObjectDisposedException`, because disposal is reported first. A recognized
    replay is still answered with a cancelled token, without reading the clock.
  - A clock that disposes the store or backend and returns gets `ObjectDisposedException` before
    the generator runs, the material is read or the delete removes the key.
  - Each test fails with its fix reverted or under an isolating mutant.
- [ ] Request-based replacements (issue #117):
  - `SignDigestAsync(KeySignDigestRequest)` recovers to the instance's public key, is low-S and,
    in the reference store, deterministic (same digest twice gives the same bytes and recovery
    id), signs an all-zero
    digest, and reproduces the published EIP-155 example (r, s, raw recid 0) for a key imported
    through `ImportAsync(KeyImportRequest)`. `Find(Secp256k1, SignDigest)` is non-null with
    `Algorithm == null` and `MaxInputBytes == 32`; no other key type advertises it; a capability
    for it with an algorithm is an `ArgumentException`. A SignDigest capability for Ed25519, P-256
    or X25519 names `KeyType` (also when its bound is wrong too, including a bound of 0 or -1), and
    one for secp256k1 with a bound of -1, 0, 1, 31, 33 or `int.MaxValue` names `MaxInputBytes`;
    through `with` on the store's capability a bound of 0 or -1 names `MaxInputBytes` too, as do
    1 and 33, and `KeyType = P256` names `KeyType`; with both set, the first one written is named
    (`KeyType` first names `KeyType`); `Operation = SignDigest` on a secp256k1
    Generate capability with a bound of 512, or on a P-256 one with a bound of 32, names
    `Operation`, while setting `MaxInputBytes = 32` first gives the store's capability. An object
    initializer is checked the same way: `Operation = SignDigest` on a secp256k1 Generate
    capability with a bound of 64 names `Operation`, `KeyType = P256` on a SignDigest capability
    names `KeyType`, and `MaxInputBytes = 64` names `MaxInputBytes`; an initializer cannot repair
    a SignDigest capability its constructor refuses (a bound of 64, or P-256). A
    capability set cannot be built or rewritten to hold a SignDigest entry for P-256. A P-256, Ed25519 or X25519 instance is
    `Unsupported` and the producer is not invoked. Unknown alias, stale instance (delete and
    recreate) and another namespace over a shared backend are `KeyNotFoundException`.
  - Through the internal producer seam: a signature under another key, a `null`, 0-, 63- or
    65-byte signature, recovery id −1, 4 or 27, the high-S twin that still recovers to the right
    key, and a zero `R` or `S` are each `Unavailable`. A producer that keeps its result and writes
    to it later cannot change what was returned. A producer that writes to the digest it was
    handed and signs its rewrite is `Unavailable`, and the caller's digest is unchanged. A
    producer's `ArgumentException("privateKey")`, `CryptographicException`,
    `KeyStoreException(Throttled)`, invented cancellation, own disposal or other exception is
    `Unavailable` with the original as `InnerException` and a null `RetryAfter`; its cancellation
    after the caller's token was cancelled, and its disposal after the store was disposed, pass
    through. A producer that calls back into the store is refused and reported as `Unavailable`,
    and the nested delete does not happen. A stored pair whose halves do not match, and one whose
    scalar is zero, are `Unavailable`; no public path stores either, so the tests plant them in the
    backend.
  - `CreateSignerAsync(alias, instanceId, algorithm)` returns a `KeyInstanceSigner` whose
    `KeyType`, `PublicKey` and `MultibasePublicKey` equal the instance info and whose signature,
    for every `Sign` id in the table, verifies under the public key in that id's encoding (and,
    for the NIST curves, not in the other). A secp256k1 signer is an `IRecoverableDigestSigner`
    whose `SignDigestAsync` equals the request path's result. A non-secp256k1 signer's
    `SignDigestAsync` is `NotSupportedException`, and a 0-, 31- or 33-byte digest is
    `ArgumentException("digest32")`, without touching the store. Data over the capability's
    `MaxInputBytes` is `ArgumentException("data")` before the store is called and before any
    copy (a refused 16 MiB input allocates under 64 KiB), including a capability whose bound is
    smaller than the store's own. An `ArgumentException` from the store, whatever parameter it
    names (an info alias over the store's bound, or a store that blames a valid input), is
    `KeyStoreException(Unavailable)` with that exception inside, on both paths. A high-S secp256k1
    twin on the ordinary path verifies and is returned unchanged.
  - What the store throws, on both paths, whether it throws from the call, returns a faulted task,
    or throws after yielding: `ArgumentException`, `ArgumentNullException`,
    `ArgumentOutOfRangeException`, `DuplicateWaitObjectException`, `OperationCanceledException`
    and `TaskCanceledException` with the caller's token live (also one carrying another, cancelled
    token), `ObjectDisposedException` from a live double, `NullReferenceException`,
    `NotSupportedException`, `InvalidOperationException` and an `AggregateException` wrapping a
    `KeyStoreException` are each `KeyStoreException(Unavailable)` with that same exception as
    `InnerException` and a null `RetryAfter`; so is a task in the Canceled state with the caller's
    token live. `KeyStoreException(Throttled)` with a 3-second `RetryAfter`, and
    `KeyNotFoundException`, pass through as the same instance, `RetryAfter` kept. A store that
    cancels the caller's token and then throws `OperationCanceledException` (carrying no token,
    the caller's, or another cancelled one) has that same exception pass through, and a Canceled
    task after the caller cancelled gives `TaskCanceledException` with the caller's token. A double
    that wraps a disposed `CapableInMemoryKeyStore` gives `Unavailable` with its
    `ObjectDisposedException` inside, also with the caller's token cancelled. With the caller's
    token live, a cancellation on a token linked to the caller's, however delivered, is
    `Unavailable` with it inside, and so is a task cancelled through
    `TaskCompletionSource.SetCanceled`, with the `TaskCanceledException` for that task inside. A `KeyNotFoundException` subclass passes through as the same instance. An
    `AggregateException` holding the caller's own cancellation, after the caller cancelled, is
    `Unavailable` with it inside: it is not unwrapped. Through a `CapableInMemoryKeyStore` signer,
    a provider (ordinary path) or recoverable producer that disposes the store and throws
    `ObjectDisposedException` has that exception pass through, while one that throws it with the
    store live gives the store's own `Unavailable`, with it inside.
  - After a request delete and recreate, a signer for the old instance gets `KeyNotFoundException`
    on both paths, and a signer for the new instance
    works. A disposed store, and a live store whose shared backend is disposed, give
    `ObjectDisposedException` through the signer, with or without a cancelled token; a live store
    with a cancelled token gives `OperationCanceledException`.
  - `CreateSignerAsync` faults: a null, empty, control-character, unpaired-surrogate or over-long
    alias names `alias`; `default` ids name `instanceId` and `algorithm`; an ECDH, unknown or
    wrong-case id, and an id for another key type, are `Unsupported`; an unknown alias, stale
    instance or other namespace is `KeyNotFoundException`; a stored key whose public key is not a
    valid point (`0x04` and 64 zero bytes) is `Unavailable`, with the
    signer constructor's `ArgumentException` inside. A secp256k1 key stored in uncompressed form
    gives a signer whose `PublicKey` is the stored 65 bytes and whose
    `MultibasePublicKey` is the info's, and whose `SignAsync` verifies and `SignDigestAsync`
    recovers (uncompressed) to that key; uncompressed P-256, P-384 and P-521 keys sign likewise
    under both their P1363 and DER ids. (Since 2.0.0 no public path stores either key, because
    generate and import store only the compressed key they derived, so these tests plant them in
    the backend.) Argument faults come before store disposal, store
    disposal before an unadvertised algorithm, an unadvertised algorithm before backend disposal
    and cancellation, and cancellation before a missing key or a key-type mismatch.
  - The `KeyInstanceSigner` constructor names `store` and `info` for `null`, and `info` for a
    missing or `default` instance id, an empty, null, control-character or unpaired-surrogate
    alias, an undefined key type, a public key of the wrong length, an off-curve compressed
    secp256k1 or P-256 key, a secp256k1 hybrid encoding (`0x06`/`0x07`) of a valid point, 65 bytes
    behind a `0x02` prefix, and `0x04` with 64 zero bytes; X + p for a point on secp256k1 (X = 1,
    so p + 1), P-256 and P-521 (top byte `0x02`), compressed or uncompressed, while the canonical
    encodings of the same point are accepted; and for P-384 and P-521 a hybrid encoding of either
    parity, Y off the curve, a compressed X with no point, the point at infinity `0x00`, `0x04`
    with zero coordinates, and a compressed or uncompressed key with a trailing byte. It names
    `capability` for `null`, a `Sign` capability whose id is for another key type, an ECDH id presented as
    `Sign`, an unknown or wrong-case id, a capability for another key type, a non-`Sign`
    capability, and a `Sign` id under another operation. It does not call the store. It accepts
    the uncompressed form of the key the store holds, and signs on both paths. An info naming a
    valid point of another key is accepted and fails closed on use, on both paths.
  - Over a hostile store double: on the recoverable path a signature under another key, a
    malformed length or recovery id, and the high-S twin are `CryptographicException`; on the
    ordinary path a signature under another key, a `null` or empty signature, and meaningless
    bytes (DER for `R = S = 1`, one byte, 63 bytes of P1363, 64 zero Ed25519 bytes, an es256k
    `R‖S` above `n`) are `CryptographicException`. On both paths a store that keeps and later
    rewrites its result cannot change what was returned, and a store that writes to the input it
    was handed and signs its rewrite is `CryptographicException` with the caller's buffer
    unchanged. A store that signs with key B and reports key B in `GetInfoAsync` and
    `ListKeysAsync` is still rejected, and writing to the array behind the signer's `PublicKey`
    cannot change its identity. A store that returns a `null` task is `CryptographicException` on
    both paths, not a `NullReferenceException`. A well-behaved double round-trips on both paths.
    A 16 MiB signature for an `ed25519` or `es256-der` signer, and a 16 MiB recoverable
    signature, are `CryptographicException` and the call allocates under 64 KiB; a DER signature
    one byte over 72, 104 or 141 bytes is refused by its length before verification, and one of
    exactly that length reaches verification; the longest real DER signature (72 bytes for P-256,
    104 for P-384) round-trips. A 139-byte `es512-der` signature (`r = s = 2^520`, the length of
    the longest real P-521 one) reaches verification and fails there, and 200 real ES512 DER
    signatures, the longest 139 bytes, each pass the store's and the signer's length checks and
    verify. A store whose recoverable signatures use a fresh random nonce on every call is accepted: two calls over the
    same digest give different bytes, each low-S and recovering to `PublicKey`.
  - The reference store refuses a 16 MiB `es256-der` provider result as `Unavailable` while
    allocating under 64 KiB, and a DER result one byte over each bound before verification, and
    returns the longest real DER signature a provider produces (72 and 104 bytes); a 139-byte
    `es512-der` provider result reaches verification. The length table is pinned for every `Sign`
    id.
  - `ListKeysAsync` lists each key once, ordered by alias (ordinal), with its alias, key type,
    public key and an instance id (never `default`) equal to the id the request-based generate or
    import returned. Each entry equals `GetInfoAsync(alias, instanceId)` and `GetInfoAsync(alias)`.
    A request delete removes a key; delete and recreate lists only the new id; another namespace over the same backend lists only its own keys; an empty
    namespace lists none; changing the returned array changes neither the store nor a second
    listing. An out-of-assembly store can list its keys and build a `KeyInstanceSigner`.
  - The three members join the cancellation and disposal suites above: a token cancelled before
    the call or while it waits for the lock, a store or shared backend disposed before the call or
    while it waits, and an already-cancelled call that does not queue behind the lock.
  - Each test fails with its guard reverted or under an isolating mutant.
- [ ] The alias-only layer is gone (issue #118):
  - The built assembly has no type named `IKeyStore`, `InMemoryKeyStore` or `KeyStoreSigner`;
    `ICapableKeyStore` extends only `IKeyStoreCapabilityProvider`; `CapableInMemoryKeyStore` has
    no `ListAsync`, every remaining key operation takes a request or an instance id, and no
    public signature names a removed type (reflection over the compiled assembly).
  - `GetInfoAsync(alias)`, called through `ICapableKeyStore`, finds a generated or imported key
    with the instance id its mutation returned, equal to the instance-checked lookup; gives `null`
    for an alias that holds no key and after a request delete; after delete and recreate reports
    the new id while the old id no longer resolves; and `GetInfoAsync(alias, default)` binds to it.
    Null, empty, control-character and over-long aliases name `alias`; a disposed store or shared
    backend is `ObjectDisposedException`, ahead of a cancelled token; a cancelled token, before
    the call or while waiting for the lock, is `OperationCanceledException`. An out-of-assembly
    store implements it.
  - `StoredKeyInfo.InstanceId` is a `required` `KeyInstanceId`, and a `default` id is refused in an
    initializer and a `with` expression, naming `InstanceId`.
  - `KeyMutationResult`, `KeyGeneratedOutcome` and `KeyImportedOutcome` have no `InstanceId` of
    their own. For generate and import, fresh and replayed, `Info.InstanceId` is the stored
    instance and equals the receipt's; a replay after the key was deleted and recreated still
    reports the original instance; the delete receipt names the instance the delete addressed,
    whether or not it deleted anything. The receipt constructors refuse a `default` operation id
    (`operationId`) and the delete receipt a `default` instance id (`instanceId`); the result (on
    construction and on `init`) and the generate and import receipts refuse an info whose instance
    id is `default` (`Info`, `info`), which a serializer that ignores `required` members can
    produce; no id property of a receipt has a setter.
  - A concrete record in another assembly that derives from `KeyMutationOutcome`, through its copy
    constructor and with or without an attempted `private protected` or `protected` override of the
    closing member, does not compile (CS0534), and neither does one deriving from any of the three
    receipts (CS0509, they are sealed); checked by compiling against `NetCrypto.dll` from the non-IVT
    ExternalStore test project, which also pins the closing member as `private protected abstract`.
    An ordinary use of the receipts and an ordinary record derivation compile there. The default
    System.Text.Json shape has no top-level `InstanceId` on the result or the generate and import
    receipts, `Info.InstanceId` present, and the delete receipt's own `InstanceId`.
  - Defenses only the removed import could reach (a wrong-length or out-of-range stored key, a
    mismatched or zero-scalar pair, a malformed stored public key) keep their tests by planting
    the entry in the backend.
  - Each test fails under an isolating mutant.
- [ ] `MaxInputBytes + 1` on sign and agreement fails before the provider is called
  (asserted with a counting provider). On sign, exactly `MaxInputBytes` is accepted. On agreement, a
  peer key of exactly `MaxInputBytes` passes the size check, and is then refused for its length as
  `ArgumentException(request)` without a provider call: the bound is larger than every valid encoding.
- [ ] Peer public keys on `DeriveSharedSecretAsync(KeyAgreementRequest)` (issue #110):
  - Over usable, malformed and edge inputs on X25519, P-256, P-384 and P-521, the store accepts
    exactly the peer keys `DefaultCryptoProvider.DeriveSharedSecret` accepts. The comparison uses a
    provider that never reads the peer key, so the verdict is the store's. Each refusal of a key within
    the size bound is `ArgumentException(request)` with the default provider's exception type inside, and
    the provider is not called. Its message is the same for every key refused under one algorithm.
    Every input except the pseudo-random ones also states the expected verdict. The inputs cover
    coordinates at and above p and lengths one byte off on all four algorithms; on X25519, points on
    the twist; and on the NIST curves, compressed and uncompressed points, X = 0, points off the curve,
    the identity, hybrid and unknown prefixes, and points of the other curves.
  - All 14 encodings of a low-order X25519 point (five values, two of them also as u + p, each with
    and without bit 255) are refused. The verdict on each 32-byte X25519 input is the same for every
    private key tried, unclamped edge values included.
  - With a usable peer key, a provider's `CryptographicException`, or any subclass of it, is `Unavailable`
    on every agreement algorithm, with the same exception inside and a null `RetryAfter`. A failure of the
    store's own check is `Unavailable` in the same way, for any exception other than the two it refuses a
    key with (`CryptographicException`, and `ArgumentException` naming `publicKey`), and the provider is
    not called.
  - A provider that overwrites the peer key it was handed and then throws `CryptographicException` gets
    `Unavailable`, and the caller's array is unchanged. The store reads the request's peer key once.
  - With an unusable peer key in every call, an invalid alias or instance id, an oversize peer key, a
    disposed store or backend, a cancelled token, an unknown alias, a stale instance, a key of another
    type and an unknown algorithm each report their own fault, and the peer key is not checked. A stored
    private key of the wrong length is reported after the peer key.
- [ ] Adversarial wrap: no `NBitcoin`/NSec/native/platform exception type escapes any
  `ICapableKeyStore` member; a wrongly-sized or retained-and-later-mutated provider result cannot
  reach the caller (NFR-6).
- [ ] NFR-3 across the new surface in all three families, including the `default(T)` hole and
  `with`-expression mutation of every request record and identifier struct, asserting the
  parameter name. A `with` expression must not be able to install a value the constructor would
  have rejected — validation lives on the `init` accessor, not in a property initializer, because
  `with` skips the latter.
- [ ] A signature made under a *different* key, and a well-formed-but-meaningless DER
  signature, are rejected; a provider that also lies in `Verify` cannot bless its own forgery.
- [ ] An unpaired-surrogate alias or identifier is refused with a parameter name, and cannot
  replay a mutation issued under a different one; a well-formed surrogate pair still works.
- [ ] An import whose key generator fails with a backend type surfaces as
  `Unavailable`, never the raw type; `with { Operation = … }` cannot produce an inconsistent
  operation–algorithm pair.
- [ ] An import whose public key does not belong to its private key is rejected before commit, and
  wrong-length material is refused at construction; an honest import still round-trips.
- [ ] A provider that calls back into the store on the same thread is refused rather than allowed
  through the backend lock, and the nested mutation does not happen.
- [ ] Each of the above fails with its guard reverted (the regression tests are proven genuine).
- [ ] `samples/NetCrypto.Samples.CapableKeyStore` exits 0, and the FR-17 API coverage check passes.

### FR-8 — JWK conversion

Migrate `JwkConverter` verbatim (`ToPublicJwk(KeyType, byte[])`, `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)`, `ExtractPublicKey(JsonWebKey)`), including base64url handling via `NetCid.Multibase` and SEC1 compressed-point reconstruction. `KeyPair.ToPublicJwk()/ToPrivateJwk()` convenience methods migrate with `KeyPair` (FR-1). ML-DSA-87 keys use the `AKP` key type of RFC 9964 (FR-26). ML-KEM-1024 has no JWK form here: the registration is still a draft (issue #153).

**Acceptance criteria:**
- [ ] Migrated tests under `tests/NetDid.Core.Tests/Jwk/` pass unmodified.
- [ ] Round-trip per supported key type: raw key → JWK → `ExtractPublicKey` → identical bytes + `KeyType`.
- [ ] For an ML-KEM-1024 key, all five conversion methods throw `ArgumentException(keyType)`, and the message
  says that NetCrypto has no JWK form for it.
- [ ] `ToPrivateJwk` includes `d`, or `priv` for ML-DSA-87; `ToPublicJwk` output contains no private material (assert that both are `null`).
- [ ] **OKP encoding lengths (#59).** Ed25519 and X25519 require exactly 32 public-key bytes.
  `ExtractPublicKey` throws
  `ArgumentException(jwk)` for an `x` coordinate that decodes to the wrong length, including
  zero bytes. Raw and key-pair JWK conversions throw `ArgumentException(publicKey)` for a
  wrong length. OKP conversion to JWK checks the length.
- [ ] **Private encoding lengths (#59).** `ToPrivateJwk` and its `KeyPair` convenience method
  require the raw private-key width for the pair's type. P-384 requires 48 bytes, P-521 requires
  66, and each other supported type requires 32. A wrong length throws
  `ArgumentException(privateKey)` after public conversion succeeds. The private key is read in
  place (FR-18), and encoded only after this check and, for ML-DSA-87, the comparison of the two halves, so a
  refused pair leaves no string with the key. A test reads the order from the compiled code.
- [ ] **On-curve guarantee (invalid-curve defense, RFC 7518 §6.2.2):** `ExtractPublicKey` validates every
  EC point against the stated curve via `EcPointValidator.EnsureOnCurve` **before** returning, throwing
  `CryptographicException` for an off-curve / out-of-range / identity point whose coordinates pass the
  exact-width check in the next criterion. The guarantee is stated in the
  method's XML doc and covered by a regression test using a *fabricated, self-consistent* (valid-length but
  off-curve) JWK — so consumers doing `ExtractPublicKey → DeriveSharedSecret` on an untrusted `epk` inherit
  the defense by default.
- [ ] **EC coordinate encoding (issues #140, #83).** `ExtractPublicKey` checks the decoded length of
  `x`, then `y`, before the on-curve check. Each must be exactly the curve's coordinate width: 32
  bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521 (RFC 7518 §6.2.1.2–3: "MUST be the full
  size of a coordinate for the curve"). A coordinate of any other length, empty, shorter or longer,
  throws `ArgumentException(jwk)`: it is a malformed encoding. An empty coordinate is never read as
  the integer zero, and a shorter one is never read as a value with its leading zero bytes left out,
  even when that value is a point on the curve. Neither is reported as the invalid-curve
  `CryptographicException`, which stays the answer for full-width coordinates that are out of
  range, off the curve or the identity. Until #83 (2.0.0), a short non-empty coordinate was read as
  such a value: accepted when it was a point on the curve, with `x` restored to full width, and
  otherwise refused with `CryptographicException`. Tests drop the leading zero byte of a real key's
  coordinate on all four curves, so the trimmed value is on the curve and only the width rule can
  refuse it.
- [ ] **Full-width export (issue #83).** `ToPublicJwk(KeyType, byte[])` (compressed or uncompressed
  input), `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)` and the `KeyPair` convenience methods
  write `x` and `y` at the curve's full coordinate width, including a coordinate whose first byte is
  `0x00`, so `ExtractPublicKey` accepts every JWK they write. Tests with fixed keys whose `x` or `y`
  starts with `0x00` cover all four curves and all six writers.
- [ ] **Parameter names for unsupported input (issue #113).** `ExtractPublicKey` throws
  `ArgumentException(jwk)` for a `kty` other than `OKP`, `EC` or `AKP` (case-sensitive, `null` included), for a
  `crv` its `kty` does not support, and for an `AKP` JWK whose `alg` is not `ML-DSA-87`. The message names
  the supported values and does not repeat the JWK's `kty`, `crv` or `alg` (issue #139, NFR-3).
  `ExtractPublicKey` reads `kty`, `crv`, `alg` and `pub` at most once each, so a later message that
  names the curve, such as a coordinate-width refusal, names the supported curve that `crv` matched. `ToPublicJwk(KeyType, byte[])` names `keyType` for a value outside the
  enum. `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)` and the `KeyPair` instance methods name `keyType`
  for a pair whose key type is outside the enum. Like `TransferableKeyMaterial.FromKeyPair`, these four name
  the component at fault rather than the containing pair. They read the key type before the disposed pair's
  public key, so a disposed pair whose key type is outside the enum gets `ArgumentException(keyType)` and
  any other disposed pair `ObjectDisposedException`. On all five conversion methods, a 33-byte compressed
  secp256k1 point whose `x` is not the x-coordinate of a curve point is `ArgumentException(publicKey)`, the
  name their wrong-length check uses.

### FR-9 — Dependency-injection registration

New thin extension (modeled on `NetDid.Extensions.DependencyInjection`): `public static class ServiceCollectionExtensions { public static IServiceCollection AddNetCrypto(this IServiceCollection services); }` registering `ICryptoProvider → DefaultCryptoProvider`, `IKeyGenerator → DefaultKeyGenerator`, (issue #32) `IRandomSource → DefaultRandomSource` and (issue #72) `IKemProvider → DefaultKemProvider` as singletons, all via `TryAdd` so consumer registrations win (this is the Posture-1 swap seam — concept §5). `IRandomSource` is registered for the libraries built on NetCrypto; no NetCrypto type consumes it (FR-23 rule 1). No NetCrypto type consumes `IKemProvider` either: `CapableInMemoryKeyStore` runs the library's own ML-KEM code (FR-25).

**Acceptance criteria:**
- [ ] `AddNetCrypto()` then resolve: the provider interfaces yield their defaults.
- [ ] For each provider interface, register a consumer instance before `AddNetCrypto()`. Resolving that interface returns the consumer instance, and the consumer instance is the sole registration for that interface. Overriding a provider preserves the other defaults.
- [ ] No key store is registered: neither `ICapableKeyStore` nor `CapableInMemoryKeyStore`
  resolves. Where private keys live is the application's decision, and the reference store is for
  tests and development; a silently registered in-memory default would lose every key at process
  exit. (Before 2.0.0 the same rule was stated for `IKeyStore`.)

---

## 3. Functional requirements — new primitives (Phase B)

### FR-10 — Hashing helpers (SHA-2)

`public static class Hash` exposing `Sha256`, `Sha384`, `Sha512` — each with `byte[] (ReadOnlySpan<byte>)` and a `TryHash`-style span overload — thin wrappers over BCL statics. Driver: SD-JWT disclosure hashing in `credentials-dotnet`.

**Acceptance criteria:**
- [ ] NIST FIPS 180-4 known-answer tests: SHA-256("abc") = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`; SHA-512("abc") = the FIPS 180-4 documented digest; empty-input digests asserted for all three.

### FR-11 — Keccak-256

`public static class Keccak256` with `byte[] Hash(ReadOnlySpan<byte>)` and a span overload. **This is original Keccak (pre-NIST padding `0x01`), not SHA3-256 (`0x06`).** Implementation: vendored internal Keccak-f[1600] sponge (no new package dependency); cross-validated in tests against a reference implementation used **only in tests** (BouncyCastle `KeccakDigest`). `src/` may not use it for hashing: it is the independent check on the vendored sponge. (BouncyCastle has been a dependency of `src/` since 3.0.0, for FR-24 only.)

**Acceptance criteria:**
- [ ] `Keccak256.Hash("")` = `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
- [ ] `Keccak256.Hash("abc")` = `4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45`.
- [ ] Differential test: 1,000 random inputs (lengths 0–1024, incl. exact multiples of rate 136 and ±1) match the test-only reference implementation.
- [ ] Negative control: output for "" differs from SHA3-256("") (`a7ffc6f8…`), proving correct padding.
- [ ] Ethereum address test: Keccak-256 of an uncompressed secp256k1 public key (64 bytes, no 0x04 prefix), last 20 bytes, matches a documented known key→address pair cited in the test.

### FR-12 — Recoverable secp256k1 ECDSA

`public static class Secp256k1Recoverable` (backed by NBitcoin.Secp256k1's recoverable API):
- `(byte[] Signature64, int RecoveryId) Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> digest32)` — signs a **caller-supplied 32-byte digest** (no internal hashing; did:ethr digests are Keccak-256, computed by the caller). Compact R‖S, low-S normalized; `RecoveryId` ∈ {0,1,2,3}.
- `byte[] RecoverPublicKey(ReadOnlySpan<byte> digest32, ReadOnlySpan<byte> signature64, int recoveryId, bool compressed = false)` — returns 33-byte compressed or 65-byte uncompressed (0x04-prefixed) key.

**Boundary ruling (closes concept open question 2):** NetCrypto returns the raw recovery id. EVM `v`-encoding (`27 + recid`, or EIP-155 `35 + recid + 2·chainId`) is the wallet layer's job and must NOT appear in NetCrypto.

For a key held in a store, `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)` (FR-7b, 2.0.0,
issue #117) is the by-reference counterpart to `Sign`, with the same output and the same boundary
ruling. It replaced the alias-only `IKeyStore.SignDigestAsync`, removed in 2.0.0 (issue #118).

**Acceptance criteria:**
- [ ] Round-trip: random key → `Sign(digest)` → `RecoverPublicKey` equals the true public key (both encodings), 100 random iterations.
- [ ] Recovered-key signature verifies via existing `ICryptoProvider.Verify(KeyType.Secp256k1, …)` path (note: that path hashes internally with SHA-256 — verify against the preimage used to produce the digest accordingly, or assert via NBitcoin directly on the digest; the test must document which).
- [ ] Low-S: for every produced signature, S ≤ n/2 (assert against the curve order constant).
- [ ] Known-vector test: at least one published Ethereum-ecosystem recoverable-signature vector (cite source in test).
- [ ] Wrong recoveryId recovers a different key or throws — never silently the right key.

### FR-12b — Recoverable digest-signer abstraction (`IRecoverableDigestSigner`, 1.4.0, issue #21)

The abstraction over FR-12, so secp256k1 keys held behind `ISigner`/`ICapableKeyStore`
(HSM-first, non-extractable) can produce recoverable digest signatures. Driver: net-did's did:ethr
on-chain write path (EIP-155 transactions, ERC-1056 meta-transaction payloads), where the
caller computes a Keccak-256 digest and needs it signed **as-is** with a recovery id by a key
that may never leave its store.

- `public readonly record struct RecoverableSignature(byte[] Signature64, int RecoveryId)` —
  the 64-byte compact `R‖S` paired with the raw recovery id (0–3).
- `public interface IRecoverableDigestSigner` — `KeyType`, `PublicKey`, and
  `Task<RecoverableSignature> SignDigestAsync(ReadOnlyMemory<byte> digest32, CancellationToken ct = default)`.
  The digest is signed as-is (no internal hashing). The interface promises a **valid**
  recoverable signature — a 64-byte `R‖S`, low-S (`S ≤ n/2`), and a raw recovery id 0–3 that
  recovers to `PublicKey` over the given digest — and not identical bytes for a repeated digest,
  because a conforming HSM- or KMS-backed implementation may choose a random nonce on every call
  (PR #125 review; a breaking change to the 1.x wording, which promised RFC 6979 determinism).
  Both implementations check the recovery before returning: `KeyInstanceSigner` against its
  snapshot of the public key, and `KeyPairSigner` (PR #125 re-review) against its `KeyPair`'s public half byte for byte (compressed SEC1 at 33 bytes,
  uncompressed at 65). The pair's lock protects the length checks and copying of both
  halves into fixed-size stack buffers. Signing and recovery verification run after unlocking
  and can return the signature after `KeyPair.Dispose` completes. The signer wipes the 32-byte
  private snapshot when signing returns or throws, before recovery verification. A public half
  with a different length is refused before signing and copying. A pair assembled from mismatched halves or holding the right key in
  another encoding gets
  `CryptographicException` instead of a signature that does not recover to `PublicKey`. `KeyPairSigner.SignAsync` does not check the halves: `ISigner` promises no such
  check. (That it does not check the result's shape either is a separate point, NFR-6 rule 1.) To validate a result, a caller checks the shape (64 bytes, recovery id 0–3) and
  `S ≤ n/2`, since recovery alone also accepts the high-S twin, then recovers the public key over
  the digest it asked to have signed, in the SEC1 form of the key it expects (compressed when that
  key is 33 bytes), and compares the two byte for byte; a recovery that throws means the result is
  invalid. Recovery cannot tell a retry from a second
  signing of the same digest, since both recover to the same key, so a caller that needs to
  recognize or deduplicate an operation uses its own application request id. Determinism is a property
  of the in-repo implementations: `KeyPairSigner` signs through FR-12's
  `Secp256k1Recoverable.Sign` (RFC 6979), and `KeyInstanceSigner` returns what its store
  produced, so it is deterministic exactly when the store is, as `CapableInMemoryKeyStore` is.
  secp256k1-only in this library
  (Ed25519 has no recovery-id concept).
- Implementations: `KeyPairSigner` (via a bounded stack snapshot, per FR-18) and
  `KeyInstanceSigner` (the `ISigner` that
  `ICapableKeyStore.CreateSignerAsync(alias, instanceId, algorithm)` returns pattern-matches to
  `IRecoverableDigestSigner`; it signs through `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)`,
  FR-7b). 1.4.0 shipped this through the alias-only `IKeyStore.SignDigestAsync` (a default
  interface implementation throwing `NotSupportedException`) and `KeyStoreSigner`; 2.0.0 removed
  both (issues #117, #118).
- **Boundary verification (external-store defense).** Because the backing store may be an
  arbitrary provider (HSM, cloud KMS), `KeyInstanceSigner.SignDigestAsync` verifies the store's
  returned signature before handing it back: it must be structurally valid (64-byte `R‖S`,
  recovery id 0–3), low-S normalized, **and** must recover to the signer's advertised `PublicKey`,
  else `CryptographicException`. The store-owned byte array is cloned before validation and
  only the verified clone is returned. The advertised public key is held as a private defensive
  snapshot taken at construction, and signing uses two digest snapshots: a verification copy
  retained by the signer and a separate copy handed to the store. The signer also rejects a
  non-secp256k1 key type before touching the store. These checks prevent malformed, malleable,
  mutable, or wrong-key store results from propagating through the abstraction, and prevent store
  mutation of caller/verification buffers. Every request names the key instance, so a delete and
  recreate under the same alias makes the stale signer fail with `KeyNotFoundException` before
  anything is signed; the recovery check stands behind that for a store that ignores the instance
  id. `KeyInstanceSigner` applies the same identity check on the ordinary path (FR-7b rule 11).
- `RecoverableSignature` equality is reference-based on `Signature64` (documented; consistent with
  the `Secp256k1Recoverable.Sign` tuple) — value comparison is the caller's responsibility.
- **Boundary:** FR-12's ruling is inherited verbatim — the raw recovery id only. Keccak-256
  digest computation and EVM `v`-encoding (`27 + recid`, EIP-155 `35 + recid + 2·chainId`)
  stay in the wallet layer and must NOT appear in NetCrypto.
- Input contract (NFR-3): digest length ≠ 32 → parameter-named `ArgumentException` **before**
  any crypto operation, at every entry point. Digest content is opaque — no semantic validation
  (an all-zero digest is a valid ECDSA input). On the signers (`KeyPairSigner`,
  `KeyInstanceSigner`) the parameter is `digest32` and a non-secp256k1 key is
  `NotSupportedException` naming the key type; a disposed `KeyPairSigner` is
  `ObjectDisposedException`. On the store, `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)`
  follows the request family (issue #117): a digest that is not 32 bytes is an `ArgumentException`
  naming `request`, a key that is not secp256k1 is `KeyStoreException(Unsupported)` (FR-7b rule
  1), an unknown alias or stale instance is `KeyNotFoundException`, and a disposed store is
  `ObjectDisposedException`. `KeyInstanceSigner` holds nothing to dispose; what its store throws
  is classified by FR-7b rule 11: a stale instance is the store's `KeyNotFoundException`, and a
  disposed store is `ObjectDisposedException` only when the store is a `CapableInMemoryKeyStore`
  the signer can see is disposed.

**Acceptance criteria:**
- [ ] Round-trip: `SignDigestAsync` output recovers via `Secp256k1Recoverable.RecoverPublicKey`
  to the signer's `PublicKey`, on the `KeyPairSigner`, store request
  (`SignDigestAsync(KeySignDigestRequest)`), and `CreateSignerAsync` → pattern-match paths
  (in-repo oracle).
- [ ] Low-S (S ≤ n/2) asserted through the abstraction. RFC 6979 determinism (same digest twice
  → identical signature and recovery id) asserted for the in-repo implementations that promise
  it, `KeyPairSigner` and `CapableInMemoryKeyStore.SignDigestAsync(KeySignDigestRequest)`; the
  abstraction promises validity only, so a `KeyInstanceSigner` over a store that chooses a fresh
  random nonce on every call is accepted, returning different bytes for the same digest, each
  low-S and recovering to `PublicKey`.
- [ ] Through `IRecoverableDigestSigner`, a `KeyPairSigner` over a `KeyPair` whose public half
  belongs to another key throws `CryptographicException` instead of returning a signature; one
  over a consistent pair, compressed or uncompressed public half, returns a signature that
  recovers to `PublicKey` in that form (PR #125 re-review). A `KeyPairSigner` whose public half
  is the negated point (either form), or the right key in another encoding (hybrid
  `0x06`/`0x07`, raw `x‖y`, a trailing byte), also throws `CryptographicException` and returns
  no signature; a public half that is neither 33 nor 65 bytes is refused before signing, so with
  a zero private scalar the caller gets that `CryptographicException`, not the scalar's
  `ArgumentException`, and a 16 MiB public half costs no copy of it (under 64 KiB allocated per
  call). Both signing and the recovery check run after the snapshot releases the pair's lock.
  The private stack span is wiped before recovery (issue #127). Through
  `KeyInstanceSigner` over `CapableInMemoryKeyStore`, a recoverable signature the store's own
  check refuses reaches the caller as `KeyStoreException(Unavailable)` with the
  `CryptographicException` inside, and an ordinary one as `KeyStoreException(Unavailable)`;
  one the signer's check refuses is `CryptographicException`. An invalid private scalar (zero, `n`, `n + 1`, all `0xFF`, 31, 33 or 0 bytes) with a
  valid public half is `ArgumentException` naming `privateKey`. A cancelled token still stops the
  call before signing with mismatched halves, and a digest the caller rewrites during the call is
  signed and checked as one snapshot.
- [ ] External known-good vector: the EIP-155 example (private key `0x4646…46`, published
  signing hash → published r/s and raw recid 0) reproduced through both the `KeyPairSigner`
  and key-store paths — pinned against published bytes, not writer/reader parity.
- [ ] Negative matrix: on the signers, a 0/31/33-byte digest → `ArgumentException("digest32")`,
  an Ed25519/P-256 signer → `NotSupportedException` without touching the store, a disposed
  signer → `ObjectDisposedException`; on the store, a wrong-length digest →
  `ArgumentException("request")`, an unknown alias or stale instance → `KeyNotFoundException`, a
  non-secp256k1 key → `KeyStoreException(Unsupported)`, a disposed store →
  `ObjectDisposedException`.
- [ ] Boundary verification: after a delete and recreate under the same alias, a stale
  `KeyInstanceSigner` fails with `KeyNotFoundException` and never signs under the new key; a
  signer whose info advertises another key refuses the honest store's signature
  (`CryptographicException`); a store returning a structurally invalid signature (wrong length /
  out-of-range recid), one under another key, or a high-S signature with adjusted recovery parity
  is rejected with `CryptographicException`; a non-secp256k1 signer fails before touching the
  store; a store-retained result buffer cannot mutate the caller's returned signature; a store
  cannot change the signed request by mutating its digest input; and writing to the buffers the
  signer was built from, or to its exposed public key, cannot change its identity; a well-behaved
  store's valid output still round-trips.

### FR-13 — AES-256-GCM (A256GCM)

`public static class AesGcmCipher`: `Encrypt(key32, nonce12, plaintext, aad) → (ciphertext, tag16)` and `Decrypt(...)` throwing `CryptographicException` (BCL `AuthenticationTagMismatchException` acceptable) on tag failure. BCL-backed.

**Acceptance criteria:**
- [ ] NIST GCM known-answer vectors pass (cite the CAVP/NIST source per vector; minimum: one 256-bit-key vector with AAD, one without).
- [ ] Tamper tests: flipping any single bit of ciphertext, tag, or AAD → decrypt throws.
- [ ] Key length ≠ 32 or nonce length ≠ 12 → `ArgumentException`.

### FR-14 — AES-256-CBC + HMAC-SHA-512 (A256CBC-HS512)

`public static class AesCbcHmacCipher` implementing the composite AEAD exactly per RFC 7518 §5.2.2 with the 512-bit key split (MAC_KEY = first 32 bytes, ENC_KEY = last 32 bytes), 16-byte IV, AL block = 64-bit big-endian bit-length of AAD, tag = first 32 bytes of HMAC-SHA-512(MAC_KEY, AAD ‖ IV ‖ ciphertext ‖ AL). Constant-time tag comparison (`CryptographicOperations.FixedTimeEquals`). Decrypt: verify tag **before** CBC decryption; tag failure throws without attempting decryption (no padding-oracle path).

**Acceptance criteria:**
- [ ] RFC 7518 **Appendix B.3** test vector reproduced exactly (key K, plaintext P, IV, AAD A → expected E and T as printed in the RFC).
- [ ] Tamper tests as in FR-13.
- [ ] Code-level assertion (test or analyzer) that tag verification precedes decryption and uses `FixedTimeEquals`.

### FR-15 — AES Key Wrap (A256KW)

`public static class AesKeyWrap`: `Wrap(kek32, keyData)` / `Unwrap(kek32, wrapped)` per RFC 3394 (default IV `0xA6A6A6A6A6A6A6A6`, 6·n rounds). Key data must be a multiple of 8 bytes, ≥ 16; violations → `ArgumentException`. Unwrap integrity failure → `CryptographicException`.

**Acceptance criteria:**
- [ ] RFC 3394 §4 vectors: at minimum §4.3 (wrap 128-bit key data with 256-bit KEK) and §4.6 (wrap 256-bit key data with 256-bit KEK) reproduce the RFC's printed outputs exactly.
- [ ] Round-trip with random KEK/key-data (sizes 16/24/32) is identity.
- [ ] Any single-bit corruption of wrapped output → `Unwrap` throws.

### FR-16 — XChaCha20-Poly1305 (XC20P)

**Revised from "deferred" (closes concept open question 1 the other way):** inspection of `didcomm-dotnet` proved NSec — already a NetCrypto dependency — exposes `AeadAlgorithm.XChaCha20Poly1305`, so no new dependency is required and didcomm-dotnet already relies on XC20P in production paths. In scope for v1.

`public static class XChaCha20Poly1305Cipher`: `Encrypt(key32, nonce24, plaintext, aad) → (ciphertext, tag16)` / `Decrypt(...)` — same shape as FR-13. NSec-backed (reference: §1.4); the implementation splits NSec's combined `ciphertext‖tag` output to keep the (ciphertext, tag) contract uniform with the other AEADs. Spec: draft-irtf-cfrg-xchacha-03 (XChaCha20-Poly1305 as used by libsodium/JOSE `XC20P`).

**Acceptance criteria:**
- [ ] draft-irtf-cfrg-xchacha-03 Appendix A AEAD test vector reproduced exactly (plaintext, AAD, key, nonce → expected ciphertext and tag as printed in the draft).
- [ ] Tamper tests as in FR-13 (ciphertext, tag, and AAD bit-flips each throw on decrypt).
- [ ] Key length ≠ 32 or nonce length ≠ 24 → `ArgumentException`.
- [ ] Round-trip property test (random key/nonce/AAD, plaintext lengths 0–4096) is identity.

### FR-16b — AEAD size metadata & base64url codec (1.1.0 ergonomics, issue #12)

Two shared-primitive ergonomics gaps every JOSE/DIDComm consumer otherwise re-implements locally.

**G5 — unified AEAD size metadata.** Each content-encryption cipher type exposes its key/nonce/tag
sizes as `public const int` so a JOSE builder can allocate the CEK and IV/nonce **before** calling
`Encrypt` and validate against the source of truth instead of a hard-coded table:
`AesGcmCipher` (`KeySizeBytes` 32, `NonceSizeBytes` 12, `TagSizeBytes` 16), `AesCbcHmacCipher`
(`KeySizeBytes` 64, `IvSizeBytes` 16, `TagSizeBytes` 32), `XChaCha20Poly1305Cipher`
(`KeySizeBytes` 32, `NonceSizeBytes` 24, `TagSizeBytes` 16). The IV/nonce name follows each cipher's
own parameter (CBC has an IV; GCM/XChaCha have a nonce).

**G4 — base64url codec.** `public static class Base64Url` provides `Encode(ReadOnlySpan<byte>) → string`
(RFC 4648 §5, no `=` padding) and `Decode(ReadOnlySpan<char>) → byte[]` (tolerates optional padding),
a thin wrapper over the BCL `System.Buffers.Text.Base64Url`. This is the single source of truth for the
JOSE/JWK byte boundary (headers, signatures, JWE `iv`/`ciphertext`/`tag`/`encrypted_key`, JWK
`x`/`y`/`d`, `apu`/`apv`). Placement note: base64url arguably belongs in a future JOSE-enveloping module;
it lands in the foundation package because that module does not exist yet.

**Acceptance criteria:**
- [ ] Each AEAD cipher type exposes its key/nonce/tag sizes as public constants, asserted against the
  bytes the cipher actually accepts and produces (a key one byte short of `KeySizeBytes` is rejected).
- [ ] `Base64Url` round-trips the RFC 7515 Appendix A.1 JOSE vector, emits no `=` padding, uses the
  URL-safe alphabet (`-`/`_`), tolerates padded input on decode, and throws `FormatException` on invalid
  input — including **whitespace** and any non-alphabet character (strict; the bare BCL decoder would
  silently strip whitespace, which a canonical JOSE primitive must not).

### FR-17 — Developer examples (`samples/`)

Every public API is exemplified by simple, runnable programs under `samples/`, following the `net-did` `samples/` convention. This is the developer learning path: a developer must be able to learn correct usage of any public API by reading samples alone, **never** by reading unit or integration tests.

**Structure and content rules:**

1. Ten standalone console projects, one per API area, named as in §1.1 (`NetCrypto.Samples.{Area}`). Mapping:
   | Project | Demonstrates |
   |---|---|
   | `Keys` | `KeyType`, `IKeyGenerator`/`DefaultKeyGenerator` (generate, from-private, from-public), `KeyPair`, `PublicKeyReference`, `MultibasePublicKey`, Ed25519→X25519 derivation (both forms), EC point validation |
   | `Signing` | `ICryptoProvider`/`DefaultCryptoProvider` sign/verify per key type; `EcdsaSignatureFormat` — same P-256 key producing DER and IEEE-P1363, and why JOSE needs the latter; ML-DSA-87, whose signatures differ on every call |
   | `Signers` | `ISigner`, `KeyPairSigner`; `CapableInMemoryKeyStore` as an `ICapableKeyStore`, `StoredKeyInfo` and its `InstanceId`, `GetInfoAsync(alias)`, `CreateSignerAsync(alias, instanceId, algorithm)` and a `KeyInstanceSigner` built directly, as a third-party store would — illustrating the "private key never leaves the store" pattern |
   | `CapableKeyStore` | Capability discovery, namespace and key-instance identity, idempotent mutations, import, ML-KEM-1024 decapsulation and ML-DSA-87 signing with a stored key, and portable errors |
   | `KeyAgreement` | X25519 `KeyAgreement`, raw `DeriveSharedSecret` (X25519 + P-256), feeding `ConcatKdf` and `Hkdf` — two parties deriving the same key; `IKemProvider`/`DefaultKemProvider` with ML-KEM-1024, the secret fed to a KDF and an AEAD, and a changed ciphertext that only the AEAD detects |
   | `Hashing` | `Hash` (SHA-256/384/512), `Keccak256`, including a comment-level warning that Keccak-256 ≠ SHA3-256 |
   | `EvmSigning` | `Secp256k1Recoverable` sign over a Keccak-256 digest, `RecoverPublicKey`, deriving an Ethereum address from the recovered key (usage illustration only — the `v`-encoding boundary note from FR-12 repeated in comments); the `IRecoverableDigestSigner`/`RecoverableSignature` abstraction over key-store-held keys (FR-12b) |
   | `Encryption` | `AesGcmCipher`, `AesCbcHmacCipher`, `XChaCha20Poly1305Cipher`, `AesKeyWrap` — encrypt/decrypt round-trips with AAD, plus a deliberate tamper showing the authentication failure; every key, nonce and IV drawn from `DefaultRandomSource` (`GetBytes`, and `Fill` into a caller-owned buffer) rather than from the BCL (FR-23) |
   | `Jwk` | `JwkConverter` and `KeyPair.ToPublicJwk()/ToPrivateJwk()` round-trips; printing the JWK JSON |
   | `DependencyInjection` | `AddNetCrypto()`, resolving the interfaces, and overriding a default registration (the Posture-1 swap seam); resolving and replacing `IRandomSource`, and showing that key generation does not draw from the replacement (FR-23) |
2. Each sample: a single `Program.cs` (top-level statements), target ≤ ~150 lines, every step commented in plain language explaining *why*, not just *what*; `Console.WriteLine` output showing the result of each step; exit code 0 on success and non-zero on any failed expectation.
3. Samples reference the `NetCrypto` project (ProjectReference in the solution) and **no** test framework (`xunit`, `NUnit`, `MSTest`, `FluentAssertions` are forbidden in `samples/`).
4. `samples/README.md` indexes the ten projects with a one-line description and a "start here" order.
5. Samples are part of the solution and CI: built with `-warnaserror` and **executed** (each must exit 0) in `build.yml`.

**Acceptance criteria:**
- [ ] All ten projects exist, build with `-warnaserror`, and run to exit 0 in CI on all three OS legs.
- [ ] **Coverage check (mechanical):** a CI script reflects over the `NetCrypto` public API surface and verifies every public type name and every public method/property name appears in at least one `samples/**/*.cs` file; the script's exemption list is empty (or each entry carries a written justification in the script, reviewed by the maintainer). CI fails on uncovered members — this is what makes "every public API is exemplified" agent-verifiable.
- [ ] `grep -rE "xunit|NUnit|MSTest|FluentAssertions" samples/` returns empty.
- [ ] `samples/README.md` exists and indexes exactly the ten projects.

### FR-18 — Memory hygiene: deterministic zeroization of asymmetric key material (1.2.0, issue #17)

Private key bytes and seed-derived intermediates loaded into managed memory are wiped
deterministically when their owner is done with them, not left for the GC. Additive and
backward-compatible: callers that never dispose keep the pre-1.2.0 behavior exactly. This FR
extends the FR-1/FR-7 surface of `KeyPair`, the reference key store, and `KeyPairSigner` (the
"byte-identical to net-did" parity statements in those FRs predate it). The reference store was
`InMemoryKeyStore` until 2.0.0 and is `CapableInMemoryKeyStore` since (issue #118).

1. **`KeyPair : IDisposable`.** `Dispose()` zeroizes the private and public backing arrays via
   `CryptographicOperations.ZeroMemory`; it is idempotent; subsequent key-material access
   (`PrivateKey`, `PublicKey`, `MultibasePublicKey`, `ToPublicJwk`, `ToPrivateJwk`,
   `WithPrivateKey`) throws `ObjectDisposedException` (`KeyType` stays readable). The canonical
   private-key copy lives in a **pinned** allocation (`GC.AllocateArray(pinned: true)`) so a
   compacting GC cannot duplicate the secret before the wipe. Disposal waits for a borrow or
   for a signing snapshot to finish reading the backing arrays. Once captured, private signing
   snapshots may outlive disposal and are wiped by the signing method as specified below.
2. **Borrow API.** `T KeyPair.WithPrivateKey<T>(Func<ReadOnlySpan<byte>, T> use)` lends the
   canonical copy as a span — no heap copy escapes, so repeated use does not multiply unzeroed
   clones. The `PrivateKey` clone getter remains for compatibility; its XML docs point at the
   borrow API as the preferred path.
3. **The reference store owns what it stores.** Disposing a `CapableInMemoryKeyStore` that owns
   its backend, or disposing an `InMemoryKeyStoreBackend`, zeroizes every stored pair; the
   request-based `DeleteAsync` disposes the evicted pair (delete destroys the key, not just the
   directory entry); signing and agreement isolate the provider key as required by NFR-6.3. The
   store keeps only pairs it copied itself (FR-7b, issue #39), so a caller's pair is never the one
   it wipes. (1.2.0 specified this for `InMemoryKeyStore`, removed in 2.0.0.)
4. **`KeyPairSigner : IDisposable`.** Owns-and-disposes the wrapped pair by default; a
   three-argument constructor overload (`ownsKeyPair: false`) makes it non-owning. Both signing
   methods snapshot the private key in bounded stack storage and release the pair's lock before
   signing. `SignAsync` gives the provider the snapshot under NFR-6.3 and wipes it when the
   provider returns or throws. `SignDigestAsync` wipes its private snapshot when secp256k1
   signing returns or throws, before checking recovery against the captured public half.
5. **Generator/provider intermediates wiped in `finally`:** the Ed25519 expanded scalar and
   clamped X25519 scalar in `DeriveX25519FromEd25519` (stack-allocated and cleared), exported
   NSec private blobs, `ECParameters.D` after every platform import (`DefaultCryptoProvider`
   sign/ECDH and generator restore paths), secp256k1 stack buffers, and the ML-KEM-1024 or ML-DSA-87 seed drawn for a new key. secp256k1 generation,
   restoration, and both signing paths dispose the temporary NBitcoin `ECPrivKey` on exit
   to wipe the scalar it owns. The pinned NBitcoin.Secp256k1 4.0.0 leaves two complete
   copies of the private key in uncleared backend-owned managed hash buffers after every
   successful ordinary or recoverable signing operation. The external review also observed
   this in 4.0.1 and 4.0.5. Backend buffer cleanup is tracked in [#107](https://github.com/OpaqAI/crypto-dotnet/issues/107).
   The EC scalar range check
   compares fixed-length big-endian bytes instead of materializing the scalar in an unwipeable
   `BigInteger`. What BouncyCastle keeps of an ML-KEM or ML-DSA seed is in FR-24 rule 8.
6. **Interrupt-safe wipes (2.0.0, issue #122).** `Monitor.Enter` throws
   `ThreadInterruptedException` before it takes the lock, so an interrupt used to skip a wipe
   performed under a lock. `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose` and `Discard`,
   the cleanup in `TransferableKeyMaterial.Consume`, and `InMemoryKeyStoreBackend.Dispose` (and so
   `CapableInMemoryKeyStore.Dispose` of a backend it owns) take their lock without letting an
   interrupt end the wait. They then do what they would have done without the interrupt (a
   `Dispose` during a live `Consume` read still latches at once and leaves the wipe to that read,
   per FR-7b rule 14), and re-raise the interrupt on the thread, so it stays pending as if it had
   arrived just after the call returned. The
   reference store's delete path, its cleanups and `KeyPairSigner.Dispose` wipe through
   `KeyPair.Dispose`, so an interrupt cannot skip their wipe either. A disposed backend keeps no
   reference to the pairs it wiped, so a signer that keeps a disposed store reachable does not keep
   its keys alive. The cost: an
   interrupt no longer frees a thread from these waits. A thread disposing a pair while another
   thread holds the pair's lock and does not return (for example in a `WithPrivateKey` callback),
   or disposing a backend while another thread holds the
   backend's lock and does not release it (for example while it runs an injected generator,
   provider or clock that does not return), waits for it even when interrupted. That includes a
   store's generate or import retiring a pair its key generator returned and still holds. A
   backend disposed on the thread that already holds its lock, by injected code a store runs under
   it, does not wait for that lock.

**Honesty rule (docs):** managed-memory zeroization is best-effort — JIT spills, caller-held
clones, and strings (JWK `d`) are outside the library's control; the XML docs of `KeyPair`,
`WithPrivateKey`, and `ToPrivateJwk` state this explicitly. Those of `KeyPair`, `KeyPairSigner`,
`CapableInMemoryKeyStore`, `DefaultKemProvider` and `DefaultCryptoProvider` also say what the post-quantum backend
leaves behind (FR-24 rule 8).

**Acceptance criteria:**
- [ ] Disposing a `KeyPair` zeroizes the backing store (asserted via reflection) and makes
  key-material access throw `ObjectDisposedException`; double-dispose is a no-op; a
  never-disposed pair behaves exactly as before (clone-per-read).
- [ ] `WithPrivateKey` lends the canonical pinned copy by reference (no clone — asserted by
  reference identity), returns the callback result, and throws `ArgumentNullException(nameof(use))`
  for a null callback.
- [ ] The request-based `CapableInMemoryKeyStore.DeleteAsync` zeroizes the evicted pair and leaves
  the caller's source pair of an import intact; disposing a store that owns its backend zeroizes
  all pairs and subsequent operations throw `ObjectDisposedException`; a refused generate or import
  of an existing alias leaves the stored pair intact.
- [ ] `KeyPairSigner` disposal destroys the wrapped pair by default and leaves it alive with
  `ownsKeyPair: false`; post-dispose members throw.
- [ ] No internal NetCrypto code path reads `KeyPair.PrivateKey`, whose every read is a copy that is not pinned
  (read from the compiled assembly).
- [ ] The pinned backing array is not relocated by a forced compacting GC (fixed-pointer
  stability test).
- [ ] Every `Generate`/`FromPrivateKey` key type round-trips and its backing store zeroes on
  dispose (all 8 key types).
- [ ] Every direct acquisition of an NBitcoin `ECPrivKey` in the production assembly
  has a compiled cleanup scope that disposes the acquired key. A test fixture verifies
  that the pinned backend clears its key object's scalar on disposal.
- [ ] With another thread holding the lock, a thread interrupted while it waits in
  `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose` or `Discard`, `Consume`'s cleanup,
  `InMemoryKeyStoreBackend.Dispose`, or `CapableInMemoryKeyStore.Dispose` of an owned backend is
  still waiting after the interrupt, and once the lock is free: the backing arrays are zero (or
  the stored pairs are disposed), the terminal state holds, the call has not thrown, and the
  interrupt is still pending on the thread. For `KeyPair.Dispose` and the material's `Dispose`
  and `Discard`, the same holds for an interrupt already pending when the call starts, and for
  a thread interrupted again each time it goes back to waiting. After an
  interrupted `Consume` cleanup, the reader's result or exception
  is what the call produced, and a later `Consume` throws exactly `ObjectDisposedException`. A
  request-based delete interrupted while another thread holds the stored pair's lock wipes the
  pair and records the delete. A store that owns its backend, disposed while another thread holds
  the backend lock with an interrupt pending, delivered during the wait, or repeated, finishes with
  every key wiped; afterwards none of its 64 pairs survives a full collection while a signer it
  created is kept alive. Each test fails with its fix
  reverted (issue #122).
- [ ] Ordinary and recoverable secp256k1 signing wipe private key material from
  backend-owned buffers on return and exception. Tracked in [#107](https://github.com/OpaqAI/crypto-dotnet/issues/107).
- [ ] Public surface changes are additive only (PublicAPI.Unshipped.txt; semver minor).

### FR-19 — Public EC point decompression (1.3.0, issue #19)

`net-did`'s did:ethr resolver derives an Ethereum address (`keccak256(X ‖ Y)[-20:]`) from a
**bare 33-byte compressed secp256k1 public key** — no signature exists at that site, so
`Secp256k1Recoverable.RecoverPublicKey` is not a substitute. The decompression logic already
exists internally (`DefaultCryptoProvider.DecompressEcPoint` / the NBitcoin secp256k1 path) but
had no public entry point, forcing the consumer into a direct `NBitcoin.Secp256k1` call.

`public static byte[] ToUncompressed(this KeyType keyType, byte[] publicKey)` on
`KeyTypeExtensions` — the inverse of `NormalizeToCompressed`:

- Compressed SEC1 input (0x02/0x03 prefix; 33/49/67 bytes) → uncompressed `0x04 ‖ X ‖ Y`
  (65/97/133 bytes) for secp256k1, P-256, P-384, and P-521.
- Uncompressed input of the correct length is a **validated** pass-through returned as a
  defensive copy. Validate the returned point at the SEC1 boundary to prevent downstream
  operations from using invalid curve points.
- Key types without a SEC1 point encoding throw `ArgumentException(nameof(keyType))`.

**Acceptance criteria:**
- [ ] For each of the four EC key types: `ToUncompressed(Generate(t).PublicKey)` yields
  `0x04`-prefixed output of 1 + 2·coordLen bytes, and `NormalizeToCompressed` of that output
  round-trips to the original compressed key.
- [ ] secp256k1 decompression reproduces the SEC 2 base-point vector (`02‖Gx` → `04‖Gx‖Gy`), and
  equals `RecoverPublicKey(digest, sig, recid, compressed: false)` for the same key.
- [ ] NIST decompression matches BCL `ECDsa` explicit (X, Y) export for P-256/P-384/P-521.
- [ ] NFR-3 negatives: null → `ArgumentNullException(publicKey)`; non-EC key type →
  `ArgumentException(keyType)`; wrong length/prefix, compressed X with no curve solution,
  off-curve uncompressed point, and the identity encoding → `ArgumentException(publicKey)` —
  never a leaked `CryptographicException` or backend exception. In the other direction,
  `NormalizeToCompressed(Secp256k1, …)` throws `ArgumentException(publicKey)` for a 65-byte `0x04`
  point that is not on the curve (issue #113).
- [ ] For P-256, P-384 and P-521, `NormalizeToCompressed` checks both coordinates of a
  fixed-width uncompressed point before compressing it, so an invalid point cannot change
  the identity of a public key. Invalid coordinates fail with `ArgumentException(publicKey)`.
  Other encodings, including compressed input and the one-byte SEC1 infinity encoding, pass
  through as the caller's original array. Strict import and decompression reject the infinity
  encoding (issue #129).
- [ ] For Ed25519 and X25519, which have no SEC1 point, `NormalizeToCompressed`
  returns the caller's array and `EcPointValidator.EnsureOnCurve` does nothing, as before. For a key
  type outside the enum, both throw `ArgumentException(keyType)`, as `ToUncompressed` does;
  `NormalizeToCompressed` checks `publicKey` for `null` first (issue #78, FR-1).
- [ ] For the four EC key types, `ToUncompressed` and `IsValidEcPoint` accept one SEC1 grammar:
  compressed (`0x02`/`0x03`; 33, 49 or 67 bytes for P-256, P-384 or P-521, and 33 for secp256k1)
  or uncompressed (`0x04`; 65, 97 or 133 bytes, and 65 for secp256k1). They
  refuse a hybrid encoding (`0x06`/`0x07`) even when it is a point on the curve with matching
  parity: `ToUncompressed` throws `ArgumentException(publicKey)` and `IsValidEcPoint` returns
  `false`. For secp256k1 both, and `DefaultCryptoProvider.Verify` (issue #83, FR-3), apply one
  shared internal gate before parsing, because NBitcoin's parser also accepts hybrid encodings
  (issue #138). `NormalizeToCompressed` does not recognize a
  hybrid input and passes it through unchanged, like any other encoding it does not convert.
  These three methods never decode a prefix byte outside this grammar, even when the caller's
  array changes during the call: the NIST decompressor refuses any prefix but `0x02`/`0x03`, and
  the secp256k1 gate checks and parses one copy of the key. Tests cover both prefixes with
  matching parity on all four types. Race tests run a writer against byte 0 of the caller's array
  during `ToUncompressed` (all four types), `JwkConverter.ToPublicJwk` (secp256k1 and P-256),
  `NormalizeToCompressed` (secp256k1) and `DefaultCryptoProvider.Verify` (secp256k1, issue #83).
  Deterministic tests cover the NIST decompressor and which buffer the secp256k1 gate hands to its
  parse step. Tests of the compiled code check that NBitcoin's public-key parser is called only
  from that step, and that the overload production code calls hands the caller's span only to the
  gate.
- [ ] No NBitcoin type in the public signature (NFR-1); declared in `PublicAPI.Unshipped.txt`
  (additive; semver minor → 1.3.0).
- [ ] The `Keys` sample demonstrates the API (FR-17 coverage check), including the
  Ethereum-address derivation from a bare compressed key.

### FR-23 — Random-byte source (`IRandomSource`, issue #32)

**New.** Libraries built on NetCrypto draw random values of their own — SD-JWT salts, JWE
IVs, challenges. Before this FR each of them bound to the BCL
`RandomNumberGenerator` behind a seam of its own, against concept §1 ("no domain library ever
binds directly to … the .NET base class library") and, for credentials-dotnet, as a recorded
deviation from its own PRD. This FR gives them one abstraction in the foundation and the stack
one place to replace the generator. (Numbered 23 because FR-20…FR-22 are the CI requirements of
§5; it is a new primitive and is specified here with the others.)

"The platform CSPRNG" below means the generator behind the BCL `RandomNumberGenerator`: CNG on
Windows, OpenSSL on Linux, CommonCrypto on macOS.

**Surface** (namespace `NetCrypto`):

- `public interface IRandomSource { void Fill(Span<byte> destination); }`
- `public sealed class DefaultRandomSource : IRandomSource` — the platform CSPRNG. Stateless and
  thread-safe. It is the **only** place NetCrypto's own code calls `RandomNumberGenerator`.
- `public static class RandomSourceExtensions { public static byte[] GetBytes(this IRandomSource source, int count); }`
- `AddNetCrypto()` registers `IRandomSource → DefaultRandomSource` (FR-9). Code without a
  container constructs `DefaultRandomSource` directly.

**Rules:**

1. **Key generation always draws from the platform CSPRNG, never from an injectable source.**
   Apart from the `GetBytes` helper, no NetCrypto member takes or holds an `IRandomSource`.
   `DefaultKeyGenerator`'s three managed draws (the secp256k1 scalar and the ML-KEM-1024 and ML-DSA-87
   seeds) go through a `DefaultRandomSource` fixed in the class; the other five key types are generated
   inside the backends (NSec draws the Ed25519/X25519 seed from the BCL generator itself; the
   platform's elliptic-curve implementation generates P-256/P-384/P-521 keys). Replacing the
   `IRandomSource` registration therefore changes nothing about NetCrypto's key generation
   or ECDSA signing nonces. Reasons: an injectable generator on a
   key-generation path can weaken every key silently and its output cannot be validated
   (rule 3); and it would govern three of the eight key types while appearing to govern all of
   them. The supported ways to get a chosen key are `IKeyGenerator.FromPrivateKey` (a specific
   key) and `ICapableKeyStore.GenerateAsync` (a key generated inside a custody boundary).
   As shipped: `DefaultKeyGenerator` has no field that can be reassigned and a single
   parameterless constructor; none of the code its `Generate*` methods run inside NetCrypto
   invokes a delegate, calls through `IRandomSource`, or reads a static field that can be
   reassigned; its draw methods reference only members on a closed list; and `AddNetCrypto()`
   registers every provider by implementation type. Tests read the compiled code and the
   registrations to hold these (acceptance criteria below). **They are tripwires, not a proof.**
   Each one sees a kind of change — a new parameter, a hook, a call to another source — and each
   has known blind spots, stated in the criteria and listed with the mutants that survive them in
   the issue's plan file. What they cannot replace is review of any change to
   `DefaultKeyGenerator`. Adding an `IRandomSource` parameter, property or field — or any other
   way to supply randomness — to a NetCrypto type is a threat-model change that must be made in
   this FR first.

   **secp256k1 rejection is bounded.** A 32-byte value is a valid secp256k1 scalar unless it is
   zero or not below the group order (probability about 2^-127.65). `Generate(Secp256k1)` draws
   sixteen candidates in a single call, uses the first valid one, and throws
   `CryptographicException` if none is valid (probability about 2^-2042 with a working
   generator). The method is straight-line code — no retry loop, and no catch that could turn
   that failure into another draw or into a key — and it clears the candidates in a `finally`,
   so they are cleared even when the generator fails after writing some of them. The choice among
   candidates is a deterministic internal function over bytes
   (`CreateSecp256k1FromCandidates`), which is what makes it testable without any way to
   substitute the generator. This bounds rejection and nothing more: it does **not** detect a
   generator that has lost its entropy. One that repeats a valid value yields the same key every
   time, for secp256k1 and for every other key type, with no error.
   **An ML-KEM-1024 key is one draw of 64 bytes**, the seed `d ‖ z`, and **an ML-DSA-87 key is one draw of 32
   bytes**, the seed `ξ`. Every value is valid, so there is nothing to reject (FR-25, FR-26).
   **Post-quantum operations draw the same way (FR-24).** ML-KEM encapsulation and hedged ML-DSA
   signing each need 32 random bytes. `MlKem1024.Encapsulate` and `MlDsa87.Sign` check their input, then
   draw the bytes in one call through a `DefaultRandomSource` fixed in the class and hand them to a method
   that takes them as a parameter (the private `EncapsulateChecked`, and `SignWithRandomness`).
   `SignWithRandomness` and `EncapsulateWithRandomness`, which checks a key and calls `EncapsulateChecked`,
   are a way to supply randomness, allowed for one purpose: tests can fix the bytes, and so run
   published vectors through the code production runs. Nothing else in the assembly may call them or
   `EncapsulateChecked`, or call the backend operations the bytes go to. Calling one from anywhere
   else, or making one public, is a threat-model change to be made in this FR first.
   `BouncyCastlePostQuantumBackend` draws nothing itself.
2. **`GetBytes` belongs to NetCrypto, not to the implementation.** It is an extension method
   over the one-method interface, so it is the method that runs whenever the receiver is typed
   as `IRandomSource` — which is what a container hands out. (A class that declares an instance
   method of the same name, called through a variable of its own type, runs its own method; that
   is outside this contract.) It rejects a null source (`ArgumentNullException`, `source`) and a
   `count` that is negative or greater than `Array.MaxLength` (`ArgumentOutOfRangeException`,
   `count`) before allocating or calling the source (NFR-3: an oversized length parameter is
   input, and unguarded it leaks `OverflowException` / `OutOfMemoryException`). It then
   allocates a zero-initialised array itself and has the source fill it in a single `Fill` call
   over the whole length.
3. **NFR-6, as it applies to an injected source.**
   - *Trust boundary.* An `IRandomSource` is trusted, in-process code. The guarantees below hold
     for an implementation that stays within memory safety. One that uses the runtime's
     unverifiable facilities — for example `unsafe` code, platform invoke, runtime code
     generation, or the unsafe helper APIs (`Unsafe`, `MemoryMarshal`, `Marshal`, `GCHandle`);
     the list is not exhaustive — can read and write any memory in the process, the result array
     and every key included, and nothing a managed library does can prevent that. A copy through a scratch buffer does not move that boundary
     and is deliberately not made: it was built and attacked during this FR's adversarial pass,
     and such a source found the result array next to the scratch buffer at every size tried —
     in all but one of 3,200 draws on the small-object heap and in most draws on the
     large-object heap. It would have cost a second allocation and left a second copy of the
     drawn bytes to clear, for assurance that does not exist.
   - *Shape* is NetCrypto's: the result is never null and never the wrong length, and a byte the
     source leaves unwritten is zero, never leftover memory.
   - *Retained buffers* (NFR-6.3): the source sees the result only as a `Span<byte>`, for the
     duration of one call. Memory-safe code cannot store a span, so such a source cannot keep the
     array or change it after `GetBytes` returns — the compiler enforces what a defensive copy
     would.
   - *Identity* (NFR-6.2) does not apply: random bytes carry none.
   - *Content* **cannot be verified** — nothing distinguishes a CSPRNG's output from a
     counter's. NetCrypto applies no heuristic (an all-zero or unchanged-buffer check passes a
     source that writes `0x01` forever, and reports assurance that does not exist) and does not
     mix platform randomness into an injected source's output (that would defeat reproducing a
     published test vector, one of the seam's two purposes). This limit is the reason for rule 1.
   - An exception thrown by a source's `Fill` propagates unchanged — the same instance, whatever
     its type — under NFR-3's caller-supplied-code boundary, and no array is returned.
4. **No deterministic implementation and no global default ship.** A fixed-bytes source is a few
   lines in a consumer's test project; shipped in `src/` it is one registration away from
   production. `DefaultRandomSource` is the only implementation in the assembly and nothing
   extends the interface. There is no static, settable default: a process-wide hook could be
   replaced by any code, invisibly at the call site.
5. **Implementer contract** (stated in the interface's XML doc): write every byte of the
   destination or throw — never a partial fill; be safe for concurrent calls, because the source
   is a singleton; be a class, because a struct is copied each time it is converted to the
   interface and its state then does not advance from one `GetBytes` call to the next; be a
   CSPRNG outside test code.
6. **Synchronous only.** Both known consumers draw synchronously and a span cannot cross an
   `await`. A remote generator buffers or seeds a local one. An asynchronous member, if ever
   needed, goes on a derived interface so existing implementations stay source-compatible — and
   is a change to rule 4's "nothing extends the interface" to be made here first.
7. **Not covered:** uniform integers in a range, and the randomness the backends draw internally
   (rule 1).

**Acceptance criteria:**
- [ ] `DefaultRandomSource.Fill` overwrites every byte of destinations of 1, 7, 16, 32, 33, 4096,
  4097 and 100,000 bytes (asserted over repeated draws, with the false-failure probability
  stated in the test), leaves the bytes outside a slice untouched, and accepts an empty span.
- [ ] `GetBytes` returns exactly `count` bytes for 0, 1, 16, 32, 1024 and 4 MiB, and a different
  array instance on every call (checked at 1, 32, 2048 and 100,000 bytes).
- [ ] `GetBytes` negatives pin the parameter: null source → `ArgumentNullException` (`source`);
  `-1`, `int.MinValue`, `Array.MaxLength + 1` and `int.MaxValue` → `ArgumentOutOfRangeException`
  (`count`), with the source never called.
- [ ] With test-double sources: the source is asked once, for the whole length; a scripted
  source's bytes come back unaltered across two draws of different lengths; a source that writes
  nothing yields exactly `count` zero bytes even after freed memory has been filled with
  garbage; a source's exception — including `OperationCanceledException`,
  `ObjectDisposedException`, `ArgumentOutOfRangeException`, `CryptographicException`,
  `TimeoutException`, `OutOfMemoryException` and a type of the source's own — propagates as the
  same instance, with its stack trace still starting in the source, and nothing is returned.
- [ ] `GetBytes` allocates the array it returns and nothing else (measured on the calling
  thread's allocation counter at 4096 bytes and 1 MiB): no scratch buffer, so no second copy of
  the drawn bytes exists to be cleared.
- [ ] **Retained buffers (NFR-6.3):** `IRandomSource.Fill` takes a `Span<byte>` and nothing in the
  surface hands a source a `Memory<byte>`, an array or any other storable reference to the
  result (the public-API baseline is the check). No runtime test is claimed for this: that a
  span cannot be stored is a compile-time property of the language.
- [ ] NFR-4: eight dedicated threads released together, 100 operations each on one shared
  `DefaultRandomSource`, complete with correct lengths and pairwise-distinct output.
- [ ] **Isolation, behavioral:** with a constant-writing, call-counting `IRandomSource` registered
  before `AddNetCrypto()`: two keys of every `KeyType` generated through the resolved
  `IKeyGenerator` differ; every signing-capable key signs; key agreement runs; two ML-KEM encapsulations
  to one key differ, and so do two ML-DSA signatures of one message; a `CapableInMemoryKeyStore` built from
  the resolved services generates two different keys of every type — and the source records zero calls.
- [ ] **Isolation, structural** (tripwires for the direct routes, not a proof — a source carried
  in an `object` field or a delegate is invisible to a signature scan):
  - over every type and member of the assembly, public or not, the only constructor or method
    parameter, return type, property, field or type parameter that is `IRandomSource`, derived
    from it, or constrained to it is the `source` parameter of `RandomSourceExtensions.GetBytes`
    (the sealed `DefaultRandomSource` type is exempt: nothing can be substituted for it);
  - `DefaultRandomSource` is the only type in the assembly assignable to `IRandomSource`, and it
    is sealed, field-less and parameterless;
  - every field of `DefaultKeyGenerator` is `readonly` or `const`, it has one constructor with
    no parameters, and its one random-source field is a `static readonly DefaultRandomSource`.
    (A `readonly` field holding an array or other mutable object is not seen.)
- [ ] **Wiring** (read from the compiled IL): `DefaultRandomSource.Fill` is the only method in
  the assembly that calls `RandomNumberGenerator`, and it calls `RandomNumberGenerator.Fill` and
  nothing else; the only callers of `DefaultRandomSource.Fill` are the five **draw methods**,
  `DefaultKeyGenerator.GenerateSecp256k1`, `DefaultKeyGenerator.GenerateMlKem1024`,
  `DefaultKeyGenerator.GenerateMlDsa87`, `MlKem1024.Encapsulate` and `MlDsa87.Sign`; each of the last two is the only
  caller of the method it hands the bytes to, except that `EncapsulateWithRandomness`, which nothing in the assembly
  calls, also calls `EncapsulateChecked`; those two methods are the only callers of the backend operations that take
  the bytes; the only caller of `IRandomSource.Fill` is `RandomSourceExtensions.GetBytes`, and nothing in the
  assembly calls `GetBytes`; no method calls `System.Random`, except that
  `BouncyCastlePostQuantumBackend` constructs BouncyCastle's `SecureRandom`, which derives from it,
  around the bytes it was given (FR-24).
- [ ] **The draw methods, what they reference** (IL): each calls
  `DefaultRandomSource.Fill` from exactly one place and references
  only: the fixed source of its class, the one method it hands the bytes to
  (`CreateSecp256k1FromCandidates`, `RestoreMlKem1024`, `RestoreMlDsa87`, `EncapsulateChecked` or `SignWithRandomness`),
  for the last two the method that checks their input (`CheckedCopy` or `RequireSigningInput`),
  `DefaultRandomSource.Fill`, `CryptographicOperations.ZeroMemory`, span construction, conversion and
  `Clear`, and for `GenerateSecp256k1` members of
  the NBitcoin secp256k1 namespace. This catches a draw method that reaches for another source of bytes (a GUID, a
  timestamp, a hash code, reflection, `dynamic`). It does **not** constrain the method the bytes are
  handed to, which backend members are used, arithmetic, or whether any of it is used
  correctly.
- [ ] **The draw methods, their shape** (IL): each contains no backward branch (no loop), no
  exception clause other than `finally` (no catch or filter), and no array instruction.
  There is exactly one draw and one call to the method that takes the bytes,
  and both lie inside the `try` of the `finally` that clears them. This is what holds
  "one draw, no retry, a failure is never turned into a key" at the level of `Generate`; the
  helper is not held to a shape. A draw method that takes parameters calls the check of its input first,
  before the `try`, and has no branch before the draw. The `finally` clears the same local that the draw filled.
- [ ] **secp256k1 candidates** (deterministic, through `CreateSecp256k1FromCandidates` with chosen
  bytes): a rejected scalar — zero, the group order `n`, `n + 1`, `2^256 − 1` — followed by a
  valid one yields the valid one's key; the first valid candidate is used, not a later one; `1`
  and `n − 1` are accepted; fifteen rejected candidates followed by a valid sixteenth succeed;
  sixteen rejected candidates throw exactly `CryptographicException`, whose message, `Data` and
  inner exception carry no candidate bytes; a buffer of 0, 1, 15, 17 or 32 candidates, or one
  byte short or long, is refused with `ArgumentException` (`candidates`) — with more than
  sixteen, the only valid scalars are the extra ones; the candidates are cleared on success, on
  failure, and when a too-short or too-long buffer is refused; eight threads calling it at once
  each get the key for their own candidates. The tests write sixteen as a literal, so a changed
  candidate count or a changed loop over the candidates fails them. They do not show how many of
  the sixteen candidates `Generate` fills with random bytes: that rests on its single whole-buffer
  call to the source.
- [ ] `AddNetCrypto()` on an empty collection registers the default providers by
  implementation type as singletons. See FR-9 for the consumer registration acceptance criteria.
- [ ] No file under `samples/` references `RandomNumberGenerator` (a review-time `grep`; no test).
- [ ] **No swappable code on the key-generation path** (IL, following every call the
  generator's `Generate*` methods make inside the assembly): none of the code reached invokes a
  delegate, calls through `IRandomSource`, dispatches to an overridable NetCrypto method, or
  reads a static field that can be reassigned. This is what catches a hook that lives in another
  class, or one that only takes effect after some number of draws. One kind of interface call is allowed,
  from `MlKem1024` and `MlDsa87` to `IPostQuantumBackend`, because the same test shows that the instances key
  generation uses have a fixed backend: each `Default` is `static readonly`, and the only code in the
  assembly that creates an instance is the static constructor, over a new `BouncyCastlePostQuantumBackend`.
- [ ] **Key space:** for every `KeyType`, every byte position of the private key varies across
  128 generated keys; 1,500 generated secp256k1 keys are all
  distinct. (This shows a missing draw or one of 16 bits or fewer. No test here shows a
  larger shortfall: a key drawn from 24 or 32 bits passes.)
- [ ] No NSec/NBitcoin type in the new signatures (NFR-1); declared in
  `PublicAPI.Unshipped.txt` (additive; semver minor).
- [ ] The `Encryption` and `DependencyInjection` samples call the API on an `IRandomSource`-typed
  value (FR-17). The coverage script's substring match is satisfied by unrelated text for `Fill`
  and `GetBytes`, so this criterion is checked by reading the samples, not by the script alone.

### FR-24 — Post-quantum backend (issue #71)

**New, internal.** ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204), computed by
`BouncyCastle.Cryptography` 2.7.0 behind an internal seam. This FR chooses and tests the backend, and has no
public API of its own. The public API is FR-25 for ML-KEM-1024 and FR-26 for ML-DSA-87.

**Decision.** One managed backend for every supported RID. The alternatives:

| Option | linux-x64, linux-arm64 | win-x64 | osx-arm64, osx-x64 | Why not |
|---|---|---|---|---|
| **BouncyCastle (chosen)** | yes | yes | yes | |
| .NET 10's `MLKem` and `MLDsa` | with OpenSSL 3.5 or later | with a recent Windows 11 or Windows Server 2025 (below) | **no** | No support on macOS, and on the others it depends on the machine |
| A Rust library built here | yes | yes | yes | NetCrypto would again build and ship native libraries, which 3.0.0 removed (#151) |
| .NET where supported, BouncyCastle elsewhere | yes | yes | yes | Two implementations to keep consistent, for no gain in coverage. The seam leaves it possible later |

The .NET support is as [Microsoft documents it](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography)
for .NET 10, and was checked on macOS for issue #71. For Windows that page still says "Windows 11 Insiders
(Latest)". Microsoft has since [announced general availability](https://techcommunity.microsoft.com/t5/microsoft-security-community/post-quantum-cryptography-apis-now-generally-available-on/ba-p/4469093)
in Windows 11 24H2 and 25H2 and Windows Server 2025, with the November 2025 update. Neither was checked on
Windows here. Older Windows versions have no support. The evidence for BouncyCastle is the CI matrix of
FR-20, which runs the vectors on each of the five RIDs.

**Rules:**

1. **Seam.** `IPostQuantumBackend` has six operations: for each algorithm, derive the public key, and
   encapsulate and decapsulate or sign and verify. They take spans and return arrays. `MlKem1024` and
   `MlDsa87` are its only callers and are what #72 and #70 build on. All of it is internal.
   `BouncyCastlePostQuantumBackend` is the only type that names a BouncyCastle type.
2. **Private keys are seeds.** 64 bytes for ML-KEM, `d ‖ z` in that order; 32 bytes for ML-DSA. The
   expanded private keys are never accepted or returned. ML-DSA is pure, with a context of at most 255
   bytes. HashML-DSA and an externally computed µ are not offered.
3. **Input is checked before random bytes are drawn and before the backend runs (NFR-3).** So a caller's
   mistake is reported as one even when the platform generator fails. A wrong length is a parameter-named
   `ArgumentException`. So is an encapsulation key with a coefficient that is not below 3329 (the FIPS 203
   §7.2 modulus check), which NetCrypto checks itself on a private copy that it then uses.
   `MlKem1024.IsValidPublicKey` makes the same check without encapsulating. Keys are named `privateKey` and
   `publicKey`, so that the public API can let these exceptions through. A signature of the wrong length is
   not valid: `Verify` returns `false`.
4. **Decapsulation does not report a bad ciphertext.** FIPS 203 requires a pseudorandom secret for a
   ciphertext that was changed or made for another key (implicit rejection). The caller finds out when the
   two sides' secrets differ.
5. **A backend failure is a typed error.** Because the input has been checked, any exception from the
   backend is its own failure. It becomes a `CryptographicException` with the original inside, whatever its
   type, including a missing or mismatched BouncyCastle assembly. An exception from the platform generator
   reaches the caller unchanged; `RandomNumberGenerator` throws `CryptographicException`. `Verify` throws in that case; it does not
   answer `false`. A result of the wrong length is a `CryptographicException` too, and a shared secret that
   comes with it is cleared. **Beyond its length, a result is trusted.** The backend is fixed in the code
   like NSec and NBitcoin, and is not an injected provider, so the rest of NFR-6 does not apply: a signature
   is not verified before it is returned, a derived key is not range-checked, and returned arrays are not
   copied.
6. **No availability probe.** BouncyCastle is managed code and is present wherever NetCrypto is, so there is
   no platform to probe for. Nothing falls back to another algorithm. A later backend that only some
   platforms have would need a probe, added here first.
7. **Randomness** comes from the platform generator through FR-23 rule 1. BouncyCastle receives it through a
   generator that hands out the 32 bytes once, in one piece, and throws if asked for anything else. A
   result made without asking for them is refused. So a release that asked for another amount, or did not
   ask, fails. What BouncyCastle then does with the bytes is not checked at run time; the vectors show it
   for 2.7.0.
   BouncyCastle's own generator is never used. Signing is hedged: 32 fresh bytes go into every signature.
8. **Memory.** NetCrypto clears the seed copies and random bytes it makes, and a shared secret when the
   operation that made it fails. Its copy of an ML-DSA seed is pinned, because BouncyCastle makes none of its own.
   **BouncyCastle's own copies stay
   in memory, and it offers no way to clear them:** the expanded private key, its copies of an ML-KEM seed
   and of the random bytes, and the secret polynomials and hashes computed on the way, among them the shared
   secret. They remain on the
   heap until the garbage collector reuses the memory, and some remain on the stack until it is overwritten.
   An expanded private key is as good as the seed. Generating or importing a key,
   each decapsulation and signature, and `ToPrivateJwk` of an ML-DSA-87 pair expand the key again, and each leaves
   at least one more copy. FR-18's guarantees do not extend to these.

**What a consumer gets.** One more assembly of 5.2 MB, which takes a minimal published app from 18.0 MB to
23.1 MB. Trimming and Native AOT work without new warnings: an app that does not use the seam keeps none of
it, and a trimmed app that does keeps 0.24 MB. The dependency is a minimum, so an application can also run a
later version than the one reviewed here. The legacy `Portable.BouncyCastle` package can stay, because
NetCrypto does not expose the types both packages define.

An application that already uses an older `BouncyCastle.Cryptography` can fail to restore, or can keep the older
version (tried with SDK 10.0.405):

| The application has | Result |
|---|---|
| A direct reference to an older version | Error NU1605 |
| The same, with central package management and transitive pinning | **No error and no warning: it runs on the older version** |
| An older central version with transitive pinning, and no direct reference | Error NU1109 |
| Another package whose range includes 2.7.0, such as `2.6.2` (a minimum) | 2.7.0, no warning |
| Another package whose range excludes 2.7.0, such as `[2.6.2]` or `[2.6.2,2.7.0)` | Error NU1107, or 2.7.0 with warning NU1608 |

In the first three cases the consumer must move to 2.7.0 or later. In the second, NuGet does not say so, and
NetCrypto was not reviewed or tested with an older version.

In the last two, the consumer has to check the range the other package supports. If that range excludes 2.7.0,
the reference nearest to the application decides and, at equal depth, the one listed first: the result is
NU1107 if that is the excluding range, and NU1608 otherwise. A direct `PackageReference` to 2.7.0 turns NU1107 into NU1608; a
central version alone does not. NU1608 is an error with `TreatWarningsAsErrors`, and it means that the other
package runs on a version its author did not allow.

The timing and FIPS 140-3 review is in the appendix
[Post-quantum backend review](#appendix--post-quantum-backend-review).

**Acceptance criteria:**
- [ ] The NIST ACVP cases for the two parameter sets pass on every RID in FR-20: ML-KEM-1024 key generation
  (25), encapsulation (25), decapsulation (10, five with implicit rejection), encapsulation-key check (10)
  and decapsulation-key check (10); ML-DSA-87 key generation (25), signing (15 deterministic, 15 hedged) and
  verification (15, twelve of which must fail). The fixture record states the sources and the groups left
  out, and the SHA-256 of each fixture is checked.
- [ ] Every input length is refused when short, long or empty, with its parameter named. Each of the 1,024
  coefficients of an encapsulation key is refused at 3329 and 4095 and accepted at 3328, with a backend that
  accepts everything. Refusing a public key or a ciphertext of 1,048,576 bytes allocates less than 16 KB.
- [ ] With a platform generator that fails, seeds of 0, 31 and 33 bytes name `privateKey` through both `Sign`
  overloads, a context of 256 bytes names `context`, and public keys of 0, 1567 and 1569 bytes, and one with a
  coefficient of 3329, name `publicKey` through `DefaultKemProvider`. With a valid key, the caller gets the
  generator's `CryptographicException`, with no inner exception, through the providers and `KeyPairSigner`. The
  reference store, and a `KeyInstanceSigner` over it, give `KeyStoreException` with `Unavailable` and that exception inside. The tests run a copy of the built assembly in which only the
  body of `DefaultRandomSource.Fill` is changed.
- [ ] A changed ciphertext, and another key's ciphertext, give `SHAKE256(z ‖ c)`.
- [ ] With failing and wrong-length test doubles, every operation throws `CryptographicException`, and a
  secret returned with a refused result is zeros afterwards. Every operation does the same with the
  BouncyCastle assembly missing.
- [ ] Two encapsulations to one key, and two signatures over one message, differ, and each of the 32 random
  bytes varies over 128 operations. A result made without asking for those bytes is refused. A signature
  is refused for another key, message or context, and when its
  hint is encoded another way.
- [ ] No member, signature, local or instruction outside `BouncyCastlePostQuantumBackend` uses a BouncyCastle
  type, and the backend itself uses only a closed list of them. Nothing but `MlKem1024` and `MlDsa87`
  reaches the seam, and they reach it only through the interface (read from the compiled assembly).
- [ ] A project that references NetCrypto can declare a type with the full name of a BouncyCastle type without
  a compiler warning.
- [ ] `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt` name none of the types of this FR.

### FR-25 — ML-KEM-1024 key encapsulation (issue #72)

**New.** The public API for ML-KEM-1024 (FIPS 203), over the FR-24 backend. Other parameter sets, hybrids
(#152) and a JWK (#153) are not offered.

**Surface:**

- `KeyType.MlKem1024 = 8`, multicodec `mlkem-1024-pub` (`0x120d`).
- `IKemProvider` with `Encapsulate(keyType, publicKey)` and `Decapsulate(keyType, privateKey, ciphertext)`,
  `DefaultKemProvider`, and the result class `KemEncapsulation`.
- `KeyStoreOperation.Decapsulate = 8`, `KeyStoreAlgorithms.MlKem1024` (`ml-kem-1024`),
  `KeyDecapsulateRequest` and `ICapableKeyStore.DecapsulateAsync` (FR-7b).

| | Public key | Private key | Ciphertext | Shared secret |
|---|---|---|---|---|
| Bytes | 1568 | 64, the seed `d ‖ z` | 1568 | 32 |

**Rules:**

1. **The private key is the seed.** FIPS 203 §7.1 allows storing it and expanding it again. The expanded key
   (3168 bytes) is never accepted or returned.
2. **Input.** The key type is checked first, and one that is not a KEM names `keyType`. A wrong length names
   `publicKey`, `privateKey` or `ciphertext`. A public key with a coefficient of 3329 or more (FIPS 203 §7.2) names
   `publicKey`, in `Encapsulate` and `FromPublicKey`, and makes `IsValidEcPoint` return `false`. **Nothing else about a
   public key is refused.** FIPS 203 allows keys, such as 1568 zero bytes, for which anyone who sees the ciphertext
   can compute the secret. There are more of them than one check could name, so the caller has to know whose key it
   is, and the docs of `Encapsulate`, `FromPublicKey` and `IsValidEcPoint` say so.
3. **A wrong ciphertext is not an error.** One of the right length that was changed, or made for another key,
   gives 32 bytes that have nothing to do with the sender's secret. FIPS 203 §6.3 forbids telling anyone that this
   happened, so neither the provider nor a store may report it, in an exception, a log or any other way. The caller
   finds out when an authenticated step that uses the secret fails: an AEAD tag, or key confirmation (SP 800-227).
   The docs also say that a public key passed as the ciphertext has the right length and is not detected.
4. **Who owns the secret.** The caller, who clears it. `Decapsulate` and `DecapsulateAsync` return a new array.
   `KemEncapsulation` holds the two arrays it was given, and clearing what `GetSharedSecret()` returns clears the only
   copy it has. The secret is behind a method, not a property, so that serializing the object, or a logger that
   writes an object's properties, does not write it. The class is not disposable: disposing it while a cipher still
   holds the array would leave that cipher with an all-zero key and no error. Clearing is best effort: the array is
   not pinned, so the garbage collector may have moved it and left the old bytes.
5. **No parameter supplies randomness.** FIPS 203 §6 keeps the internal interfaces away from applications. Whoever
   knows the random bytes of an encapsulation knows its secret. FR-23 rule 1 governs how they are drawn.
6. **Backend failures.** `CryptographicException` from the provider, as FR-24 rule 5 says.
7. **Key stores.** `DecapsulateAsync` checks, in this order: the request, its alias and instance id, store
   disposal, the algorithm, the capability, the ciphertext's length, and cancellation. Then, under the lock, it
   checks disposal and cancellation again, the key, and that the key's type matches the algorithm. All that is left
   is its own call into the library's ML-KEM code. If that call fails, the error is `Unavailable` with the original
   inside, whatever its type, because nothing in it can be denied, throttled or cancelled, and the request has passed
   every check. This is a rule for the reference store only. Another store reports each failure as FR-7b rule 10
   says: one with a remote backend keeps `AccessDenied`, and `Throttled` with its `RetryAfter`, and a key that it
   finds missing or replaced only when it calls the backend is still `KeyNotFoundException`. No store can verify
   the secret beyond its length (FR-7b rule 11).
8. **The reference store runs the library's own ML-KEM code**, as it does for `SignDigest`, and reads the stored
   seed in place. It gives that code its own copy of the ciphertext and returns the secret without copying it (NFR-6
   rule 3). An `IKemProvider` that an application registers does not reach it, and its docs say so. An
   application with a KEM module of its own writes a store over it.
9. **Text form.** `MultibasePublicKey` is base58btc, 2145 characters starting with `z`. The W3C has not chosen a
   base for ML-KEM ([w3c/cid#179](https://github.com/w3c/cid/issues/179)), so this string may change in a later
   version, and did:key does not define ML-KEM. The docs say to compare `PublicKey`, not to publish the
   string as a `did:key`, and to keep it rather than read the property in a loop, because encoding it takes
   milliseconds.

**Acceptance criteria:**
- [ ] `Generate`, `FromPrivateKey` and `FromPublicKey` give a 1568-byte public key, and a 64-byte private key where
  there is one.
- [ ] `Encapsulate` returns a 1568-byte ciphertext and a 32-byte secret, and `Decapsulate` recovers that secret. Two
  calls with one key give different ciphertexts and secrets.
- [ ] Private keys of 0, 32, 63, 65 and 3168 bytes name `privateKey`. Ciphertexts of 0, 1088, 1567 and 1569 bytes name
  `ciphertext`. Public keys of 0, 32, 1184, 1567, 1569 and 1665 bytes name `publicKey`.
- [ ] A coefficient of 3329 or 4095, in the first, second or last place, is `ArgumentException(publicKey)` from
  `Encapsulate` and `FromPublicKey`, and `false` from `IsValidEcPoint`. 3328 is accepted.
- [ ] A public key of 1568 zero bytes is accepted, and a test computes the secret from its ciphertext alone.
- [ ] A changed ciphertext, and a public key passed as the ciphertext, give `SHAKE256(z ‖ c)` with no exception, from
  the provider and from the store. Each is decapsulated twice, and both results are that secret.
- [ ] Wycheproof's ML-KEM-1024 file (commit, hash and license in the fixture's record) has 202 cases, and all of them
  run through the provider: 162 valid, 31 of them implicit rejections, 20 with a ciphertext of the wrong length
  and 20 with a seed of the wrong length. The first 182 also run through the store. The last 20 cannot: the key
  generator refuses the seed, so there is no key to store. The NIST key-generation cases also run through the
  public generator.
- [ ] `DecapsulateAsync`: the store advertises the operation for ML-KEM-1024 only, with the bound 1568. A ciphertext of
  another length is `ArgumentException(request)` for a key that does not exist. An id that is not advertised and a
  key of another type are `Unsupported`, and nothing is decapsulated. An unknown alias and a stale instance are
  `KeyNotFoundException`. The ciphertext is read once and the seed in place.
- [ ] With a failing test double in place of the ML-KEM code that the reference store calls, every exception type is
  `Unavailable` with a null `RetryAfter`, a cancellation and a disposal it invents included. So is a secret of 0, 31
  or 33 bytes, which is then zeros. This holds for that internal call only, not for other stores (rule 7).
- [ ] Cancellation and disposal before the call, and while it waits for the lock, behave as in FR-7b.
- [ ] A `Decapsulate` capability without an algorithm id is refused, by constructor and by `with`.
- [ ] `JsonSerializer.Serialize` of a `KemEncapsulation`, also with fields included, has the ciphertext and not the
  secret. `ToString()` has neither.
- [ ] `Multikey.TryDecode` reads `MultibasePublicKey` back. Every JWK conversion refuses the type (FR-8).
- [ ] A store outside the assembly compiles with a `DecapsulateAsync` that throws `Unsupported`, and advertises no such
  capability.

### FR-26 — ML-DSA-87 signatures (issue #70)

**New.** The public API for ML-DSA-87 (FIPS 204), over the FR-24 backend. It is one more key type of the existing
signing API, with no interface of its own. Other parameter sets, HashML-DSA and hybrids (#152) are not offered.

**Surface:**

- `KeyType.MlDsa87 = 9`, multicodec `mldsa-87-pub` (`0x1212`), through `ICryptoProvider.Sign` and `Verify`,
  `IKeyGenerator` and `KeyPairSigner`.
- `KeyStoreAlgorithms.MlDsa87` (`ml-dsa-87`), through `ICapableKeyStore.SignAsync` and `KeyInstanceSigner` (FR-7b).
- An `AKP` JWK (FR-8).

| | Public key | Private key | Signature |
|---|---|---|---|
| Bytes | 2592 | 32, the seed `ξ` | 4627 |

**Rules:**

1. **The private key is the seed.** FIPS 204 §3.6.3 allows storing it and expanding it again. The expanded key
   (4896 bytes) is never accepted or returned. 32 bytes are also a private key of other types, and the bytes do not say
   which. `IKeyGenerator.FromPrivateKey` says so in its docs, and says not to use the same bytes for keys of two types.
2. **Pure ML-DSA with an empty context, and no option to change it.** RFC 9964 §5 requires an empty context for JOSE and
   COSE. A signature made elsewhere with a context does not verify here. A context can be added later without a
   breaking change.
3. **`DefaultCryptoProvider` signs in the hedged mode** (FIPS 204 §3.4): 32 fresh bytes go into every signature, so two
   signatures of one message differ. FR-23 rule 1 governs how they are drawn. Another provider or store may sign
   deterministically, and its signatures are as valid. So a caller relies neither on equal signatures nor on different ones.
4. **What `Verify` answers.** `false` for any signature that does not verify, one of another length included.
   `ArgumentException(publicKey)` for a key that is not 2592 bytes, as for Ed25519: the caller has the wrong key, and
   the signature was never looked at. FIPS 204 §3.6.2 returns `false` for both lengths, so this differs from it on
   purpose. `CryptographicException`, **never `false`**, when the backend fails, because then nobody knows whether the
   signature is valid (FR-24 rule 5).
5. **A public key is checked for length only.** FIPS 204 Algorithm 23 decodes every 2592 bytes to a key. So a key from
   another party can be one that nobody can sign for, **or one that everybody can**: when the `t1` part is zero, as in a
   key of 2592 zero bytes, a valid signature takes no private key, and the same holds for 2592 bytes of `0xFF`. `Verify`
   answers `true` for such a signature, as FIPS 204 and Wycheproof (`ZeroPublicKey`) require, and the library does not
   refuse the key. The docs of `FromPublicKey`, `IsValidEcPoint` and `ExtractPublicKey` say so, and the README says to
   accept a key because of where it came from.
6. **`EcdsaSignatureFormat` is ignored**, as for Ed25519. An undefined value is still refused (FR-3).
7. **Key stores.** The store and `KeyInstanceSigner` check the length, exactly 4627 bytes, and then the signature, as for
   every other `Sign` id (FR-7b rule 11). The reference store's bound for the data stays 1 MiB. ML-DSA-87 signs
   the data itself, so an application with more to sign signs a digest of it and says so in its protocol.
8. **Text form.** `MultibasePublicKey` is base64url, 3460 characters starting with `u`, because did:key v0.9 requires that
   base for this key type. `Multikey.TryDecode` refuses the same key in base58btc.
9. **JWK.** RFC 9964: `kty` is `AKP`, `alg` is `ML-DSA-87` and required, `pub` is the public key, and `priv` is the seed.
   There is no `crv`, `x` or `d`. `ExtractPublicKey` requires `pub` to be exactly 3456 characters, the length of 2592
   bytes in unpadded base64url, before it decodes it, because the sender chooses how long the text is and decoding
   copies it. `ToPrivateJwk` derives the public key from the seed and refuses a pair whose public
   half is another one, naming `publicKey`, because RFC 9964 §7.4 warns that using such a JWK can expose the private key.
   `ExtractPublicKey` ignores `priv`, as it ignores `d`. It reads `alg` only when `kty` is `AKP`, so its docs say to
   trust the returned key type and not the JWK's `alg`.

**Acceptance criteria:**
- [ ] `Generate`, `FromPrivateKey` and `FromPublicKey` give a 2592-byte public key, and a 32-byte private key where there
  is one. The NIST key-generation cases also run through the public generator.
- [ ] Signatures are 4627 bytes and verify through `DefaultCryptoProvider` with both `EcdsaSignatureFormat` values,
  `KeyPairSigner`, the reference store and `KeyInstanceSigner`. Two signatures of one message differ on each path.
- [ ] `Verify` returns `false` for signatures of 0, 64, 3309, 4626 and 4628 bytes, for a changed signature, message or key,
  and for a signature made with a context.
- [ ] Public keys of 0, 1952, 2591 and 2593 bytes name `publicKey` in `FromPublicKey`, and in `Verify` whether the
  signature's length is right or not. Private keys of 0, 31, 33, 64 and 4896 bytes name `privateKey`.
- [ ] A signature made without any private key verifies under a key of 2592 zero bytes, which every public path
  accepts (rule 5). The test states what FIPS 204 requires; it is not a goal.
- [ ] With the BouncyCastle assembly missing, generating, signing and verifying throw `CryptographicException`.
- [ ] All 241 cases of Wycheproof's ML-DSA-87 verification file (commit, hash and license in the fixture's record) run
  through the provider. The 234 without a context get the published answer, where a refusal is an exception for the
  four with a key of the wrong length (rule 4). The seven with a context are refused, the two valid ones included.
  No case reaches a key store: a store only signs, and the file has no private keys.
- [ ] The reference store signs messages of 0 bytes, 1 byte and 1 MiB, its bound.
- [ ] A provider's or store's result that is `null`, of 0, 4626 or 4628 bytes, or that does not verify, is `Unavailable`
  from the reference store and `CryptographicException` from `KeyInstanceSigner`.
- [ ] `KeyInstanceSigner` refuses an info whose public key is 2591 or 2593 bytes, naming `info`.
- [ ] `MultibasePublicKey` is 3460 characters starting with `u`. `Multikey.TryDecode` reads it back and refuses the same
  key as `z…`.
- [ ] The public JWK has `kty`, `alg` and `pub` and nothing else, and the private one adds `priv`. RFC 9964's ML-DSA-87
  example (appendix A): its seed gives its public key and its JWK, that JWK parsed from JSON is read, and its JWS
  signature verifies.
- [ ] `ExtractPublicKey` names `jwk` for an `AKP` JWK whose `alg` is missing, empty, `ML-DSA-65`, `ML-KEM-1024` or
  `ml-dsa-87`, and for a `pub` that is missing, malformed, padded, or 2591 or 2593 bytes. The message for a `pub` that
  is not 3456 characters gives its length and not its text. A `pub` of 3456 characters that are not all base64url is
  refused by the strict decoder. Refusing a `pub` of 1,048,576 characters allocates less than 16 KB.
- [ ] `ToPrivateJwk` refuses a pair whose halves do not match, naming `publicKey`, and returns no JWK.

---

## 4. Non-functional requirements

### NFR-1 — Public API hygiene (backend isolation)

No type from `NSec.*`, `NBitcoin.*` or `Org.BouncyCastle.*` in any public signature. (`Microsoft.IdentityModel.Tokens.JsonWebKey` and `NetCid` types are the sanctioned exceptions.)

**Acceptance criteria:**
- [ ] Public API surface is captured with `Microsoft.CodeAnalysis.PublicApiAnalyzers` (`PublicAPI.Shipped.txt` committed); CI fails on undeclared surface changes.
- [ ] A test reflects over the public surface and asserts no parameter/return/property type originates from the forbidden assemblies.

### NFR-2 — Serialization
Any JSON handling uses `System.Text.Json` (or `Microsoft.IdentityModel.Tokens` 8.x). **AC:** dependency-graph check from AC-1.
A `KeyPair` has no JSON form (FR-1), and no other type writes a secret it holds (FR-1, FR-25 rule 4).

### NFR-3 — Input validation
Every public method validates lengths/nulls and throws `ArgumentException`/`ArgumentNullException` with the parameter name before any crypto operation. An `ArgumentException` for a value the method does not support, such as a key type the operation cannot use, a JWK `kty` or `crv`, or an unknown multicodec, also names a parameter; its `ParamName` is never `null` (issue #113). A wrong-length raw key/scalar handed to a backend (NSec, NBitcoin, platform EC import) must surface as a **parameter-named `ArgumentException`**, never a leaked backend type; the fuzz-lite suite carries **no** "known deviation" allow-list, and any non-contract exception fails it rather than being pinned.

**Caller text in exception messages (issue #139).** A message NetCrypto builds never repeats
caller-supplied text that the method has not matched against a supported name or validated. An
unsupported JWK `kty` or `crv`, or an unsupported HKDF `HashAlgorithmName`, is reported by naming
the supported values, never by repeating it, and there is no truncate-and-escape sanitizer. Such
text often comes from another party (a JWE `epk`, a DID document, a JWKS): repeated, it would let
the sender choose the length of every log entry that records the exception and put CR, LF, NUL or
ESC into it. A message may carry fixed text, a name the input matched, lengths, counts, and enum
or codec values. Key-store identifiers (aliases, instance, operation and algorithm ids) may appear
in messages, including an algorithm id the store does not support, because they are validated
before any message repeats them: at most 512 characters (an alias in `CapableInMemoryKeyStore`: 512
UTF-8 bytes), with no control characters and no unpaired surrogates (FR-7b rule 12 gives the reason
for the surrogate rule). An exception raised by caller-supplied code, such as an injected store or
provider, keeps that code's own message when NetCrypto passes it on or wraps it as
`InnerException`.

**NIST point normalization.** Before compressing a fixed-width uncompressed P-256, P-384
or P-521 key, validate its complete affine point against the stated curve. An invalid
uncompressed point fails with `ArgumentException(publicKey)` (FR-19, issue #129).

**Key types without a SEC1 point in the point predicate.** `IsValidEcPoint` throws
`ArgumentNullException(rawKey)` for Ed25519, X25519, ML-KEM-1024 and ML-DSA-87. For Ed25519, X25519 and ML-DSA-87
it tests the encoding length of non-null inputs. The result is `true` for 32 bytes, or 2592 for ML-DSA-87, and
`false` for other lengths. For ML-KEM-1024 it is
`true` for 1568 bytes whose coefficients are all below 3329, and `false` for anything else (FR-25). The SEC1
branches treat null as a failed point check, preserving their existing predicate contract
(FR-6, FR-19 and issue #59). For the SEC1 types the predicate accepts only FR-19's
grammar, so a hybrid encoding is `false` (issue #138). A key type outside the enum is a fault in
the call, not an answer about the bytes: `IsValidEcPoint` and `IsValidKeyLength` throw
`ArgumentException(keyType)` for it, never `false` or `true`. `IsValidEcPoint` checks the key type
before it reads `rawKey`, so this holds for a `null` key too (issue #78, FR-1).

**One accepted encoding, and what is still not unique (issue #83).** Code that compares keys or
signatures as bytes or text (deny lists, key pinning, replay caches, deduplication, RFC 7638 JWK
thumbprints) needs to know which spellings NetCrypto accepts. Since 2.0.0 it accepts one spelling
of each of these:

- An EC JWK's `x` and `y` must be the curve's full coordinate width (FR-8), in unpadded base64url
  whose unused bits are zero, so two EC JWKs that `ExtractPublicKey` accepts for the same point
  carry the same `x` and `y` strings. `ToPublicJwk` writes that form.
- A NIST-curve DER signature is accepted by `Verify` only as the DER encoding of its `(r, s)`
  (FR-3).
- `NetCid.Multikey.TryDecode` reads one string per key: the one `MultibasePublicKey` writes for a
  key in the compressed form the key model stores (FR-1).
- An ML-KEM-1024 public key is accepted only with every coefficient below 3329, so a coefficient has one
  accepted value (3.0.0, FR-25).
- An ML-DSA-87 JWK's `pub` must be 2592 bytes in unpadded base64url, 3456 characters. Every 2592 bytes are a different public key,
  and that length leaves no unused bits (3.0.0, FR-26).

It also no longer accepts the hybrid spelling (`0x06`/`0x07`) of a secp256k1 public key in
`Verify`, `ToUncompressed` and `IsValidEcPoint` (FR-3, FR-19), which leaves the compressed and
uncompressed spellings listed below.

Still more than one accepted spelling, by specification or by design:

- Every ECDSA key type (P-256, P-384, P-521 and secp256k1) accepts `(R, S)` and `(R, n − S)`
  (FR-3): P-256, P-384 and P-521 in both signature formats (DER and IEEE P1363), and secp256k1 in
  its only format, 64-byte compact `R‖S`, under either `EcdsaSignatureFormat`.
- A P-256, P-384, P-521 or secp256k1 public key is accepted both compressed and uncompressed by
  `Verify`, `ToUncompressed` and `IsValidEcPoint`, and the NIST curves also by `DeriveSharedSecret`.
- ML-DSA-87 signatures are hedged, so a signer can make any number of valid signatures of one message (FR-26).
- Ed25519 and X25519 public keys are checked for length only (above), and RFC 7748 masks bit 255 of
  an X25519 public key, so two 32-byte strings give the same shared secret.
- `NetCid.Multibase.Decode` reads one key from four bases under six prefixes (`z`, `b`, `B`, `k`,
  `K`, `u`), with base32 and base36 bodies in any case, mixed case included.

So replay protection binds to the signed message (a nonce, `jti` or digest), never to signature
or key bytes, and keys are compared only after decoding to one canonical form: for an EC key,
`NormalizeToCompressed` and then `IKeyGenerator.FromPublicKey`, which accepts only a valid
compressed SEC1 point; for a multibase key, `Multikey.TryDecode` and then `FromPublicKey`; for a
JWK, `ExtractPublicKey`, which returns the compressed point.

**Caller-callback exception boundary.** A higher-order public method does not translate an
exception that escapes execution of a caller-supplied delegate unless that method explicitly
says otherwise. This includes exceptions raised by code or dependencies the delegate itself
invokes: the API cannot and must not guess which internal call inside caller code was intended.
The same exception instance propagates. This is a narrow execution-boundary carveout, not a type
allow-list: exceptions raised by NetCrypto or its dependencies outside the delegate call still
follow the rules below, and security postconditions such as single-use latching and zeroization
must hold even when the callback throws.

**Negative coverage spans three input families**, not one. Every public method that parses caller bytes carries at least one test from each applicable family:

- **(a) Absent** — null, empty.
- **(b) Wrong-shape** — wrong length, oversized, non-multiple-of-block.
- **(c) Structurally-valid-but-semantically-wrong** — a structurally valid base64 string that is not valid base64url; an off-curve point that still parses; a coordinate that is on-curve by value but left-zero-trimmed in length; a high-S signature; an oversized length *parameter*. **This is where the defects hide**, because (a) and (b) usually fail fast in obvious ways. All-zero buffers are a specific blind spot: for P-256, `x = 0` decompresses to a *valid* point, so a zero-filled "bad key" silently takes the happy path.

**Forbidden leaked exception types** originating in NetCrypto or one of its dependencies outside a caller-supplied delegate call, from any public method on any input: `IndexOutOfRangeException`, `NullReferenceException`, `System.FormatException`, `OverflowException`, `KeyNotFoundException` (where not the documented contract), and any backend or platform type (a platform `CryptographicException` from EC import). All must become `ArgumentException`/`ArgumentNullException` with the parameter name — or a documented `false` for verify-style methods. `CryptographicException` is reserved for genuine crypto failures and must **not** double as the catch-all for malformed input. The caller-callback boundary above is the only general exception: anything escaping delegate execution is propagated, not "leaked" by NetCrypto.

**Acceptance criteria:**
- [ ] Per-primitive negative tests exist (each FR above includes them).
- [ ] A shared fuzz-lite test drives all three families across the public surface — including non-zero random and "valid-encoding-of-invalid-value" buffers, not only nulls and zeros — with no allow-list.
- [ ] Assertions pin the parameter (`WithParameterName(...)`), not merely "threw something in a set". A broad pass condition certifies far less than it appears.
- [ ] The suite runs on **every leg** of FR-20. Backend failure types are platform-specific (the macOS EC import exception differs from Windows and Linux), so "in contract on one platform" is not acceptance.

### NFR-4 — Determinism and thread safety
All `Default*` providers and static classes are stateless/thread-safe. **AC:** a parallel test (≥ 8 threads × 100 ops on one shared provider instance, mixed key types) completes without error and with valid outputs.

### NFR-5 — XML documentation
`GenerateDocumentationFile=true`; CS1591 (missing XML doc) treated as error. **AC:** build passes with that setting.

### NFR-6 — Trust-boundary integrity

Applies to every type that **delegates across a trust boundary** — a key store, an HSM or cloud KMS, an injected `ICryptoProvider` — and especially to one that caches metadata about the delegated-to entity behind a long-lived handle. FR-12b and FR-7b rule 11 specify this concretely for `KeyInstanceSigner` (and, until 2.0.0, `KeyStoreSigner`); the requirement is general, and any new delegating type inherits it.

Validating *input* certifies input handling, not boundary integrity. A delegating type must additionally:

1. **Validate backend output as strictly as backend input.** A backend may return a structurally invalid or wrong-but-well-formed result for a perfectly valid request. Check shape, length, and range on the return path before handing the value to the caller — a non-nullable, contractually-sized API must not become a passthrough for whatever the provider produced.
   **One member does not meet this today: `KeyPairSigner.SignAsync`.** It returns a copy of whatever the
   injected `ICryptoProvider` returned. Two different checks are missing:
   - *The shape of the result.* A result that is `null`, empty or of the wrong length for the key type
     reaches the caller. Checking this would be cheap, and no reason for leaving it out is recorded.
   - *The signature.* A result of the right shape that does not verify under `PublicKey` reaches the caller
     too. `ISigner` does not promise a verified signature, and the check would cost a verification per
     signature.

   Both gaps are older than issue #155, which copies buffers and changes neither. Whether to add either check is
   an open question. Until it is settled, a test pins the present behavior, and a caller that injects a
   provider it does not trust to return a valid signature checks the result itself or signs through
   `KeyInstanceSigner`, which makes both checks.
2. **Assert advertised identity matches produced output.** For any type that both advertises an identity and produces identity-bearing output (a recoverable signature literally encodes its signer), recover the identity from the output and compare it to the advertised one before returning; mismatch is a `CryptographicException`. This is what makes **state mutation under a live handle** — deleting an alias and recreating it with a different key — detectable rather than silent identity confusion.
3. **Hold defensive copies in both directions.** A wrapper that caches identity bytes clones its constructor input and keeps that snapshot separate from any memory it exposes. A wrapper that must verify the original request after the backend returns needs *two* copies — a private verification snapshot and a separate copy handed to the backend — because a backend can recover and mutate the backing array of a `ReadOnlyMemory<byte>` it was given.
   `CapableInMemoryKeyStore` gives its injected providers a call-scoped private-key copy for
   signing and key agreement, and `KeyPairSigner` applies the same rule to signing.
   Signers created by a store delegate through its protected signing path. Each wrapper wipes the
   copy on return or exception. Providers are trusted with the secret's
   contents. Before copying or invoking a provider, both wrappers require the raw private-key
   length for the declared type (P-384: 48 bytes, P-521: 66 bytes, every other type that signs or agrees: 32).
   For a supported operation, a length mismatch raises `KeyStoreException(Unavailable)` on the
   store and `ArgumentException(privateKey)` on `KeyPairSigner.SignAsync`.
   This applies to custom providers as well. On a malformed caller-constructed pair, an unsupported
   signing algorithm keeps its operation-specific diagnostic. The temporary buffer has a fixed
   capacity of 66 bytes; the provider receives only the validated key length.
   Recoverable signing uses the library's own `Secp256k1Recoverable.Sign`, and decapsulation the
   library's own ML-KEM code. Both borrow the stored key within that boundary. The request-based `SignDigestAsync(KeySignDigestRequest)`
   (issue #117) also keeps two digest copies, one it checks against and one it hands the
   producer, and copies the produced signature before it checks low-S and recovery.
   `KeyInstanceSigner` copies its caller's input twice before calling the store on both
   `SignAsync` and `SignDigestAsync`, one copy it verifies against and one it hands the store, and
   copies the store's signature before verifying it, once its length passes the algorithm's
   fixed length or DER bound (FR-7b rule 11). It refuses `SignAsync` data over its
   capability's `MaxInputBytes` before making either copy.
   `CapableInMemoryKeyStore.SignAsync` and `KeyPairSigner.SignAsync` follow this rule for the data too
   (issue #155, 3.0.0). The store takes one snapshot of the caller's data and verifies the signature
   against it. The provider gets a clone of that snapshot, made once the key has been found and matches
   the algorithm, so a provider that overwrites its input and signs the result is refused as
   `Unavailable`. Before 3.0.0 the store gave the provider the array it then verified against, and that
   provider passed. `KeyPairSigner.SignAsync` gives the provider a copy of the caller's data, made once
   the signer's and the pair's own checks have passed, and returns a copy of the provider's signature.
   It checks neither the result's shape nor the signature (rule 1's exception), so this protects the
   caller's memory and does not detect a provider that signs other data. Key agreement needs only one
   copy of the peer key: the store checks it before the provider receives it and never reads it again.
   Decapsulation needs only one copy of the ciphertext for the same reason: the store checks the length, copies
   the ciphertext, and never reads the caller's memory or the copy again (issue #72). It returns the array that the
   library's own ML-KEM code made, not a copy. No injected provider made that array or can keep it (FR-24 rule 5), and a
   copy would leave one more secret in memory that nobody clears.
   Copies of data and digests are not cleared, because FR-18 covers key material only. All of these
   copies stop a provider that writes to the memory it was handed, and nothing more (FR-7b rule 11).

**Acceptance criteria:**
- [ ] For each delegating type, a test-double backend proves: a malformed result for a valid input is rejected; a wrong-but-well-formed result (correct shape, different key) is rejected; a well-behaved backend's output still round-trips. Exceptions today: `KeyPairSigner.SignAsync` rejects neither a malformed result nor a wrong one (rule 1, open question), and a test pins that. `CapableInMemoryKeyStore.DeriveSharedSecretAsync` rejects a malformed `Z` but returns a wrong one of the right length, because it checks only the length (FR-7b rule 11). `DecapsulateAsync` on the same store does the same with the secret of its ML-KEM backend.
- [ ] Backing-state mutation under a live handle (delete + recreate the entity under the same alias) makes the stale handle throw rather than emit output attributable to a different identity.
- [ ] Neither a backend retaining its returned buffer nor one mutating a buffer it was handed can change what the caller observes — asserted by a double that writes to both after returning. This does not cover the secret `DecapsulateAsync` returns, which no injected backend makes (rule 3).
- [ ] On every signing algorithm the store advertises, a provider that overwrites the data it was handed and signs the result makes `CapableInMemoryKeyStore.SignAsync` throw `KeyStoreException(Unavailable)`, and a provider that overwrites it after signing honestly, or another thread that has overwritten it before the store verifies the signature, does not affect the result. On every signing key type, no provider can change the caller's buffer through `KeyPairSigner.SignAsync`, or the signature once it is returned. Each of these regression cases fails with its copy removed. Separate controls, which pass with or without the copies, guard against a wrong fix: the store reads the caller's data once, an invalid argument, a disposal or a cancellation found at entry is reported before the data is read, and `KeyPairSigner.SignAsync` still returns what its provider produced, without checking its shape or its signature (rule 1's exception; issue #155).

---

## 5. CI and packaging (Phase C)

### FR-20 — `build.yml` (every PR and push to main)

Matrix, one leg per supported RID:

| RID | Runner |
|---|---|
| linux-x64 | `ubuntu-latest` |
| linux-arm64 | `ubuntu-24.04-arm` |
| osx-arm64 | `macos-latest` |
| osx-x64 | `macos-15-intel` |
| win-x64 | `windows-latest` |

Each leg first compares the RID that `dotnet --info` reports with the one it is named for, and fails if they differ: a runner label can move to another architecture. GitHub [retires `macos-15-intel` on November 29, 2027](https://github.com/actions/runner-images/issues/15456). `macos-26-intel` is the next Intel image; it was not chosen yet because jobs on it [sometimes freeze](https://github.com/actions/runner-images/issues/15596).

Steps per leg: `dotnet build -warnaserror`; `dotnet test`; run every sample; the FR-17 API coverage check. A separate Linux job runs the unit tests of the release admission and metadata scripts (FR-21) and the action-pinning check below. The Linux legs also pack, and check the package contents and the README's hash program (FR-21).

**Pinned actions.** A tag or branch can be moved to different code without a commit here. Every `uses:` in the workflows, and in any action under `.github/`, therefore names fixed code: a full 40-character commit SHA, an image digest for `docker://`, or `$/.github/…` for an action or workflow in this repository. The exact version follows a SHA in a comment. `.github/check-pinned-actions.py` fails on any other reference, including a tag on a reusable workflow. It also refuses `./` paths. In a step, GitHub resolves those in the workspace, where an earlier step may have put other code; `$/` is always this repository at the running commit. The check reads the files with a YAML parser and fails on a file it cannot parse. The parser is PyYAML, pinned by version and hash in `.github/requirements.txt`. CI installs it into a virtual environment that does not see the runner image's packages, and the job fails if the install does. README gives contributors the same commands. PyYAML is a tool for CI and is not a dependency of the package (§1.3).

The check catches mistakes. It does not stop someone who also edits the check or the job that runs it. It reads only `uses:`, so it does not look inside pinned actions, or at Dockerfiles and the images that `container:`, `services:` or a Docker action's `image:` name. It cannot tell whether a SHA belongs to the repository it is written against, or whether the version comment is true. GitHub also runs a SHA that exists only in a fork. Whoever reviews a pin compares it with the action's own repository. The command prints the tag's commit, and for an annotated tag the line ending in `^{}` is the one to use:

`git ls-remote https://github.com/<owner>/<repo> 'refs/tags/<version>*'`

Dependabot proposes updates to the pinned actions, and to PyYAML in `.github/requirements.txt`, as weekly pull requests (`.github/dependabot.yml`). It does not cover NuGet packages.

**Acceptance criteria:**
- [ ] All five legs green, each with the expected RID in its log. A unit test fails if the matrix loses a RID, if a step is added, removed, made conditional or allowed to fail, or if the solution's Release build leaves out a project. It does not notice a change in a project or in `Directory.Build.props` that makes fewer tests run, or one inside the script of the RID or samples step that has an effect only on GitHub Actions.
- [ ] All ten `samples/` projects are built and executed in each leg; each exits 0 (FR-17).
- [ ] The release-script unit tests run on every PR and push to `main`.
- [ ] The action-pinning check runs on every PR and push to `main`, passes, and fails on a reference to a tag, a branch or a short SHA.

### FR-21 — `release.yml` (on tag `v*`)

GitHub loads `release.yml` from the tagged commit. When that workflow includes release admission,
it checks that the tagged commit is reachable from `origin/main` and has a successful `build.yml`
push run on `main` for its exact SHA before the package is built. The check catches mistakes on tags
whose commits carry it. The metadata check then verifies that the tag matches `NetCryptoVersion`,
the changelog has an empty `[Unreleased]` section followed by dated release notes for the version,
and `PublicAPI.Unshipped.txt` contains no API entries. Change lists and category headings belong
inside release sections. HTML comments and link references do not count as notes.

The package step runs only after both checks succeed. It runs `dotnet pack -warnaserror` so that NuGet audit warnings
during the release restore fail the package step.

The repository belongs to the `OpaqAI` GitHub organization, which sponsors the project. `NetCrypto`
on nuget.org is owned by `moisesja` and the `OpaqAI` organization. The publish job runs in
`nuget-release`. The environment admits `v*` tags and names `moisesja`, who runs releases, as its
reviewer. The reviewer can approve deployments they start. Administrator bypass is enabled, so
any repository admin (today, the OpaqAI organization admins) can skip that review for a run that
reaches the environment. The GitHub tag ruleset names `moisesja` as the sole bypass actor for
creating, updating and deleting `v*` tags. Admins can change the ruleset, the environment and the
workflows. The reviewer verifies that the run's head SHA is the intended release commit on `main`
and that `release-metadata` succeeded. `main` currently has no branch protection. The CI result is
for the `build.yml` at the tagged commit. A compromised organization admin credential can still
publish.

NuGet's package-scoped Trusted Publishing policy enforces the environment requirement even when
the tagged workflow lacks it. The policy is owned by the `OpaqAI` nuget.org organization and must
match `OpaqAI/crypto-dotnet`, `release.yml` and `nuget-release`, with the exact pattern
`NetCrypto` for updates to the existing package. The workflow exchanges OIDC for a short-lived
NuGet API key. `NetCrypto` has two owners, and a policy covers every package its owner holds, so
any other policy owned by `moisesja` or `OpaqAI` that covers `NetCrypto`, the pre-transfer policy
for `moisesja/crypto-dotnet`, and legacy long-lived keys for `NetCrypto` must be removed for that
policy to govern all publishing. The policy goes inactive if its creator, the `user` named in
`release.yml`, leaves the OpaqAI nuget.org organization.

`.github/check-package.py` requires the `.nupkg` and the `.snupkg` to hold exactly the expected
entries, each once. It compares names, not contents. `build.yml` runs it too, on the Linux legs. There
it also runs the README's program for consumers, as written, on the package it packed.

`pack` then writes `SHA512SUMS.txt`: the SHA-512 of both files, and NuGet's `contentHash` of the
package. NuGet leaves the signature that nuget.org adds out of that hash, so a consumer can compare it
with the package they downloaded. `pack` gives the SHA-512 of all three files as a job output. Any job
can replace the artifact, but not that output, so `smoke` and `publish` first compare every file they
downloaded with it. A changed, missing, extra or renamed file fails the job.

The `attest` job runs after `smoke` and signs those digests in a GitHub build attestation. It has no
environment, so the policy above refuses it a NuGet key, and it downloads nothing. `publish` runs only
if it succeeded, so an attestation can exist for a release that was then rejected. The README gives
consumers the steps, and says what the attestation proves. Its signature is ECDSA P-256 over SHA-256,
which is not post-quantum.

The publish job's token can publish, so the job runs two actions only. `actions/download-artifact`
fetches the package that the earlier jobs built and ran, and `NuGet/login` exchanges the OIDC token.
It has no checkout: `gh` finds the repository from `GH_REPO`, and `dotnet`, `jq` and `gh` come from
the runner image.

The publish job authenticates and pushes to NuGet before creating the GitHub release and
attaching assets. A failed NuGet step leaves GitHub release creation pending. If the package push
fails, the job gets NuGet's content hash of that version from nuget.org, and goes on only if
`SHA512SUMS.txt` has the same one. So "Re-run failed jobs" completes a release that stopped part way,
and "Re-run all jobs", which packs a different file, stops before the GitHub release. The job also
stops if it cannot read the hash. The symbols have a push of their own, because `dotnet` does not
send them when the package is already there. GitHub release creation requires the tag to already
exist. An existing release or draft requires a manual check of its tag and assets before completion.

Run `dotnet pack`; publish the `.nupkg`, the `.snupkg` and `SHA512SUMS.txt` as release assets; push to NuGet gated on all prior jobs.

**Acceptance criteria:**
- [ ] For tagged commits whose workflow includes release admission, a tag outside `main` or
  without a successful `build.yml` push run on `main` for its exact SHA is rejected before the
  package is built. Verify both cases and a successful case using scratch tags.
- [ ] GitHub shows an active `v*` tag ruleset and the `nuget-release` environment's tag and
  reviewer rules. NuGet shows the matching Trusted Publishing policy scoped to `NetCrypto`.
  Verify deployment approval and NuGet's environment requirement without publishing a package.
  Record the disposition of legacy API keys for `NetCrypto`.
- [ ] The publish job uses `actions/download-artifact` and `NuGet/login`, and no other action.
- [ ] The package step fails on any missing or unexpected entry in the `.nupkg` or the `.snupkg`. The list has no `runtimes/` folder: NetCrypto ships no native library of its own.
- [ ] A changed, missing, extra or renamed file in the artifact fails `smoke` and `publish` before they use it.
- [ ] `SHA512SUMS.txt` has the SHA-512 of both packages and the NuGet `contentHash`. Its attestation verifies with the README's command, which names the workflow and the tag.
- [ ] The README's program prints the content hash of the package `build.yml` packed. A package name or version that does not exist, or another hash, fails the build.
- [ ] `publish` creates the GitHub release only if nuget.org took the package, or already has one with the same content hash. "Re-run failed jobs" completes a release whose package went up before the symbols failed, the GitHub release failed, or the client lost the answer. This holds for prerelease versions too.
- [ ] The `attest` job has only `id-token: write` and `attestations: write`, and no environment. `publish` needs it.
- [ ] Repo after release contains no new binaries (`git status` clean).

### FR-22 — Package smoke test

Post-pack jobs on `ubuntu-latest`, `macos-latest` (arm64), `windows-latest` install the freshly packed `.nupkg` from a local feed into a minimal console project. It generates a key of every type, signs and verifies, agrees on a shared secret, encapsulates and decapsulates one, and exercises JWK and multicodec conversion, recoverable secp256k1, XChaCha20-Poly1305 and the reference key store. Any failed check gives a nonzero exit code. Last, it compares the content hash that NuGet computed with the one in `SHA512SUMS.txt`. NetCrypto has no native library of its own, but NSec and the platform cryptography under the base class library do, so the package is still run on all three operating systems.

**Acceptance criteria:**
- [ ] Smoke test exits 0 on all three runner platforms.

---

## 6. Downstream adoption — explicitly out of scope, tracked separately

Changes to any other repository are **not** part of this PRD and must not be made by agents implementing it. Specifically:

- **`net-did`** consuming NetCrypto (deleting its `Crypto/`, `Jwk/` and interfaces; re-pointing namespaces) is a separate, future work item with its own tracking.
- **`didcomm-dotnet`** adopting NetCrypto (deleting its internal A256GCM / A256CBC-HS512 / A256KW / XC20P copies and re-pointing its `ConcatKdf` imports) is likewise separate, planned after net-did's adoption.

This PRD's scope ends at a published, fully verified `NetCrypto` package. Both sibling repos serve here only as **read-only references** (§1.4): migration sources, parity-test sources, and proven implementations to port from. Copying their code and tests *into* `crypto-dotnet` is in scope; modifying them is not.

## 7. Out of scope (must NOT appear)

CBOR APIs; Data Integrity / `eddsa-jcs-2022` proof engine; JCS canonicalizer; JOSE/JWS/JWE/SD-JWT envelope construction; ECDH-1PU assembly helpers; EVM `v`-encoding, RLP, or transaction types; concrete HSM/KMS key stores; any per-`KeyType` provider registry (Posture 1 — registry is a documented future path only); **any change to the `net-did` or `didcomm-dotnet` repositories** (§6 — tracked separately); any project/product branding in code, docs, or package metadata.

---

## 8. Phases and gates

| Phase | Contents | Gate |
|---|---|---|
| A — Scaffold + migration | §1, FR-1…FR-9 | All Phase-A ACs + NFR suite green on host platform |
| B — New primitives + examples | FR-10…FR-17 | All spec-vector tests green; all ten samples run to exit 0; API coverage script passes |
| C — CI + packaging | FR-20…FR-22, NFR-1 analyzer wiring | Dry-run release produces a verified package; samples executed in all CI legs; NFR-3 suite green on **every** leg |

Definition of done = every checkbox in this document checked, plus: README written with the algorithm/spec conformance table (mirroring concept §2) and linking to `samples/README.md` as the primary usage documentation, `PublicAPI.Shipped.txt` reviewed by the maintainer, and the concept-to-FR traceability table verified (every row implemented; no unmapped capability).

**Per-release hygiene.** Before describing a version as published, verify its remote tag and its exact package on NuGet. Every tagged release additionally: promotes `PublicAPI.Unshipped.txt` into `PublicAPI.Shipped.txt` (an API published to NuGet is by definition shipped — leaving it "unshipped" erases the baseline's ability to distinguish frozen surface from surface added since the last release), bumps `NetCryptoVersion` in `Directory.Build.props`, and closes the CHANGELOG's `[Unreleased]` section into a dated version heading with its compare link. SemVer classification follows the documented contract: restoring promised behavior for inputs already outside that contract is a patch; adding backward-compatible functionality is minor; breaking documented valid callers is major.

`3.0.0` is a major release. It removes a family of signature schemes with their key types, key-store
operations and native libraries, with no replacement, gate or deprecation window (owner decision).
The removal renumbers `KeyType.P521` (FR-1). `KeyStoreOperation.SignDigest` keeps 5 (FR-7b). FR-5, FR-7b rule 8
and FR-18 item 7 are gone; no other requirement or rule is renumbered. The CHANGELOG lists what was
removed. ([#151](https://github.com/OpaqAI/crypto-dotnet/issues/151))

The label rule makes #110 breaking too, because a caller whose injected provider can fail observes it.
Key agreement in `CapableInMemoryKeyStore` reports a provider's `CryptographicException` as
`KeyStoreException(Unavailable)` instead of `ArgumentException(request)`, and refuses an unusable peer
public key itself, so a custom provider that accepted more peer keys than `DefaultCryptoProvider` no
longer receives them (FR-7b). ([#110](https://github.com/OpaqAI/crypto-dotnet/issues/110))

FR-24 adds no public API and changes none. Its dependency can still make the restore of an application that
already uses BouncyCastle fail, or leave it on an older version without a warning (FR-24, "What a consumer
gets").
([#71](https://github.com/OpaqAI/crypto-dotnet/issues/71))

FR-25 is breaking. `ICapableKeyStore` gains `DecapsulateAsync` with no default implementation, so every store
must add it (FR-7b). `KeyTypeExtensions.FromMulticodec` accepts a code it used to refuse, and the reference
store advertises three more capabilities, so its `Revision` changes.
([#72](https://github.com/OpaqAI/crypto-dotnet/issues/72))

FR-26 is breaking too: `FromMulticodec` accepts a second new code, `ExtractPublicKey` accepts `AKP`,
and the reference store advertises three more capabilities. `MultibasePublicKey` can now start with `u`. No
interface gains a member. ([#70](https://github.com/OpaqAI/crypto-dotnet/issues/70))

`2.0.0` is a major release, so its breaking changes need no exception. Those that still apply are:

The removal of the alias-only key-store layer. `IKeyStore`, `InMemoryKeyStore`,
`KeyStoreSigner`, and the alias-only members of `CapableInMemoryKeyStore` are gone;
`ICapableKeyStore` no longer extends `IKeyStore`, gains `GetInfoAsync(alias)`, and (issue #117)
three request-based members an implementer must add; `StoredKeyInfo.InstanceId` is required and
non-nullable. The CHANGELOG maps every removed member to its replacement. ([#118](https://github.com/OpaqAI/crypto-dotnet/issues/118), [#117](https://github.com/OpaqAI/crypto-dotnet/issues/117))

One consequence of honoring the documented cancellation token, which the maintainer chose to
label a breaking change. Members that used to ignore their token now throw
`OperationCanceledException` for a token that is already cancelled, instead of completing. These
are:
- the capable store's signing, agreement and both `GetInfoAsync` members;
- `KeyPairSigner`'s signing methods.

A replay of a request-based mutation is still answered. The request-based mutations already
honored their token, so code migrating from the removed alias-only `DeleteAsync` to
`DeleteAsync(KeyDeleteRequest)` meets this in cleanup code: a delete in a `finally` block that
passes an already-cancelled token deletes nothing, unless it replays a recorded delete. ([#48](https://github.com/OpaqAI/crypto-dotnet/issues/48))

The maintainer's label rule makes one #39 change breaking as well, because a custom key generator
can observe it. The capable store's request-based `GenerateAsync` and `ImportAsync` now check the
shape of the key pair an `IKeyGenerator` returns, copy it, and dispose the generator's instance before the call returns.
They refuse the instance as `Unavailable` if the generator returns it again after that.
([#39](https://github.com/OpaqAI/crypto-dotnet/issues/39))

The label rule makes #114 breaking too, because a caller whose valid `TimeProvider` can fail, such
as one backed by a time service, observes it. The capable store's request-based mutations report
a failure of the injected `TimeProvider` as `KeyStoreException(Unavailable)`, with the clock's
exception inside, instead of letting it escape. They read the clock before they change anything,
so a clock that throws without disposing anything leaves no effect: import material stays unread,
and a delete leaves the key in place. ([#114](https://github.com/OpaqAI/crypto-dotnet/issues/114))

The label rule makes #122 breaking as well, because a caller that interrupts a thread observes it.
`Thread.Interrupt` no longer skips the wipe in `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose`
and `Discard`, the cleanup of `TransferableKeyMaterial.Consume`, or `InMemoryKeyStoreBackend.Dispose`
(FR-18 item 6). An interrupted thread waiting in one of them keeps waiting, completes the call, and
has the interrupt still pending afterwards, where it used to get `ThreadInterruptedException` with
the material unwiped. ([#122](https://github.com/OpaqAI/crypto-dotnet/issues/122))

---

## Appendix — Concept-to-FR traceability

Normative completeness check for concept §8 package-level criterion 6 ("surface complete for downstream needs"): every concept capability row maps to at least one FR. An unmapped row, or an FR-less driver, is a PRD defect.

| Concept ref | Capability | Driver / consumer | FR(s) |
|---|---|---|---|
| §2.1 | Signatures — EdDSA, NIST ECDSA (both formats), secp256k1 | net-did, dataproofs-dotnet, credentials-dotnet | FR-2, FR-3 |
| §2.2 | Recoverable secp256k1 over caller digest | did:ethr, EVM payments (wallet layer) | FR-12, FR-12b |
| §2.3 | X25519 agreement; raw ECDH Z (X25519, P-256, P-384, P-521); Concat KDF; HKDF | didcomm-dotnet (ECDH-ES / ECDH-1PU composition) | FR-3, FR-4 |
| §2.4 | SHA-2 helpers; Keccak-256 | credentials-dotnet (SD-JWT); did:ethr | FR-10, FR-11 |
| §2.5 | A256GCM; A256CBC-HS512; A256KW; XC20P | didcomm-dotnet (DIDComm v2.1 suites) | FR-13, FR-14, FR-15, FR-16 |
| §2.6 | Key model, `KeyType`⇄multicodec, generation, Ed25519→X25519 | all consumers | FR-1, FR-6 |
| §2.6 | `ISigner` / `KeyPairSigner` / `KeyInstanceSigner` / `ICapableKeyStore` | all signing consumers | FR-7, FR-7b |
| §2.6 | Capability discovery, namespace + key-instance identity, idempotent mutations, algorithm/encoding-bearing sign & agreement, one-way import, portable error taxonomy | production custody backends (cloud KMS, HSM, encrypted keystore) | FR-7b |
| §2.7 | JWK ⇄ raw key conversion | net-did, dataproofs-dotnet, didcomm-dotnet | FR-8 |
| §2.8 | DI registration (`AddNetCrypto`, TryAdd seam) | all consumers | FR-9 |
| §2.9 | Random bytes for consumer-drawn values; one replaceable source for the stack | credentials-dotnet (salts), dataproofs-dotnet (SD-JWT salts, JWE IVs) | FR-23, FR-9 |
| §2.10 | ML-KEM-1024 key encapsulation, also with a stored key | the post-quantum support of #70; production custody backends | FR-25, FR-24, FR-7b |
| §2.10 | ML-DSA-87 signatures, also with a stored key, and their JWK and Multikey forms | all signing consumers | FR-26, FR-24, FR-7b, FR-8 |
| §5 | Posture-1 swap seam; API hygiene | architecture decision 10 | FR-9, NFR-1 |
| §6 | Packaging and release | concept §6 | FR-20, FR-21, FR-22 |
| §2 (cross-cutting) | Developer examples for the entire public surface | maintainer requirement | FR-17 |
| §2.6 (cross-cutting) | HSM-first delegation — a private key that never leaves its store | all key-store consumers | FR-7, FR-7b, FR-12b, **NFR-6** |

## Appendix — Test-vector source index

| Primitive | Vector source |
|---|---|
| Ed25519 | RFC 8032 §7.1 (TEST 1–3) |
| NIST ECDSA strict DER (P-256, P-384, P-521) | RFC 6979 Appendix A.2.5 (P-256, SHA-256), A.2.6 (P-384, SHA-384), A.2.7 (P-521, SHA-512), messages "sample" and "test": published public keys and `(r, s)`. The canonical DER is written by hand from the published hex and checked against the published numbers with `System.Formats.Asn1`; every non-canonical row is derived from it. Rows no published vector supports (P-521 `s` with a sign byte) use bounded signing loops (issue #83) |
| HKDF | RFC 5869 Appendix A (cases 1, 3) |
| SHA-2 | FIPS 180-4 known answers ("abc", "") |
| Keccak-256 | Known answers in FR-11 + differential vs. test-only reference |
| A256CBC-HS512 | RFC 7518 Appendix B.3 |
| AES Key Wrap | RFC 3394 §4.3, §4.6 |
| AES-GCM | NIST CAVP GCM vectors (cite file/index per test) |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03 Appendix A AEAD vector |
| Recoverable secp256k1 | Published Ethereum-ecosystem vector (cited in test) + 100× round-trip property |
| ML-KEM-1024, ML-DSA-87 | NIST ACVP-Server, FIPS 203 and FIPS 204, reduced to the two parameter sets. Commits, hashes and the groups left out: `tests/NetCrypto.Tests/Crypto/Vectors/nist-acvp-ml-kem-1024-ml-dsa-87.md` |
| ML-KEM-1024, through the public API | Wycheproof `mlkem_1024_test.json`, whole and unchanged: 202 cases with the seed as the private key. Commit, hash and license: `tests/NetCrypto.Tests/Crypto/Vectors/wycheproof-ml-kem-1024.md` |
| ML-DSA-87, through the public API | Wycheproof `mldsa_87_verify_test.json`, whole and unchanged: 241 cases. Commit, hash and license: `tests/NetCrypto.Tests/Crypto/Vectors/wycheproof-ml-dsa-87-verify.md` |
| ML-DSA-87 JWK and JWS | RFC 9964 Appendix A, the ML-DSA-87 example: `tests/NetCrypto.Tests/Crypto/Vectors/rfc9964-ml-dsa-87.md` |
| Multibase/Multikey parity | Captured net-did outputs (pre-migration golden values) |

## Appendix — Post-quantum backend review

BouncyCastle.Cryptography 2.7.0, reviewed 2027-01-01 for FR-24. The source read is
[bc-csharp at `4007498`](https://github.com/bcgit/bc-csharp/tree/4007498b13582d90ee1eda5d9920c324428b98b3), the commit the package names as its own. **This
is a reading of the code by the author of the change, not an independent audit.** Repeat it when the version
changes.

### Timing

**What the vendor says.** The release notes and documentation make no constant-time claim for ML-KEM or
ML-DSA. Comments in the source say that the ML-KEM code avoids dividing by the modulus for this reason.

**What was checked:**

- *ML-KEM-1024.* No branch, array index or division depends on the private key, the decrypted message or the
  re-encrypted ciphertext. The comparison and the selection between the real and the rejection secret are
  branch-free, and marked so that the compiler does not optimize them. The division that
  [KyberSlash](https://kyberslash.cr.yp.to/) exploits is not there.
- *ML-DSA-87.* Reduction, decomposition and hint computation are branch-free. These parts do branch on
  secret or intermediate values: sampling the secret key from the seed; the norm checks, which stop at the
  first coefficient out of range; the check of the number of hints; sampling the challenge, also for an
  attempt that is then rejected; and so the number of signing attempts. The algorithm's reference code does
  the same.
- *Compiled code.* A just-in-time compiler may add branches that the source does not have. The machine code
  for these methods was read for arm64 (.NET 10 JIT, optimized code, macOS) and x64 (Native AOT compiler,
  macOS). In the ML-KEM methods that handle secrets, every conditional branch tested a loop counter, a
  length, a pointer or the state of a hash object. The ML-KEM and ML-DSA methods read had no division instruction. The JIT's first,
  unoptimized pass does divide in a few ML-DSA methods, by public block sizes.
- *Measured.* The adversarial pass compared valid and rejected ML-KEM decapsulation, four runs of 120,000
  each on one shared Mac, and found no clear difference (|t| from 0.63 to 2.34). That is a coarse check.

**What was not checked:** ML-DSA signing was not timed, and no systematic leakage test was run. The JIT's x64
output, Windows, Linux and other runtime versions were not read. A later runtime may compile the code
differently. Power, electromagnetic and fault attacks were not considered.

**One defect found, without effect on security.** If matrix sampling needs more than one extra block of
output, BouncyCastle skips a block and derives a wrong matrix. From the rejection rate this happens for about
one key in 2^101. The result would be a failed key agreement.

### FIPS 140-3

**NetCrypto's post-quantum code is not FIPS validated.** It implements algorithms that FIPS 203 and FIPS 204
specify, and it passes NIST's published vectors. Neither is a validation: that applies to a module tested by
an accredited laboratory and listed by NIST.

- The package used here, `BouncyCastle.Cryptography`, is the regular build. Bouncy Castle sells FIPS modules
  as [separate products](https://www.bouncycastle.org/about/bouncy-castle-fips-faq/).
- The .NET FIPS module, BC-FNA 1.0.2, has
  [certificate 4416](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4416).
  It is a FIPS 140-2 certificate, its status is Historical, and its algorithm list has neither ML-KEM nor
  ML-DSA.
- On 2027-01-01 NIST listed a BC-FNA module among its
  [modules in process](https://csrc.nist.gov/projects/cryptographic-module-validation-program/modules-in-process/modules-in-process-list)
  for FIPS 140-3. That is not a certificate, and the list does not say which algorithms it covers.

A consumer that needs a validated module needs another backend behind this seam, such as .NET's own types over
a validated operating-system module. That is the option the seam keeps open.

### Supply chain

Checked 2027-01-01. License: MIT. Dependencies: none for the assembly .NET 10 uses. The
[GitHub Advisory Database](https://github.com/advisories?query=BouncyCastle.Cryptography+ecosystem%3Anuget) lists three
advisories for the NuGet package (CVE-2024-29857, CVE-2024-30171, CVE-2024-30172). All were fixed in 2.3.1, and
none affects 2.7.0. 2.7.0 was the newest stable version.
