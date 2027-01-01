# Issue #110: tell a refused peer key from a provider failure

Branch `fix/peer-key-rejection-issue-110`, from `main` at `f72b7c0` (includes #151). Milestone 3.0.0.
Governing requirements: FR-7b rules 10 and 11, NFR-3, NFR-6.

The 3.0.0 milestone plan covers this issue as decision D8, so this plan needs no separate approval. It
stops and goes back to the owner only if the work has to leave that design.

## The defect

`CapableInMemoryKeyStore.DeriveSharedSecretAsync(KeyAgreementRequest)` reports every
`CryptographicException` from the injected `ICryptoProvider` as `ArgumentException` naming `request`.
That is right for an off-curve or low-order peer key. It is wrong when the peer key is valid and the
provider itself failed: the caller is told to discard a good peer key, and a provider outage looks like
bad input.

## Design

The store decides whether the peer key is usable, with the library's own code, before it calls the
injected provider. After that a `CryptographicException` from the provider is the provider's failure:
`KeyStoreException(Unavailable)` with the original as `InnerException`. No new public API.

- **NIST curves:** `DefaultCryptoProvider.ImportEcPublicKey`, the function `DeriveSharedSecret` itself uses
  to read a peer key. It is managed arithmetic, so its `CryptographicException` always means a refused point
  and never a platform fault. All three curves have cofactor 1, so a point on the curve is usable with
  every valid private key.
- **X25519:** the library's own agreement with a fixed public scalar. RFC 7748 clamps every scalar to 8m
  with 0 < m < 2^252. That m is below the large prime order on the curve and on its twist, so whether the
  result is zero depends on the peer key alone.
- **Why not a full agreement for the NIST curves too:** measured on macOS arm64, a full agreement takes
  68 ms (P-256), 105 ms (P-384) and 161 ms (P-521), because the platform imports a key each time. The
  managed check takes 0.05 to 0.33 ms compressed and under 0.01 ms uncompressed. The check runs under the
  store's lock.
- **Place:** under the lock, after the key lookup and the key-type check, before the private key is
  copied for the provider. So the order of faults stays: request shape, store disposal, algorithm, bound,
  backend disposal, cancellation, missing key, key type, peer key.
- **A failure of the check itself** (libsodium cannot allocate, for example) is `Unavailable`, not the
  caller's fault.

## Checklist

- [x] Read the issue, finding 6 of the PR #104 review, the plan, the PRD and the lessons
- [x] Probe: does the platform refuse any point the managed check accepts? Does the X25519 verdict depend
      on the scalar?
- [ ] Tests first, seen failing for the intended reason
- [ ] `DefaultCryptoProvider`: internal peer-key check shared by the store
- [ ] `CapableInMemoryKeyStore`: call it, and drop `callerSuppliedKeyMaterial`
- [ ] XML docs, PRD (FR-7b, acceptance criteria, §8), README, CHANGELOG
- [ ] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck
- [ ] Each new regression test fails with the fix undone, in a copy of the tree
- [ ] `input-validation-sweep` on the key-agreement path
- [ ] `adversarial-pass` by an independent agent, finished before the pull request opens
- [ ] Pull request: `Refs #110`, no closing reference, checks green

## Acceptance evidence

| Criterion | Evidence |
| --- | --- |
| Off-curve NIST and low-order X25519 peers still name `request` | Differential test against `DefaultCryptoProvider.DeriveSharedSecret`, per curve |
| A provider failure over a valid peer is `Unavailable` with the original inside | Theory over the four agreement algorithms |
| Default and injected providers, through the request entry point | Both tests above |
| The legacy overload, verified separately | Does not apply: #118 removed it in 2.0.0. Confirmed against the public API baseline |

## Out of scope

#155 (signing checks a signature against the array it gave the provider), workflow files (#68), version
bump, `PublicAPI` promotion, tag.

## Review

(filled in at the end)
