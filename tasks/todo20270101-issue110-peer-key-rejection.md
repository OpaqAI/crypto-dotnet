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
- [x] Tests first, seen failing for the intended reason
- [x] `DefaultCryptoProvider`: internal peer-key check shared by the store
- [x] `CapableInMemoryKeyStore`: call it, and drop `callerSuppliedKeyMaterial`
- [x] XML docs, PRD (FR-7b, acceptance criteria, §8), README, CHANGELOG
- [x] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck
- [x] Each new regression test fails with the fix undone, in a copy of the tree
- [x] `input-validation-sweep` on the key-agreement path
- [x] `adversarial-pass` by an independent agent, finished before the pull request opens
- [x] Pull request #157: `Refs #110`, no closing reference, checks green at `312dd3a`
- [x] Merge `main` at `191be7f` (pinned actions), no conflicts
- [x] First external review: two documentation points and a PRD nit, with an independent read of the result
- [ ] Re-review, and approval of the final revision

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

All runs are from 1 January 2027, local time, on macOS arm64. Linux and Windows are left to CI.

### Gates, at `c5e6c82`

| Gate | Result |
| --- | --- |
| `dotnet build NetCrypto.sln -c Release -warnaserror --no-incremental` | 0 warnings, 0 errors |
| `dotnet test NetCrypto.sln -c Release --no-build` | 2,735 + 49 passed, 0 failed, 0 skipped |
| `dotnet run --project <sample> --configuration Release --no-build`, ten samples | Each exits 0 |
| `dotnet run --project tools/ApiCoverageCheck --configuration Release --no-build -- samples` | OK |
| `PublicAPI.*.txt`, `.github`, project and version files | Not changed |

The commits after `3145af1` change no executable line under `src/`, only comments.

### Design facts that were measured

- The platform refused none of the points the managed check accepts: X from 0 to 63 with both parities, X = 0,
  and G and -G, each with three private scalars, on every NIST curve.
- An accepted X25519 agreement goes from about 47 to 89 µs, because the store now agrees twice. An accepted
  NIST agreement gains at most about 0.3 ms. A refused P-256, P-384 or P-521 key goes from 74, 130 and 168 ms
  to 0.12, 0.43 and 0.55 ms, because the provider is no longer called.
- The legacy `DeriveSharedSecretAsync` overload is absent from the public API baseline. #118 removed it in
  2.0.0, so that acceptance criterion no longer applies.

### Regression tests shown to be genuine

31 altered versions of the source, each built in a clone. Every one makes at least one test fail.

| Group | Revision | Result |
| --- | --- | --- |
| The fix undone completely | `4fd2390` | 19 tests fail. The new ones expect `KeyStoreException` and find `ArgumentException` |
| 20 partial changes: the check removed, moved, weakened per curve or given another reading of the key, and each catch filter widened or narrowed | `4fd2390` | All detected |
| 8 changes written by the first adversarial reviewer | `a1aa114` | All detected. 7 of them passed the tests as they were at `4529640`; the tests were extended |
| 2 changes written by the second adversarial reviewer | `c5e6c82` | Both detected. Both passed the tests as they were at `a1aa114`; the tests were extended |

### Input-validation sweep

A scratch program that uses only the public API drove the store with every length from 0 to 260, every first
byte, and three fill patterns on each of the four algorithms, about 200,000 inputs each. Every call either
succeeded or threw `ArgumentException` naming `request`, and no refused key reached the provider. A 16 MiB peer
key was refused with 656 bytes allocated. Null, empty, control-character and lone-surrogate aliases, default
identifiers, a default peer key, a signing algorithm id and an unknown alias each gave the documented fault.

### Adversarial pass

Two independent agents that had not seen the reasoning behind the change. Both finished before the pull
request opened. Neither found a defect in `src/`.

**Round 1, at `4529640`.** Its probes included 65,976 X25519 comparisons, 840 malformed NIST inputs, about 55
provider behaviors, 60,000 calls racing a write to the caller's buffer, 256 combinations of faults, and 12,000
disposal and cancellation races.

| Finding | What was done |
| --- | --- |
| The documentation said nothing a provider throws can change the verdict. `ArgumentException` naming `publicKey` still refuses a key | Text corrected |
| The documentation said X25519 refuses points out of range or off the curve. It reduces them and accepts the twist | Text limited to the NIST curves |
| 7 of its 8 altered versions passed the tests | Tests added |
| Three wording items | Applied |

**Round 2, at `a1aa114`, on the follow-up only.**

| Finding | What was done |
| --- | --- |
| Two PRD sentences claimed too much: "whatever its type" and "final" | Corrected |
| A lost inner exception passed the differential test, because of a `?.` | The test asserts the type of the inner exception |
| The message test ran on P-256 only | It now runs on all four algorithms |
| Six wording items | Applied |

The items from round 2 are changes to tests and text, so there was no third round.

### Seen during the pass, older than this change, not changed here

Each behaves the same at `f72b7c0`.

1. A vendor's own subclass of `OperationCanceledException` (with the caller's token cancelled) or of
   `ObjectDisposedException` (with the backend disposed) reaches the caller as the vendor's type.
2. `Thread.Interrupt` while a call waits for the backend lock lets `ThreadInterruptedException` out.
3. A provider that waits for another thread which needs the same backend deadlocks.
4. The store checks only the length of the secret a provider returns. An all-zero X25519 result can now only be a
   provider fault, because the store has already refused every key that gives one.
5. An exception from the caller's own `MemoryManager`, while the store reads the peer key, reaches the caller
   unchanged.

### One change in the order of faults

The order is the same for everything a caller can reach. A stored private key of the wrong length, which the
public API cannot store, used to be reported ahead of an unusable peer key and is now reported after it.

### Not checked

- A real libsodium failure during the store's own check. Only the test hook `PeerKeyCheckOverride` covers it.
- Linux and Windows locally.

### External review, round 1

[The review](https://github.com/OpaqAI/crypto-dotnet/pull/157#pullrequestreview-6584674264) at `312dd3a` found
no runtime blocker. All three points were correct.

| Point | What was done |
| --- | --- |
| The retry advice on `ICapableKeyStore` fits only the in-memory store | Callers branch on `Error`: stop on `AccessDenied`, wait on `Throttled`, a bounded retry for a transient `Unavailable`, and `RetryAfter` when it is set. Same change in the README, PRD rule 10, the changelog and the sample. Text about the in-memory store says so |
| "Off-curve" without an algorithm is wrong on X25519, and `ICryptoProvider` was vague about the guarantee | Each place names the NIST curves and X25519 separately. `ICryptoProvider` lists what the store guarantees about a peer key, per curve |
| "Exactly `MaxInputBytes` is accepted" is not true of agreement | The criterion says the key passes the size check and is then refused for its length |

An independent agent then read all the text of this pull request against the source, and again after the
follow-up. Its first read, at `aa0c5bf`, found four false statements and nine that were too broad. The main ones:

- The README told callers to reject the peer key after any refusal. A provider can refuse the encoding of a good
  key, so the caller first checks the algorithm and the encoding.
- The changelog said an unusable key is "still" an `ArgumentException`. With a custom provider that failed on such
  a key in another way, the call used to give `Unavailable`.
- The in-memory store's list of causes of `Unavailable` left out its own peer-key check.
- Nothing said what an adapter does when its backend refuses a usable key, or which algorithm ids the list of
  unusable keys covers.

Its second read, at `b64c52d`, found one false sentence and three unclear ones in the new text. The README still
rejected a good key in the hybrid SEC1 encoding, which the store refuses whatever the provider supports. These
were corrected with the wording it suggested, and there was no third read.

Run on macOS arm64 at `b64c52d` and again on the final text: the Release build with warnings as errors (0
warnings), 2,735 + 49 tests, the ten samples, `ApiCoverageCheck`, the pinned-action check, and the 22 script tests.

Only comments changed under `src/` and `samples/`, and nothing under `tests/`.
