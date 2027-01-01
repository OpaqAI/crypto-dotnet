# Issue #71: a backend for ML-KEM-1024 and ML-DSA-87 on all five RIDs

Branch `feat/post-quantum-backend-issue-71`, from `main` at `191be7f`, brought forward to `2ee3267`
before the first edit. Milestone 3.0.0.
Governing requirements: PRD §1.3, FR-11, FR-18, FR-20, FR-23, NFR-1, NFR-3, NFR-4, NFR-6.

The 3.0.0 milestone plan covers this issue as decision D1 (BouncyCastle.Cryptography 2.7.0, behind an
internal seam), so this plan needs no separate approval. It stops and goes back to the owner only if the
work has to leave that design, or if something puts D1 itself in doubt.

## Scope

In: the dependency, an internal seam, NIST vectors, CI on five RIDs, the records.

Out: public API, `KeyType` members, key-store operations, Multikey, JWK and DI registration (#72, #70);
hybrids (#152); version bumps and tags. Nothing public uses the backend yet, so a release cut before #70
would carry a dependency that no consumer can reach. The pull request says so.

## Design

- **`IPostQuantumBackend`** (internal): six operations over exact-length spans, arrays out. Every random
  input is a parameter. A second backend (.NET's own types) can implement it later.
- **`BouncyCastlePostQuantumBackend`** (internal, one file): the only code that names a BouncyCastle type.
- **`MlKem1024`, `MlDsa87`** (internal): what #72 and #70 build on. They check every length, run the FIPS 203
  modulus check, draw randomness, check the length of what the backend returns, and turn any backend
  exception into `CryptographicException`.
- **Why the modulus check is ours and not only BouncyCastle's:** if the caller's key is checked before the
  backend runs, then any exception from the backend is the backend's failure. Nothing has to guess from an
  exception type who is at fault, and a second backend gets the same answer.
- **Where the exception is translated:** in the method that calls through the interface, which names no
  BouncyCastle type. So it also catches a missing or mismatched BouncyCastle assembly, which the runtime
  reports when it compiles the method that uses it.
- **Randomness:** `Encapsulate` and `Sign` draw 32 bytes from `DefaultRandomSource` and pass them to
  `EncapsulateWithRandomness` and `SignWithRandomness`. The vectors call those two directly. So production
  and the vectors run one path. BouncyCastle gets the bytes through a generator that hands them out once, in
  one piece, and throws otherwise. Its own generator is never used.
- **Private keys** are seeds: 64 bytes (`d ‖ z`) for ML-KEM, 32 bytes for ML-DSA. The NIST vectors for
  decapsulation and signing publish only the expanded key. The steps after key import are internal methods
  that take BouncyCastle's key object, so the vectors run them with the published key.
- **Compile assets:** the package reference hides BouncyCastle's compile assets from consumers, so it is a
  run-time dependency only.

## Vectors

NIST ACVP-Server at `a9496ad1031556369a9d2c1f20371ff2f50783c0`, as for the ECDSA vectors. That commit has no
ML-KEM key-check groups: NIST added them in the next release. They come from
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (v1.1.0.44), pinned and recorded separately.

## Checklist

- [ ] Read the issue, #70, #72, the milestone plan, the PRD, the concept document and the lessons
- [ ] Read BouncyCastle's ML-KEM and ML-DSA source at the release commit
- [ ] Dependency: licence, advisories, transitive dependencies, install size, trimming and AOT
- [ ] FR-11's Keccak reference still holds on 2.7.0
- [ ] Seam and backend
- [ ] Vectors, with source, commit, hashes and the groups left out
- [ ] Negative tests, failing-backend tests, isolation tests, FR-23 wiring tests
- [ ] CI on five RIDs, each leg checking the RID it runs on
- [ ] PRD, concept document, README, CHANGELOG
- [ ] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck, script checks
- [ ] No change to `PublicAPI.*.txt`
- [ ] Each new test fails when what it guards is undone, in a copy of the tree
- [ ] Timings per operation
- [ ] `input-validation-sweep` on the seam
- [ ] `adversarial-pass` by an independent agent, finished before the pull request opens
- [ ] Pull request: `Refs #71`, no closing reference, all five RIDs green

## Review

(Filled in at the end.)
