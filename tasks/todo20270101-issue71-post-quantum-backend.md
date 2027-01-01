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
  `EncapsulateWithRandomness` and `SignWithRandomness`. The ML-KEM vectors call the first directly. NIST
  publishes no seed with its signing cases, so those enter one step later, and a test ties that step to
  `SignWithRandomness`. BouncyCastle gets the bytes through a generator that hands them out once, in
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

- [x] Read the issue, #70, #72, the milestone plan, the PRD, the concept document and the lessons
- [x] Read BouncyCastle's ML-KEM and ML-DSA source at the release commit
- [x] Dependency: licence, advisories, transitive dependencies, install size, trimming and AOT
- [x] FR-11's Keccak reference still holds on 2.7.0
- [x] Seam and backend
- [x] Vectors, with source, commit, hashes and the groups left out
- [x] Negative tests, failing-backend tests, isolation tests, FR-23 wiring tests
- [x] CI on five RIDs, each leg checking the RID it runs on
- [x] PRD, concept document, README, CHANGELOG
- [x] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck, script checks
- [x] No change to `PublicAPI.*.txt`
- [x] Each new test fails when what it guards is undone, in a copy of the tree
- [x] Timings per operation
- [x] `input-validation-sweep` on the seam
- [x] `adversarial-pass` by an independent agent, finished before the pull request opens
- [x] Pull request #161: `Refs #71`, no closing reference, all five RIDs green on `59b02ba`

## Review

### Gates, on macOS arm64 at the final code

| Command | Result |
|---|---|
| `dotnet build NetCrypto.sln -c Release -warnaserror --no-incremental` | 0 warnings, 0 errors |
| `dotnet test NetCrypto.sln -c Release --no-build` | 2988 + 50 passed, 0 failed, 0 skipped |
| `dotnet test … --filter FullyQualifiedName~NistAcvpPostQuantum` | 158 passed: 150 NIST cases, 8 checks of the fixtures |
| `dotnet test … --filter FullyQualifiedName~Keccak` (FR-11 against BouncyCastle 2.7.0) | 8 passed |
| the ten samples | all exit 0 |
| `dotnet run --project tools/ApiCoverageCheck -- samples` | OK |
| `git diff origin/main -- 'src/NetCrypto/PublicAPI*'` | empty |
| `check-pinned-actions.py`, `unittest discover -s .github` | 12 references pinned; 26 tests passed |

The other four RIDs are checked by the pull request's CI. `build.yml` runs only on pull requests and on
`main`, so there was no run before the pull request opened.

### Each test fails when what it guards is undone

In a copy of the tree: 54 changes to the source and the vector files, one to the package reference, and 13
to `build.yml`. All 68 make a test or the build fail. Two needed a better test first: an unchecked signature
length was hidden by BouncyCastle's own check, and the workflow test did not notice a missing or filtered
test step.

### Measurements (Apple M3 Max, .NET 10, JIT, other work running on the machine)

| Operation | Median | 95th percentile | Allocated |
|---|---|---|---|
| ML-KEM-1024 derive the public key | 39 µs | 41 µs | 25 KiB |
| ML-KEM-1024 encapsulate | 47 µs | 51 µs | 31 KiB |
| ML-KEM-1024 decapsulate, from the seed | 102 µs | 110 µs | 56 KiB |
| ML-DSA-87 derive the public key | 133 µs | 142 µs | 174 KiB |
| ML-DSA-87 sign 1 KiB, from the seed | 479 µs | 997 µs | 410 KiB |
| ML-DSA-87 verify 1 KiB | 145 µs | 154 µs | 166 KiB |

Taken before the last changes to the fronts, which add no work to a successful call. A minimal app that
references the package, published for its framework, grows from 18,016 to 23,060 KiB. Trimmed and Native AOT
builds gave no new warnings and did not grow when the seam was unused. A trimmed app that calls the seam
keeps 244,224 bytes of BouncyCastle.

### Input-validation sweep (on the seam's inputs)

- Absent and wrong length: every parameter, pinned by name.
- Right length, wrong content: coefficients at and above the modulus in all 1,024 places; hints encoded
  another way, repeated, or with impossible counts; random and constant keys, ciphertexts and signatures.
- Nothing but a parameter-named `ArgumentException` or a documented `false` came out.

### Adversarial pass

An independent agent attacked commit `1b4ee34` and ran its attacks. It could not break the cryptography or
the input handling. The changes below, and the three that issue #72 asked for (the public-key check by
itself, the parameter names, clearing a secret nobody receives), came after that commit. The second pass,
further down, covers them.

| Finding | Answer |
|---|---|
| M1. A new method on a front could call the backend with its own randomness, or use BouncyCastle key objects or key generators, unnoticed | Three tests added. Its four examples now fail |
| M2. The fronts check only the length of a backend result, and FR-24 did not say so | FR-24 rule 5 now says that the backend is trusted beyond the length, and why. A refused result's secret is cleared. No verification after signing: the backend is fixed in the code, not injected |
| M3. Signing with 4 of the 32 random bytes, and encapsulating with 1, could pass | Tests added: every byte varies, and signing from a seed equals the signing the vectors run |
| L1, L2. Clearing of the random bytes, and the ciphertext copy, were untested | Tests added. A disposed draw now refuses instead of handing out zeros |
| L3. The workflow test passed with the test step removed or filtered | The build and test commands are pinned |
| L4. The missing-assembly test covered two of six operations | Covers all six |
| L5. Three inaccurate statements in the timing review | Corrected |
| L6. Windows support was out of date | Confirmed on Microsoft's pages and corrected. Issue #71 has the old statement. The decision does not change, because macOS has no support |
| L7. The hidden compile assets were untested; a silent upgrade was undocumented | Test added. What the documents then said was too broad; the external review below corrected it |

What it tried without success is listed in the pull request.

### Departures from the plan

- The ML-KEM key-check vectors come from a later NIST commit, as planned above.
- The matrix leg for Intel macOS is `macos-15-intel`, which GitHub retires on 2027-11-29.

### Merge of `main` after #159

`build.yml` and FR-20 conflicted with the package checks of issue #86. Both stay: those two steps run on
Linux, which is now two legs. One test of #86 read the operating systems from the old matrix, and now reads
them from the legs. The package with the new dependency passes #86's contents check. Nothing under `src/` or
`tests/` changed in the merge. The pull request has the run on the merged revision.

### External review at `aea051a` (2027-01-01)

The reviewer asked to hold the merge, with three points. All three were right.

| Point | Answer |
|---|---|
| 1. The adversarial pass covers `1b4ee34`, and `201e40e` changed product code after it | A second pass on the whole seam, recorded below |
| 2. "NuGet moves them to 2.7.0 without a warning" is only true if the other package's range allows 2.7.0 | Corrected in the CHANGELOG and FR-24, after restoring sample consumers with SDK 10.0.405. PRD §8 limits "not breaking" to the public API. An older central version with transitive pinning gives NU1109, which is now mentioned too |
| 3. `continue-on-error` on the RID step passed every test | The step's exact keys are pinned. The same gap existed for the samples and the API coverage check, and both are covered now |

### Second adversarial pass

A new independent agent attacked the whole seam at `55845bdbb3967322c810347d324f004aca8e818e`, on macOS arm64
with SDK 10.0.405, and read this record only after its own attacks. It looked first at what `201e40e` changed
and at the code of #155 beside it. **It could not break the cryptography, the input handling or the clearing
of secrets.** It found one thing to harden in `src/`, one wrong statement and gaps in the tests:

| Finding | Answer |
|---|---|
| A later BouncyCastle that never asked for the random bytes would go unnoticed: every encapsulation to one key would give the same shared secret, which anyone could compute, and signing would stop being hedged. Shown with a copy of 2.7.0 with the draw removed. 2.7.0 itself does draw. FR-24 rule 7 said such a release fails | Such a result is refused. With the changed copy, both operations now throw. Rule 7 corrected |
| A range that excludes 2.7.0 often gives error NU1107, not NU1608: when NetCrypto comes through another library, or is listed second | Reproduced, and both documents corrected |
| 8 of its 29 changes to `src/` passed the tests: the modulus check on the caller's memory, uncleared copies made by a front, the refused bytes in the message, a static list of secrets, a cancellation let through, the wrong order of two checks | Tests added. All 29 now fail, and so do six more on the new check |
| The workflow tests missed a job-level `env` that filters out every test, a step that sets it, `needs`, another `ref` in the checkout, a narrower sample pattern, and a project missing from the solution | The job's keys, the steps and the checkout are pinned, the sample test uses the real names, and the solution must have every project. 39 changes all fail; the second look found more |
| With an all-zero public key, anyone can compute the shared secret (ML-KEM) or sign (ML-DSA). FIPS 203 and 204 allow such keys, and OpenSSL does too | Said on `IsValidPublicKey` and `Verify`. No extra refusal: there are more weak keys than one check could name, and a caller has to know whose key it is. The documentation of the public API will say the same |

What it tried without success:

- **Modulus check:** every 3-byte group at three offsets against a direct comparison with 3329; 14 values at
  each of the 1,024 positions and 20,000 random changes, also against OpenSSL 3.6.4; every length up to 5,000.
- **Published vectors** that are not in the repository: 891 Wycheproof cases, and the CCTV sets for the
  modulus, unlucky sampling and accumulated ML-DSA-87 signing.
- **OpenSSL 3.6.4:** 10,000 ML-KEM and 3,000 ML-DSA cases. 84,418 hostile signatures and public
  keys, with no second valid signature.
- **Races** on the caller's memory: 60,000 calls, each result matching one of the two values, and 15,000
  verifications without an exception.
- **Hostile backend:** 64 combinations of result lengths, and 15 exception types on three operations.
- **Random bytes and memory:** 200,000 concurrent draws, all different. One search of the process memory
  for six secret values found only the copies that FR-24 rule 8 names.
- **Deployment:** the assembly missing, trimmed and Native AOT builds.
- **Beside #155:** no shared helper except the unchanged `RawKeyGuard`; 400 mixed parallel runs; 963 tests.

It could not test an abort in the middle of a call, because the runtime itself failed, also without NetCrypto.
It did not test Windows, Linux or x64, or the timing of signing.

### Second look, at the fixes

The same agent then attacked the fixes at `c5e4f367e8f1a546207e09c94153cf17b28c4675`, and repeated its vectors,
OpenSSL comparison, modulus check, hostile signatures and backend faults on that build without a failure. It
did find a case the fix had missed:

| Finding | Answer |
|---|---|
| A generator that BouncyCastle disposed of without drawing counted as used, so the result was accepted. Shown with a changed copy; 2.7.0 does not do this | Handed out and disposed are separate states now, and only the first lets a result through |
| If BouncyCastle failed after writing the shared secret, one copy stayed in memory. 2.7.0 writes it last | The secret is cleared on every failing path of encapsulation and decapsulation |
| With transitive pinning and a direct reference, NuGet keeps an older version without a warning. The order rule for NU1107 was incomplete | Reproduced. The CHANGELOG and FR-24 give both |
| `shell: "true {0}"` on a step, and a project left out of the Release build, passed the workflow tests | Both fail now. A change in a project file that makes fewer tests run is still not noticed, and FR-20 says so |
| 10 of 15 new changes to `src/` passed the tests: a conditional check of the draw, a refused request that counts as a draw, copies made with `CopyTo`, secrets kept in two other types | Tests extended. All 45 source changes tried here now fail, and all 47 workflow changes |
| Six statements in this record, the lesson and FR-24 rule 7 said more than was done | Corrected above and in both documents |

### Third look, at the last change to `src/`: clean

**The adversarial pass covers the final product code: `8693bdb8167bd45ea1d98231e75c5d0bdb766c4c`.** After that
commit only documents changed. This round was limited to `git diff c5e4f36 8693bdb -- src`, and the same agent
found no defect in it.

- **Twelve changed copies of BouncyCastle.** Without a draw, with the generator disposed, with a second request,
  or with a failure after the secret was written, the operation is refused. Two that draw and ignore the bytes
  are accepted, as FR-24 rule 7 says.
- **Memory after a late failure**, in four cases of 6 runs each: one copy of the secret outside the stack in
  every run at `c5e4f36`, none at `8693bdb`.
- **`SingleDraw`:** 13 sequences of calls. Only a real draw lets a result through.
- **Exceptions:** the original keeps its type, message and stack trace.
- **Results:** the vectors, the OpenSSL comparison, the modulus check, 84,426 hostile signatures and keys, and
  the backend faults again gave no failure.
- **The refused signature is not cleared.** It contains no secret.
- **Four sentences in the PRD** were wrong or incomplete, and are corrected.

Not tested: Windows, Linux and x64, and an abort in the middle of a call. CI runs the suite on all five RIDs.

### Not done

- No independent audit, no systematic timing measurement, and no reading of the machine code for Windows or
  Linux.
- NIST's groups built to need many rejected signing attempts use an interface NetCrypto does not offer, so
  they are not in the suite. The adversarial pass ran them against BouncyCastle directly and they matched.
- `release.yml` is unchanged. Its smoke test does not reach the seam, because nothing public does.
