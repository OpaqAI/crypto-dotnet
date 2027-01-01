# Issue #155: sign and check over separate copies of the data

Branch `fix/signature-check-copy-issue-155`, from `312dd3a`, the head of
`fix/peer-key-rejection-issue-110` (PR #157, open). Milestone 3.0.0.
Governing requirements: NFR-6 rule 3, FR-7b rule 11, FR-7.

The 3.0.0 milestone plan covers this issue as item 3a and the issue states the fix, so this plan needs no
separate approval. It stops and goes back to the owner only if the work has to leave that fix.

## The defect

- `CapableInMemoryKeyStore.SignAsync` copies the caller's data once. It hands that array to the injected
  `ICryptoProvider` and then verifies the signature against the same array. A provider that overwrites the
  array and signs the new content passes the check, so the caller gets a signature over data it did not ask
  for.
- `KeyPairSigner.SignAsync` hands the provider a span over the caller's own buffer, so a provider can
  change the caller's data.

## Design

- **Store:** one snapshot of the caller's data, taken where it is taken today, which the store keeps and
  verifies against. The provider gets a clone of it, made just before the provider is called. The clone comes
  from the snapshot, not from a second read of the caller's memory, so the two are equal even if the caller
  changes its buffer meanwhile. `SignDigestAsync` makes both copies before it takes the lock. For 32 bytes the
  place does not matter. Here the data can be 1 MiB, and a request refused for its key or while waiting for the
  lock should not cost a second copy (lesson L28).
- **`KeyPairSigner.SignAsync`:** the provider gets a copy, made inside the provider call, where the caller's
  buffer is read today. The signer's disposal, the token, the pair's disposal, the key type and the key length
  are still reported before anything is copied.
- **`KeyPairSigner.SignAsync`, the way back:** the signer returns the provider's own array, so a provider that
  keeps it can change the signature after the caller has it. Rule 3 covers both directions, and the issue
  asks the PRD to say that this member follows rule 3. The signer returns a copy. It adds no check: a `null`
  from the provider is still returned as `null`.
- **Not cleared after use.** Copies of data and digests are not key material. FR-18 covers key material only,
  and `SignDigestAsync` and `KeyInstanceSigner` do not clear theirs.
- **Limit, unchanged:** the copy stops a provider that writes to the memory it was handed. Code that
  computes its way to other memory in the process cannot be stopped (FR-7b rule 11, lesson L25).

## Checklist

- [x] Read the issue, the milestone plan, #110's review, NFR-6, FR-7b, FR-18 and the lessons
- [x] Reproduce the issue's table on the unfixed code
- [x] Tests first, seen failing for the intended reason
- [x] `CapableInMemoryKeyStore.SignAsync` and `KeyPairSigner.SignAsync`
- [x] Sweep of every place that hands data, a digest, a peer key or key material to an injected component
- [x] XML docs, PRD (NFR-6, FR-7b, FR-7), CHANGELOG
- [x] Table again on the fixed code, and the cost of the extra copy, small and at the store's bound
- [x] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck
- [x] Each regression case fails with its part of the fix undone, in a copy of the tree
- [ ] `adversarial-pass` by an independent agent: not done, waived by the owner on 1 January 2027
- [x] Pull request #160, on `main` since #157 landed: `Refs #155`, no closing reference

## Acceptance evidence

| Criterion | Evidence |
| --- | --- |
| A provider that overwrites its input cannot get a signature past the store's check | Theory over the eight signing algorithms |
| The same holds when another thread writes to the provider's array during the check | Theory over the eight signing algorithms, with the write finished just before the store verifies (see "Second external review") |
| A provider cannot change the caller's buffer through either member | Tests on both members, all algorithms |
| Each regression case fails with the fix reverted | 35 of the 49 new cases. Altered copies of the tree |
| A wrong way to make the copies is caught | The other 14 cases, the controls. They pass on the original source, so the criterion above does not apply to them |

## Out of scope

The five older behaviours in #110's Review, a signature check in `KeyPairSigner`, workflows, version bump,
`PublicAPI` promotion, tag.

## Review

All runs are from 1 January 2027, local time, on macOS arm64.

**The adversarial pass was not done. The owner waived it on 1 January 2027.** The owner had first decided to
open the pull request without it and to ask the external reviewer for one. See below.

### The issue's table, for all eight signing algorithms

The provider writes other data over the span it receives and signs it. The result was the same for
`ed25519`, `es256-der`, `es256-p1363`, `es384-der`, `es384-p1363`, `es512-der`, `es512-p1363` and `es256k`.

| | Before (`312dd3a`) | After (`8aa2b35`) |
| --- | --- | --- |
| Store, provider overwrites its input | Returned normally | `KeyStoreException(Unavailable)` |
| Valid over the requested data | False | No signature is returned |
| Valid over the swapped data | True | No signature is returned |
| Store, control: signs other data, no overwrite | `KeyStoreException(Unavailable)` | `KeyStoreException(Unavailable)` |
| `KeyPairSigner`, caller's array, five key types | "pay 99 to mallo" | "pay 10 to alice" |
| `KeyPairSigner`, signature after the provider rewrites its array | Changed | Unchanged |

### Gates, at `8aa2b35`

| Gate | Result |
| --- | --- |
| `dotnet build NetCrypto.sln -c Release -warnaserror --no-incremental` | 0 warnings, 0 errors |
| `dotnet test NetCrypto.sln -c Release --no-build` | 2,776 + 49 passed, 0 failed, 0 skipped |
| `dotnet run --project <sample> --configuration Release --no-build`, ten samples | Each exits 0 |
| `dotnet run --project tools/ApiCoverageCheck --configuration Release --no-build -- samples` | OK |
| `PublicAPI.*.txt`, `.github`, project and version files | Not changed |
| `adversarial-pass` | **Not done**, waived by the owner on 1 January 2027 |

Run again after the external review, on the source of `70c9725`: the build has 0 warnings and 0 errors, 2,784 +
49 tests pass with 0 skipped, the ten samples exit 0, and ApiCoverageCheck passes. The README's script checks
pass too: 12 action references pinned, 22 tests. The gates after the second review are listed there.

### Adversarial pass: started, not finished

One independent agent was started on `8aa2b35`. The model's safeguards stopped it partway (`[cyber]`, request
`req_011Cic2hJyNvywz24viQA4F7`), and it delivered no report. It was not started again with other wording, and
its work was not taken over here. Whatever it left in its scratch folder is not a result. The owner waived the
pass on 1 January 2027, so this change has had no independent adversarial test.

### Regression tests shown to be genuine

The counts are at `d9ddd70`, after the second external review. There are 49 new cases, of two kinds.

- **35 regression cases.** With both members put back as they were before the fix, and only the test hook
  kept, all 35 fail. Each group fails at its own assertion.
- **14 controls.** They pass on that source too. They guard against a wrong fix, and each one except the list
  of algorithms fails in at least one altered version below.

| Regression cases | Count |
| --- | --- |
| Store: the provider overwrites its input and signs that | 8 |
| Store: the provider signs, then overwrites its input | 8 |
| Store: another thread has overwritten the provider's array when the store verifies | 8 |
| `KeyPairSigner`: the provider overwrites its input | 5 |
| `KeyPairSigner`: the provider rewrites the signature it returned | 5 |
| `KeyPairSigner`: the provider overwrites its input and throws | 1 |

| Controls | Count |
| --- | --- |
| The algorithms tested are the ones the store advertises | 1 |
| Store: the caller's data is read once | 1 |
| Store: an earlier fault is reported before the data is read | 4 |
| `KeyPairSigner`: an earlier fault is reported before the data is read | 5 |
| `KeyPairSigner`: still checks neither the shape nor the signature | 1 |
| Store: the provider overwrites its input and throws (the store never lent the caller's array) | 1 |
| The test hook gets the array the provider wrote to, runs before the check and cannot skip it | 1 |

23 altered versions of the source were each built in a clone.

| Altered version | Failing cases |
| --- | --- |
| Store: one array again | 24 |
| Store: two copies, but the check reads the provider's | 24 |
| Store: one array, and the check uses a clone made after signing | 24 |
| Store: one array, compared with a copy before the check | 16 |
| Store: one array, restored before the hook | 9: the cross-thread case on all eight algorithms, and the hook control |
| Store: one array, restored after the hook | 8, all the cross-thread case |
| Hook: gets some other array / called after the check / replaces the check | 1 / 1 / 1, the hook control |
| Hook: called twice | 9 |
| Store: second copy read from the caller's memory | 1 |
| Store: provider gets the caller's memory | 19 |
| Store: check reads the caller's memory again | 1 |
| Store: snapshot before the bound / before disposal and cancellation / before every check | 3 / 2 / 4 |
| Signer: caller's buffer again | 6 |
| Signer: provider's array returned | 5 |
| Signer: `null` result dereferenced | 1 |
| Signer: checks the shape only (Ed25519) / the signature only | 1 / 1 |
| Signer: copy before the key checks / before every check | 3 / 5 |

### External review of `0395345`

The [review](https://github.com/OpaqAI/crypto-dotnet/pull/160#pullrequestreview-6584838188) found no fault in
`SignAsync` and asked for a hold on the merge. Points 1, 2 and the clarification were checked against the code
and accepted. Point 3 was open until the owner waived the assessment. The hook this section describes was
replaced after the second review, below.

| Point | What was done |
| --- | --- |
| 1. The cross-thread test could pass without a write during the check, and ran on Ed25519 only | Replaced. The store hands the test the provider's array and its own check to run. Another thread overwrites every byte, the test waits for it (30 seconds, then it fails), and only then runs the verification. The array is still overwritten afterwards. It runs on all eight algorithms |
| 2. `ArrayBehind` rebuilt an array reference from an address | Removed, with the racing writer. An internal hook, `AroundSignatureCheck`, hands over the real array. The store runs the same check with and without it |
| 3. No independent adversarial assessment | Not done. Waived by the owner on 1 January 2027, after the second review |
| Clarification: 28 of 41 | The regression cases and the controls are counted separately above, and the PRD criterion says the same |

- **Why no race.** Every byte of the provider's array differs from the requested data for the whole
  verification, so a verifier that read one byte of it at any moment would refuse the signature. A racing writer
  shows less and depends on timing. The second thread adds only that the writer does not hold the store's lock.
- **Limit of the hook control.** It shows that the hook gets what the provider wrote. It would not notice a hook
  that handed over a later clone of that array.
- **Stable:** 80 of 80 runs pass, 40 of them with the server garbage collector. With a writer that never
  finishes and a one-second limit, all eight cases fail at the wait.
- **Cost:** the hook adds 24 bytes of allocation to a store call (Ed25519, 32 bytes: 832 to 856). The table
  below is from `8aa2b35`.

### Second external review, of `df8c841`

The [review](https://github.com/OpaqAI/crypto-dotnet/pull/160#pullrequestreview-6585199874) found the concurrency and array handling resolved.
It left two items and one simplification.

| Point | What was done |
| --- | --- |
| 1. No independent assessment | Not done. Waived by the owner on 1 January 2027 |
| 2. NFR-6 rule 1 and its first criterion against `KeyPairSigner_StillDoesNotCheckWhatTheProviderReturns` | Valid. Rule 1 and the criterion name `KeyPairSigner.SignAsync` as the exception, and keep the shape of the result apart from the signature. FR-7, FR-12b, rule 3, the last criterion, the XML docs and the test say the same. No check was added |
| Simplification: the hook made the test run the check | Accepted. `BeforeSignatureCheck` gets the provider's array only, and the store always makes the check itself |

- **The cross-thread case now.** The store calls the hook, a second thread overwrites every byte of the provider's
  array, and the test waits for it (30 seconds, then it fails). Then the store verifies. The test checks that the
  hook ran once and that the array is still overwritten after `SignAsync` returns.
- **The hook control now** has a provider that signs other data, so the store must still refuse the signature after
  the hook has run. It therefore also catches a hook that runs after the check or replaces it. The limit above
  stays: it would not notice a later clone.
- **The `KeyPairSigner` control** has one more result, 64 bytes that do not verify, so it covers the signature
  apart from the shape.
- **Cost:** the unset hook no longer allocates. A store call is back to 832 bytes (Ed25519, 32 bytes).
- **Stable:** 80 of 80 runs pass, 40 of them with the server garbage collector. A writer that never finishes, with
  a one-second limit, fails all eight cases at the wait.

Does any other member fall short of the first criterion? Each one was given bad results by a scratch program.

| Member | Malformed result | Wrong result of the right shape |
| --- | --- | --- |
| `KeyPairSigner.SignAsync` | **Returned** (`null`, empty, 2 bytes) | **Returned** |
| `CapableInMemoryKeyStore.SignAsync` | Refused | Refused |
| `CapableInMemoryKeyStore.DeriveSharedSecretAsync` | Refused | **Returned**, 32 zero bytes included (X25519 and P-256) |
| `CapableInMemoryKeyStore.GenerateAsync` | Refused | Refused when the halves do not match or the type is another |
| `CapableInMemoryKeyStore.ImportAsync` | Refused | Refused. A valid pair of another key blames the caller (see the observation below) |

Not run again here: existing hostile-store and hostile-producer tests show that `KeyInstanceSigner` and the store's
`SignDigestAsync` refuse both kinds. `KeyPairSigner.SignDigestAsync` has no injected component.
`RandomSourceExtensions.GetBytes` has no result to check, since the source fills the library's own array. FR-7b rule 11 already says that key agreement is checked for length only. The first criterion
did not, so it now names that member too.

Gates on the source of `d9ddd70`, with the documents as committed after it: the Release build has 0 warnings and 0
errors, 2,784 + 49 tests pass with 0 skipped, the ten samples exit 0, ApiCoverageCheck passes, and the script checks
pass (13 action references pinned, 42 tests).

### Sweep: every place in `src/` that hands bytes to an injected component

A scratch program overwrote what each component was handed and rewrote what it had returned. "Safe" means
nothing the library or the caller relies on afterwards changed.

| Place | What goes out | Result |
| --- | --- | --- |
| `CapableInMemoryKeyStore.SignAsync` → `ICryptoProvider.Sign` | Data | **Defect, fixed here** |
| | Private key | Safe: a copy, wiped after the call |
| `CapableInMemoryKeyStore.DeriveSharedSecretAsync` → `DeriveSharedSecret` | Peer key | Safe: the store's own copy, checked before the call and not read after it |
| | Private key, and Z coming back | Safe: both are copies |
| `CapableInMemoryKeyStore.GenerateAsync` → `IKeyGenerator.Generate` | Nothing | Safe: the returned pair is copied and then validated |
| `CapableInMemoryKeyStore.ImportAsync` → `IKeyGenerator.FromPrivateKey` | Private key | Safe: the transfer's own buffer, read once and then wiped. See the observation below |
| `CapableInMemoryKeyStore.SignDigestAsync`, `KeyPairSigner.SignDigestAsync` | Digest | No injected component: `Secp256k1Recoverable.Sign` |
| `KeyPairSigner.SignAsync` → `ICryptoProvider.Sign` | Data | **Defect, fixed here** |
| | The signature coming back | **Defect, not named in the issue, fixed here** |
| | Private key | Safe: a copy, wiped after the call |
| `KeyInstanceSigner.SignAsync`, `SignDigestAsync` → `ICapableKeyStore` | Data, digest, and the signature coming back | Safe: two copies, and the result is copied |
| `RandomSourceExtensions.GetBytes` → `IRandomSource.Fill` | The array it returns | By design: FR-23 rule 3 and the XML docs say so. Read, not run |
| `KeyPair.WithPrivateKey`, `TransferableKeyMaterial.Consume` | Private key, to the caller's own callback | Not injected components. `Consume` wipes its buffers afterwards. Read, not run |

**Observation, not fixed, same at `312dd3a`.** On import, a generator that returns a consistent pair of a
*different* key gets `ArgumentException(request)`: "The transferred public key does not belong to the
transferred private key." The store refuses the key, so nothing wrong is stored, but it blames the caller for
the generator's fault. This is the kind of misattribution #110 fixed for key agreement. It needs its own
decision, so it is left for the owner.

### Cost of the extra copy

Median of 600 calls, two runs each. NIST curves were not compared: a signature there takes about 70 ms here.

| Call | Before | After | Allocated before | Allocated after |
| --- | --- | --- | --- | --- |
| Store, Ed25519, 32 bytes | 55 to 60 µs | 56 to 57 µs | 776 B | 832 B |
| Store, Ed25519, 1 MiB | 4.26 to 4.28 ms | 4.31 to 4.32 ms | 1.05 MB | 2.10 MB |
| Store, secp256k1, 1 MiB | 0.94 ms | 1.02 ms | 1.06 MB | 2.11 MB |
| `KeyPairSigner`, Ed25519, 32 bytes | 25 to 28 µs | 24 to 28 µs | 408 B | 552 B |
| `KeyPairSigner`, Ed25519, 1 MiB | 2.85 to 2.86 ms | 2.86 to 2.88 ms | 360 B | 1.05 MB |
| `KeyPairSigner`, secp256k1, 1 MiB | 0.46 ms | 0.48 ms | 4.5 KB | 1.06 MB |
| Store, unknown alias, 1 MiB | 35 µs | 35 µs | 1.05 MB | 1.05 MB |

`KeyPairSigner` has no size bound, so its copy is as large as the caller's data.

### Not a breaking change

With a provider that only reads its input, as `DefaultCryptoProvider` does and `ReadOnlySpan<byte>` asks for,
every signature and exception is the same as before. Only a provider that writes to read-only memory sees a
difference.

### Not checked

- No independent adversarial test was made (waived, see above).
- The cost on the NIST curves.
