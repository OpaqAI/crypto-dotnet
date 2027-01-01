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
- [x] Each new test fails with its part of the fix undone, in a copy of the tree
- [ ] `adversarial-pass` by an independent agent, finished before the pull request opens
- [ ] Pull request on `fix/peer-key-rejection-issue-110`: `Refs #155`, no closing reference, checks green

## Acceptance evidence

| Criterion | Evidence |
| --- | --- |
| A provider that overwrites its input cannot get a signature past the store's check | Theory over the eight signing algorithms |
| The same holds when it writes from another thread during the check | Test with a writer thread and a 1 MiB input |
| A provider cannot change the caller's buffer through either member | Tests on both members, all algorithms |
| Each new test fails with the fix reverted | Altered copies of the tree |

## Out of scope

The five older behaviours in #110's Review, a signature check in `KeyPairSigner`, workflows, version bump,
`PublicAPI` promotion, tag.

## Review

All runs are from 1 January 2027, local time, on macOS arm64.

**The adversarial pass is not done.** On 1 January 2027 the owner decided to open the pull request without
it, to say so there, and to ask the external reviewer to run one before the merge. See below.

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
| `adversarial-pass` | **Not done** |

### Adversarial pass: started, not finished

One independent agent was started on `8aa2b35`. The model's safeguards stopped it partway (`[cyber]`, request
`req_011Cic2hJyNvywz24viQA4F7`), and it delivered no report. It was not started again with other wording, and
its work was not taken over here. Whatever it left in its scratch folder is not a result. Someone independent
has to run the pass before the merge.

### Regression tests shown to be genuine

On the unfixed source, 28 of the 41 new test cases fail. The other 13 guard against a wrong fix. 15 altered
versions of the source were each built in a clone, and each makes at least one test fail at its intended
assertion.

| Altered version | Failing cases |
| --- | --- |
| Store: one array again | 17 |
| Store: one array, and the check uses a clone made after signing | 17 |
| Store: one array, compared with a copy before the check | 9 |
| Store: one array, restored before the check | 1, the writer-thread test, in 9 of 9 runs |
| Store: second copy read from the caller's memory | 1 |
| Store: provider gets the caller's memory | 18 |
| Store: check reads the caller's memory again | 1 |
| Store: snapshot before the bound / before disposal and cancellation / before every check | 3 / 2 / 4 |
| Signer: caller's buffer again | 6 |
| Signer: provider's array returned | 5 |
| Signer: `null` result dereferenced | 1 |
| Signer: copy before the key checks / before every check | 3 / 5 |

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

- Linux and Windows. The branch has not been pushed, so CI has not run.
- `origin/main` is not merged in. #68 is on `main` and #157 is still open, so that step waits until the pull
  request can open.
