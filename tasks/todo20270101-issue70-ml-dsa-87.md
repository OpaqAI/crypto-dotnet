# Issue #70: ML-DSA-87, end to end

Branch `feat/ml-dsa-87-issue-70`, from `feat/post-quantum-api-issue-72` at `610ea65`. Milestone 3.0.0. This is pull
request 2 of the design in [`todo20270101-issue72-post-quantum-api.md`](todo20270101-issue72-post-quantum-api.md):
sections 3.4 to 3.9, FR-26 in section 5, and section 6. That design was put to the owner, so this plan does not repeat it
and adds no approval stop. #161 and #163 must merge first.

**Fixed by the design:** pure ML-DSA-87, empty context, hedged, no options. Private keys are the 32-byte seed. JWK for
ML-DSA-87 only. No hybrid. Two of these are defaults the owner was told about and did not object to, not approvals: no
context, and the reference store's 512-byte alias limit.

**Not in this pull request:** #73, #74, #75, #76, #77, and the older gaps already reported: JSON output of `KeyPair`,
`KeyPairSigner` not checking signatures, the pinning test, and the `algorithm` parameter name.

## Steps

1. [x] Red: the enum member alone fails `KeyTypeDispatchTests`. Then the lengths, multicodec, generator, validity.
2. [x] Sign and verify in `DefaultCryptoProvider`; the store id `ml-dsa-87` and its 4627-byte signature length.
3. [x] Multikey in the `u` form.
4. [x] JWK: `AKP`, with the check that both halves of a private JWK match.
5. [x] #155 with a 4627-byte signature: `ProviderDataCopyTests`, `BeforeSignatureCheck`, the store's own check and
   `KeyInstanceSigner`'s.
6. [x] Vectors through the public API: NIST key generation, RFC 9964's example, Wycheproof. Each runs on all five platforms.
7. [x] Samples; README with the conformance table and its approval column; PRD FR-26 and the amendments; concept;
   changelog.
8. [x] Merge #163's branch forward for the last time. Then undo each guard once and see its test fail.
9. [x] Full suite, samples, `ApiCoverageCheck`, README checks, `input-validation-sweep`, and `adversarial-pass` by an
   independent agent on the final code.
10. [x] Pull request, based on #163's branch, with #70's plan items and "Done when" boxes answered one by one.

## Review

**1 January 2027.** ML-DSA-87 is in, as FR-26 describes it. All runs below were on macOS arm64. The pull request's checks
cover the other platforms. #163's branch did not move while this was built, so there was nothing to merge forward.

*Gates.* The Release build has no warning. 3,874 + 51 tests pass, all ten samples exit 0, `ApiCoverageCheck` is clean, and the
package contents check, the README's hash program, the action pins and the release-script tests pass. The README's new
example runs as written.

*A problem from #163, found here.* The release smoke test makes a key of every type, writes its JWK and signs with it. An
ML-KEM key can do neither, so the 3.0.0 release would have stopped there. No pull request check runs that program. It now
encapsulates with such a key, and passes against a package built from this branch. The repair was later moved to #163.

*Public vectors.* NIST key generation through the public generator (25 cases), Wycheproof's 241 verification cases, and
RFC 9964's example: key, JWK and JWS.

*#155 with a 4627-byte signature.* The store's and the signers' data and signature copies, `BeforeSignatureCheck`, and both
signature checks are covered by `ProviderDataCopyTests`, `MlDsa87SigningTests` and `KeyInstanceSignerTests`.

*Guards undone one at a time.* 71 cases, and each makes at least one test fail. Three of the first 65 survived: two had no
test for this key type (the message of `ToUncompressed`, and the copy `KeyInstanceSigner` makes of the store's result) and now
have one. The third was held by a test class that the run had left out.

*Input validation sweep.* More than 960 calls with absent, wrong-shape and valid-looking input across every public member
that takes the new type. No mismatch.

*Adversarial pass.* An independent agent attacked `8eee9ef` and completed. It found no forgery against a real key, no wrong
exception type, no key confusion and no way past a boundary. Its findings:

| | Finding | Answer |
|---|---|---|
| 1 | Some public keys, such as 2592 zero bytes, accept signatures that anyone can make (low to medium) | Correct under FIPS 204 and Wycheproof, so the behavior stays. FR-26 rule 5, three XML docs and the README now say it, and a test shows it |
| 2 | A refused `ToPrivateJwk` left the seed in memory as a string (low) | Fixed: every check comes before the string |
| 3 | The garbage collector could leave a copy of the seed from two unpinned arrays (low) | Fixed: one is pinned, and `ToPrivateJwk` no longer copies the key |
| 4 | The XML docs did not say that each signature leaves an expanded private key in memory (low) | Documented on the provider, the key pair, the signer and the store |
| 5 | Four smaller statements: that signatures always differ, that every other type throws for a wrong-length key, when `alg` is read, and no advice against one seed for two key types | Fixed or added |

What it tried that found nothing:
- Every length from 0 to 5,299 for keys and signatures; the BouncyCastle assembly missing.
- 37,016 single-bit changes to a signature, 20,736 to a key, every value of the 83 hint bytes, 20,000 random signatures,
  signatures with a context, HashML-DSA signatures, and messages of up to 300 MB.
- Other spellings of a Multikey, `pub`, `alg` and `kty`; JWKs that mix members of two key types.
- The key under all 14 algorithm ids, relabelled pairs, and imports with another key's public half.
- 20 hostile providers, 8 hostile generators and 15 hostile stores; buffers rewritten before, during and after a call; a key
  deleted, replaced or disposed under a live signer.
- Secrets in messages and `ToString()`; a registered random source; 2,900 signatures of one message, all different; 4,800
  parallel rounds.

*Second round, on `fb88911`, which holds those fixes.* The same agent confirmed them. With four threads signing and exporting
while the garbage collector was forced, the first version left 41 copies of a seed in memory and the fixed one none. Every
result and message of `ToPrivateJwk` is the same as before the fix. It reported four small points, all fixed:

| | Finding | Answer |
|---|---|---|
| 1 | The advice against one seed for two key types gave a reason that is not true for Ed25519 | It now names P-256 and secp256k1 |
| 2 | The changelog and `KeyStoreAlgorithms.MlDsa87` still promised that signatures differ, whoever signs | Reworded |
| 3 | The README and FR-24 rule 8 left out that generating and importing a key also leave an expanded private key | Added |
| 4 | No test held the order that fixes finding 2 of the first round | `ToPrivateJwk_EncodesTheKey_OnlyAfterEveryCheck` reads it from the compiled code |

It also measured that `Dispose` can wait a few milliseconds for `ToPrivateJwk` on the same pair, because the key is now
borrowed and not copied. `WithPrivateKey` already documents that.

After `fb88911` only documentation, comments and tests changed. The pass did not see those.

Not tested by it: Linux, Windows, x64, and a failing platform random generator. It cited FIPS 204 from memory; I have since
checked every FIPS 204 section and algorithm number this branch cites against the published standard.

**Update for the first external review, 1 January 2027.** #163 at `c5d59e0`, which has the final #161 (`2ae3c0a`), is merged in.

*Conflicts.* `CHANGELOG.md`, `README.md`, `netcrypto-prd.md` and the XML docs in `IKeyGenerator.cs`. #161's corrected text about
restoring BouncyCastle replaces the old one, and the README and `FromPublicKey` now warn about the weak keys of both
algorithms. No statement in `src/` conflicted.

*One test of this branch had to change.* #161 taught the seam test to count `CopyTo` as a copy, and the pinned copy of the ML-DSA
seed is made with it. The test now expects that one copy. It still requires that the copy is pinned and cleared.

*Which revision the adversarial pass covers.* It attacked `8eee9ef`, then `fb88911`. Both already held #155 and #161's
`201e40e`. This is everything in `src/` that changed after `fb88911`:

| Commit | What changed in `src/` | Who attacked it |
|---|---|---|
| `3616136` | XML docs only | No attack needed |
| `c5e4f36` (#161) | The backend refuses a result made without asking for the random bytes, signatures included | Attacked on #161 at that commit |
| `8693bdb` (#161) | A disposed generator does not count as a draw; a secret is cleared when its operation fails | Attacked on #161 at that commit |
| `c5d59e0` (#163) and the merge | XML docs only | No attack needed |

No pass has attacked the merged revision as a whole. The pull request has the test runs on it.

*The tests of both branches against each other.* After the merge, 15 guards were undone where they meet: the fixed backends and
shared instances of both algorithms, both checks of the draw, the cleared and the pinned copies, and a refusal of the zero key.
Each made a test fail.

**After the first external review of #163, 1 January 2027.** #163 at `8c0c424` is merged in. Conflicts: `CHANGELOG.md` and
`tasks/lessons.md`, both sides kept. In `src/` the merge brings XML docs only, and this branch changes nothing there. The review
found three kinds of fault in #163, so this branch was searched for the same three:

- [x] *Advice for store authors.* No fault found. FR-26 rule 7, FR-7b rule 11, the README's implementor rules and the docs of
  `KeyStoreAlgorithms.MlDsa87` tell a store to check the length and the signature, and promise nothing about which error a remote
  backend gives. One sentence in the README and one in the `Signing` sample still said that every ML-DSA-87 signature has fresh
  random bytes. That is true for `DefaultCryptoProvider`, and now they say so.
- [x] *Which vector cases reach what.* The counts were right: all 241 Wycheproof cases run through the public provider. Added: none
  reaches a key store, because a store only signs and the file has no private keys. The NIST record now says which groups run
  through the public API (both key-generation groups and the encapsulation-key check) and which run only below it.
- [x] *Samples that did not clear secrets.* `Jwk` left a decoded seed and two key pairs, and did not say that the private member of a
  JWK is a string nobody can clear. `Signing` signed with `PrivateKey`, which returns a copy, and left its key pairs. The loop in
  `Keys` did both. All fixed. The older sections of these samples, for the classical key types, are as they were.

**After the first external review of #164, 1 January 2027.** The
[review](https://github.com/OpaqAI/crypto-dotnet/pull/164#pullrequestreview-6587180986) of `c4cbeea` has two findings. Both are
valid, and the first also applied to ML-KEM, which is on `main` since #163. Both algorithms are fixed here.

- [x] *P2: random bytes were drawn before the seed was checked.* With a failing platform generator, a wrong seed was a
  `CryptographicException`. `MlDsa87.Sign` now checks the seed and the context first. The review suggested the provider. The check is one
  level lower, so that every caller has it. `SignWithRandomness` keeps its checks.
- [x] *The same order in `MlKem1024.Encapsulate`*, which the review did not mention. It now makes its private copy of the public key
  and checks it, the modulus check included, before the draw. The checked copy is what the backend gets, and it is checked once.
  `EncapsulateWithRandomness` still checks its key. Nothing in the assembly calls it now: the work it shared moved to the
  private `EncapsulateChecked`.
- [x] *P3: an `AKP` `pub` was decoded before its length was checked.* A `pub` of 1,048,576 characters cost 2,098,216 bytes to refuse.
  It must now be 3456 characters before it is decoded. Nothing that was accepted is refused, and nothing new is accepted.
- [x] *The same two faults elsewhere in the code that is new in 3.0.0.* Every draw and every copy in `src/` was read. None found: the store checks
  the ciphertext length and the size of the data before it copies them, and key generation takes no key. **Published code has the copy
  and stays as it is:** the OKP and EC members in `JwkConverter` (2,098,224 bytes for the same text), `DefaultKeyGenerator.FromPublicKey`,
  the `KeyInstanceSigner` constructor, `TransferableKeyMaterial.FromKeyPair` and `ToPublicJwk(KeyPair)`. The last three copy an array that
  the caller's own object already holds.
- [x] *Samples, a suggestion from the review of #163.* A failed check in nine samples called `Environment.Exit`, which skips every
  `using` and `finally`. It now throws to a catch at the outer entry point, which returns 1. In a scratch copy, one late check of each
  sample was made to fail, before and after the change: the exit code is 1 both times, and the cleanup ran only after it. In `KeyAgreement`
  the six secret arrays and in `Jwk` the decoded seed were all zero by then.

*Tests.* `PlatformGeneratorFailureTests` loads a copy of the built assembly in which only the body of `DefaultRandomSource.Fill` is
changed, to throw. It shows the exceptions themselves. `RandomSourceWiringTests` reads the order from the compiled code. 39 changes
to the source were tried: each guard removed, narrowed and moved, and the survivors below. 38 fail a test. The other removes
the check of the decoded length, which no input can reach today; it stays because an application can run with a later decoder.

*Gates.* `main` at `ddc3b2d`, which has #168, is merged in without a conflict. 3,898 + 51 tests pass, all ten samples exit 0, the
release smoke test passes against a package built from this revision, and the input validation sweep has no mismatch in 964 calls. (The
number varies by a few, because the sweep skips a change that leaves a random signature as it was.)

*Adversarial pass.* An independent agent attacked `2057e6c` and completed. It found no way to get a wrong result, to have unchecked input used,
or to leak the random bytes. Its findings:

| | Finding | Answer |
|---|---|---|
| 1 | No test covered a generator failure through `KeyPairSigner`, the store or `KeyInstanceSigner` (low to medium) | Test added for all three |
| 2 | The tests saw that something is cleared after a draw, not what (low) | They now require the local that was filled, for all five draw methods |
| 3 | A copy of the seed made by `DefaultCryptoProvider.Sign` would go unnoticed (low) | Test added for both providers |
| 4 | `CapableKeyStore` passed in silence when an expected refusal did not come, and only printed its comparisons (low to medium) | Fixed: seven refusals throw if they do not come, and the comparisons are checks. Leaving out each refused call now ends in exit code 1 |
| 5 | Three places copy the whole public key before they check it (low) | Published code, listed above |
| 6 | `MultibasePublicKey` of an ML-KEM key takes time in the square of its length: 17.5 ms for a valid one, 8 s for 64 KB (low) | Base58 in `NetCid`, and only a key object the caller built with a wrong length gets there. Not changed |
| 7 | The new comment in the samples said that all keys are cleared; the older sections do not dispose every pair (low) | Comment corrected |
| 8 | Two statements that were out of date, no mention of `CryptographicException` on `KeyPairSigner.SignAsync`, and a test name that claimed too much (low) | Corrected |
| 9 | Three of the tests that read compiled code fail under coverage instrumentation (nit) | No check runs with coverage |

What it tried that found nothing:
- 11,746 calls with the generator working, failing, and failing half way, through the providers, `KeyPairSigner`, the store and
  `KeyInstanceSigner`.
- 440,000 encapsulations while three threads rewrote the key. No unchecked key reached the backend in the 400,000 where that can be seen.
- 620,223 generated JWKs with the old and the new code: the same answer, bytes, exception type and parameter name each time. 1,500,000 calls
  while the JWK was rewritten.
- Inputs of 64 MiB: no refusal allocated more than 1,024 bytes. 20,000 malformed texts of the right length: one message, without the text.
- 4,000 draws searched for bytes that were not cleared: none.
- Each of the 149 checks in the other nine samples made to fail: exit code 1 every time.

*Which revision the passes cover.* This continues the table above:

| Commit | What changed in `src/` | Who attacked it |
|---|---|---|
| `9e0bbae` | The three fixes above, and XML docs | Attacked at `2057e6c`, which has the same `src/` |
| The commit after `2057e6c` | XML docs only | No attack needed |

That pass looked at the changed code and its callers. Still no pass has attacked the whole merged revision. Not tested by it: Linux,
Windows, x64, and a real failure of a platform generator.
