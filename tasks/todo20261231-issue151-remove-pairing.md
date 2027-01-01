# Issue #151: remove the pairing-based schemes in 3.0.0

Branch `feat/remove-pairing-schemes-issue-151`, from `main` @ `bdabd22`. Milestone 3.0.0.
The owner approved starting this removal on 31 December 2026, so this plan is committed and carried
out without a second stop.

## Goal

NetCrypto 3.0.0 has no plain BLS, BBS, blind BBS, pseudonym or holder-custody code, no native
library of its own, and no Rust build. A BLS12-381 key is refused on every import path with the same
typed error as any other key type NetCrypto does not support.

## Decisions this plan works from

- Outright removal: no gate, switch, deprecation window or obsolete shim.
- `KeyType.P521` is not pinned. It goes from 7 to 5. The changelog says the number changed and that
  persisted data should use names.
- `KeyStoreOperation.SignDigest` keeps 5. This plan first moved it to 4 by analogy with `P521`, but
  the owner had accepted only `P521`. Corrected in the PR #154 review.
- Nothing may refer to BBS, BLS12-381 or zkryptium, except: refusal tests, the changelog, records
  under `tasks/`, the concept document's decision record, and `PublicAPI.Shipped.txt` with its
  `*REMOVED*` counterparts in `PublicAPI.Unshipped.txt` (the analyzer needs both until release).
- Released changelog sections and existing `tasks/` files stay as they are.
- No version bump, no promotion of `PublicAPI.Unshipped.txt`, no tag.
- Left alone on purpose: the key-agreement exception mapping in `RouteToProvider` (#110), action
  pinning (#68), checksum format (#86), and anything for ML-KEM or ML-DSA (#71, #72, #70).
- `IRandomSource`, `IRecoverableDigestSigner`, `Secp256k1Recoverable`, `Keccak256` and all
  secp256k1 code stay.

## Steps

- [x] 1. `src/`: delete 21 pairing-only files, remove the BLS and BBS arms elsewhere, keep every
      `KeyType` switch explicit with a throwing default (issue #78), drop the package reference, the
      `runtimes/` item and `AllowUnsafeBlocks`, and record the API change in `PublicAPI.Unshipped.txt`.
- [x] 2. `native/`, `tools/bbs-cross-check/`, the BBS sample, `rust-audit.yml`, `.gitignore`, solution.
- [x] 3. Tests: delete pairing-only files, move shared coverage first (map below), add refusal tests.
- [x] 4. Samples and the release smoke program.
- [x] 5. Workflows: no Rust or native jobs; the release admission tests keep a job; `pack` needs
      `release-metadata`; the package is checked for having no `runtimes/` folder.
- [x] 6. Documents: README, PRD, concept (new decision row 13), changelog, `CLAUDE.md` and
      `AGENTS.md` (kept identical), skills, samples README.
- [x] 7. Gates: warning-free build, full suite, every sample, `ApiCoverageCheck`, Python tests, pack
      and package listing, smoke against the local package, search for leftover names.
- [x] 8. Refusal tests shown to be genuine by mutation.
- [x] 9. Input-validation sweep of the changed import paths.
- [x] 10. Independent adversarial pass; check each finding; fix what is real.
- [ ] 11. Push, open the PR ("Refs #151", milestone 3.0.0), confirm it closes nothing, wait for checks.

## Baseline, `bdabd22`

- `dotnet build NetCrypto.sln -c Release`: 0 errors.
- `dotnet test --filter "Category!=NativeFFI"` without the native library: 3,104 + 49 passed, 0 failed.
- `dotnet test --filter "Category!=BbsAbsent"` with the native library: 3,686 + 49 passed, 0 failed.

## Test coverage map

31 files under `tests/` were deleted whole and 35 edited. Every removed test was read for coverage of
code that stays.

| Removed | Covered shared code? | Where that coverage is now |
| --- | --- | --- |
| `Crypto/Bbs*`, `DefaultBbsCryptoProviderTests`, `HolderState*`, `Vectors/bbs-*.json`, `Program.cs` (the entry point for a holder-state probe) | No | Nothing to move |
| `Crypto/Bls*` | No: curve arithmetic and encoding of the removed curve | The refusal of these keys is in `RemovedPairingSchemesTests` |
| `KeyStore/BbsByReferenceTests`, `BbsBlindSigningTests` | Same rules as plain signing: input bound, unavailable provider, wrong length, null, wrong key | Already covered for `SignAsync` in `CapableKeyStoreHardeningTests`, `CapableKeyStoreBoundaryTests` and `CapabilityHonestyTests` |
| `CapableKeyStoreHardeningTests`: 13 tests | 12 no. `ABbsProviderCannotRewriteThePayload…` tested a second copy of the input that only the removed path had | Not replaced. Plain `SignAsync` never made that copy (see "Found, not changed") |
| `CapableKeyStoreBoundaryTests`: 2 tests, and the provider-failure rows that used the removed backend's exception type | Yes: how an unknown backend exception is mapped | Same rows, with a private `VendorSdkException` in its place |
| `PreCancelledTokenTests`: 8 tests | The same rules on the shared lock and token | The Sign, Agree, Generate, Import and Delete rows stay |
| `ServiceCollectionExtensionsTests`: 19 tests | One: `AddNetCrypto` registers each default once | `AddNetCrypto_CalledTwice_RegistersOnlyTheDefaultSingletons` |
| `DefaultKeyGeneratorTests.Generate_ManagedDrawKeyTypes_ManyKeysAreAllDistinct` | Yes, for secp256k1 | `Generate_Secp256k1_ManyKeysAreAllDistinct` |
| `RandomSourceWiringTests`: IL checks on two draw methods | Yes, for secp256k1 | Same checks on the one method left |
| `PublicApiHygieneTests.ExportedSurface_ContainsNoBackendOrNativeTypes` | Yes | `ExportedSurface_ContainsNoBackendTypes`, with a positive control |
| `KeyTypeDispatchTests`: 4 tests on the pseudonym request | The record pattern it shared with `KeyGenerateRequest` | The `KeyGenerateRequest` tests stay |
| `ReviewRegressionTests` 7, `ZeroizationTests` 2, `DefaultCryptoProviderTests` 8, `KeyInputValidationTests` 3 | No | Nothing to move |

Traits `NativeFFI` and `BbsAbsent` are gone, so `dotnet test` with no filter runs everything.

## Remaining mentions of the removed schemes

`git ls-files | xargs grep -i -E 'bbs|bls|blst|zkryptium|pairing'`, with every hit accounted for:

| File | Why it stays |
| --- | --- |
| `CHANGELOG.md` | Released sections, and the `[Unreleased]` entry for this removal |
| `src/NetCrypto/PublicAPI.Shipped.txt`, `PublicAPI.Unshipped.txt` | The analyzer needs the shipped line and its `*REMOVED*` line until the next promotion |
| `netcrypto-concept.md` | Decisions 6, 7 and 8 as written, and the new decision 13 |
| `tests/…/NonFunctional/RemovedPairingSchemesTests.cs` | The refusal tests |
| `tests/…/Crypto/KeyTypeExtensionsPointPredicateTests.cs` | The ordinary word: "prefix/length pairing" |
| `tasks/` | Records, this file included |

The same search on file names finds only records under `tasks/` and the refusal tests. "Native" remains
where the text is about NSec's libsodium, the platform's own cryptography, or the absence of a native
library. `Nethermind` remains once more, in the concept document's 2026 open question about a Keccak source.

## Review

All dates are 31 December 2026 and 1 January 2027, local time. macOS is arm64, SDK 10.0.405. Linux is the
`mcr.microsoft.com/dotnet/sdk:10.0.405` container on the same machine, from a clean clone.

### Gates

| Gate | Result |
| --- | --- |
| `dotnet build NetCrypto.sln -c Release -warnaserror` | 0 warnings, 0 errors. macOS at `ff7c083`, Linux at `452d359` |
| Full suite, macOS, before the review fixes | 2,664 + 49 passed, 0 failed |
| Full suite, Linux, `452d359` | 2,690 + 49 passed, 0 failed (26 new tests) |
| Ten samples | Each exits 0, on both |
| `tools/ApiCoverageCheck` | OK, on both |
| `.github` Python tests | 9 passed |
| `dotnet pack`, then `unzip -Z1` | `lib/net10.0/NetCrypto.dll` and `.xml`, README, nuspec and package metadata. No `runtimes/`, and no Nethermind dependency in the nuspec |
| Smoke program against that package from a local feed | Passes, exit 0, on both |
| The workflow's package check, run on altered packages | Passes the real one. Fails one with a file added under `runtimes/`, one without the DLL, and a missing package |
| Links in tracked documents outside `tasks/` | All resolve |

**Two things went wrong on macOS.** The first full run after the test edits had 7 failures out of 2,664, all
`AppleCommonCryptoCryptographicException`, "No keychain is available", while the machine was heavily loaded.
The next two full runs passed. Later the machine's keychain stopped answering: every elliptic-curve key
import on macOS then hung, in the smoke program that had passed earlier too. So the final commits were
tested on Linux first. They change tests and documents only.

After the machine restarted on 1 January 2027, the keychain worked again. At `f0a5a1c` on macOS the build had
0 warnings and 0 errors, 2,690 + 49 tests passed, all ten samples exited 0, `ApiCoverageCheck` passed, and the
9 release-script tests passed. Windows is left to CI.

An early commit contained compiled Python files by mistake. It was corrected before anything was pushed.

### Refusal tests shown to be genuine

Each change was made in a copy, and each failed at the intended assertion: accept `0xEA`/`0xEB` (4 tests fail),
accept the OKP curves (4), repeat the `crv` in the message (the EC rows), let P-521 take 48 bytes (1),
advertise a removed algorithm id (1), add a class with a native import (1), add a seventh enum member (26),
give the generator a default arm that answers (4), accept 7 in `KeyStoreCapability` (2), in
`MultibasePublicKey` (3) and in `EnsureOnCurve` (1), accept operation 6 (1), treat `BLS12381_G2` differently
(4), skip the key-type check in `KeyInstanceSigner` (1).

### Input-validation sweep

A scratch program made 45,599 calls with absent, wrong-shape and well-formed-but-wrong input: six key types
and five undefined values, over every method that takes a key type, plus 12,291 multicodecs and 7,800 JWKs. It ran against this
package and against 2.0.0 from nuget.org. The output is identical except for 845 lines, all the message
"Unsupported OKP curve; expected one of Ed25519, X25519", which used to list the two removed curves too. Every
fault named a parameter, apart from the `CryptographicException` that the PRD documents (FR-8) for an
off-curve point. A further 6,132 calls gave 6 and 7 the same answers as 4321.

### Independent adversarial pass

One pass by a separate agent, about 30 minutes, which wrote and ran exploit code against the package and 2.0.0.
No removed key could sign, verify, agree, be imported or be stored, and no check was missing from the store
operations that stay. No file under `src/` changed afterwards, so no second pass was needed.

| # | Finding | Outcome |
| --- | --- | --- |
| 1 | `MultibasePublicKey` of a G1 key read back as 5 gives a P-521 string over 48 bytes instead of failing | True, and the PRD and changelog said otherwise. Both corrected, and a test pins that the string does not decode. The getter is unchanged: its documentation says it encodes the key as given, and a length check would change it for every key type |
| 2 | `CapableInMemoryKeyStore.SignAsync` hands the provider the same array it verifies against | True, and the same in 2.0.0. Not changed here, see below |
| 3 | A stored generate request with 5 creates a P-521 key, and code compiled against 2.x gets wrong answers | True. The changelog now says both |
| 4 | The refusal tests missed eight entry points, the retired operation numbers and one curve spelling | True. 26 tests added, each kind seen to fail |
| 5 | The package check looks only under `runtimes/` | True, and it is what FR-21 asks for. Nothing in the project packs a native file anywhere else. Left as it is |
| 6 | `KeyPairSigner.SignAsync` lets a provider write to the caller's array | True, and the same in 2.0.0. Not changed here |

### External review of `6159b52` (PR #154, 1 January 2027)

Both points were reproduced with JSON written by the published 2.0.0 package, and both were accepted.

| Finding | Outcome |
| --- | --- |
| The changelog recommended names, but the default `JsonStringEnumConverter` still reads 5 as `P521`, and writing it back by name makes that permanent | The changelog now gives the 2.x number table, says to translate before 3.0.0 reads the data, and recommends `allowIntegerValues: false`. Three test cases use the literal 2.0.0 payload: the two lenient readers create a P-521 key, and the strict reader refuses |
| Moving `SignDigest` from 5 to 4 breaks capabilities stored by secp256k1 users, without need | `SignDigest = 5` is explicit again. 4, 6 and 7 are retired. A test reads the 2.0.0 capability, and the retired-number test covers 4, 6 and 7 |

With both fixes undone in a copy of the tree, three tests failed: the 2.0.0 capability, operation 4, and the
strict reader. With them in place, macOS gives 0 warnings and 2,694 + 49 tests passed. The one change under
`src/` restores the 2.0.0 value, so no second adversarial pass was run.

Re-review of `f860408` confirmed the enum fix and found one more problem, also accepted: the strict converter
the changelog named applies to every enum, so it refused the number in a converted capability's `Operation`.
The changelog and PRD now name `JsonStringEnumConverter<KeyType>(allowIntegerValues: false)`, and one test reads
the leftover G1 request, the converted capability and a named P-521 request with the same options. With the
converter for every enum put back, that test fails at `$.Operation`. The full suite stays at 2,694 + 49, all
passed on macOS.

### Found, not changed

- **`CapableInMemoryKeyStore.SignAsync` makes one copy of the data, where NFR-6 rule 3 asks for two.** An
  injected provider that overwrites the buffer it was handed and signs that gets a valid signature over other
  bytes returned to the caller. 2.0.0 does the same. `CreateSignerAsync` signers are not affected, because
  `KeyInstanceSigner` checks against its own copy. The fix is one copy and one test. Filed as #155.
- `KeyPairSigner.SignAsync` passes the caller's own buffer to the provider. Same origin.
- No test compares two different capability `Revision` values.

### For the issues that build on this

- **#68.** `uses:` left to pin: `build.yml` has checkout twice and setup-dotnet once; `release.yml` has checkout
  four times, setup-dotnet three times, download-artifact twice, and upload-artifact and NuGet/login once each.
- **#86.** `SHA256SUMS.txt` now has one line, for the `.nupkg`.
- **#110.** `RouteToProvider` keeps its key-agreement exception mapping unchanged.
- **#72, #70.** A new `KeyStoreOperation` starts at 8. 4, 6 and 7 are retired.
- **#71, #72, #70.** The next two `KeyType` members take 6 and 7. The rows for those numbers in
  `RemovedPairingSchemesTests`, and the sentences in the README, PRD and changelog that call them undefined,
  then have to change on purpose. A 2.x number 7 (P-521) would read as one of the new types.
