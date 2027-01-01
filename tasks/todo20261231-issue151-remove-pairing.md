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
- `KeyType.P521` is not pinned. It goes from 7 to 5. The same rule gives
  `KeyStoreOperation.SignDigest`, which goes from 5 to 4. The changelog says the numbers changed
  and that persisted data should use names.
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

- [ ] 1. `src/`: delete 21 pairing-only files, remove the BLS and BBS arms elsewhere, keep every
      `KeyType` switch explicit with a throwing default (issue #78), drop the package reference, the
      `runtimes/` item and `AllowUnsafeBlocks`, and record the API change in `PublicAPI.Unshipped.txt`.
- [ ] 2. `native/`, `tools/bbs-cross-check/`, the BBS sample, `rust-audit.yml`, `.gitignore`, solution.
- [ ] 3. Tests: delete pairing-only files, move shared coverage first (map below), add refusal tests.
- [ ] 4. Samples and the release smoke program.
- [ ] 5. Workflows: no Rust or native jobs; the release admission tests keep a job; `pack` needs
      `release-metadata`; the package is checked for having no `runtimes/` folder.
- [ ] 6. Documents: README, PRD, concept (new decision row 13), changelog, `CLAUDE.md` and
      `AGENTS.md` (kept identical), skills, samples README.
- [ ] 7. Gates: warning-free build, full suite, every sample, `ApiCoverageCheck`, Python tests, pack
      and package listing, smoke against the local package, search for leftover names.
- [ ] 8. Refusal tests shown to be genuine by mutation.
- [ ] 9. Input-validation sweep of the changed import paths.
- [ ] 10. Independent adversarial pass; check each finding; fix what is real.
- [ ] 11. Push, open the PR ("Refs #151", milestone 3.0.0), confirm it closes nothing, wait for checks.

## Baseline, `bdabd22`

- `dotnet build NetCrypto.sln -c Release`: 0 errors.
- `dotnet test --filter "Category!=NativeFFI"` without the native library: 3,104 + 49 passed, 0 failed.
- `dotnet test --filter "Category!=BbsAbsent"` with the native library: 3,686 + 49 passed, 0 failed.

## Test coverage map

Filled in while the tests are edited (step 3).

## Remaining mentions of the removed schemes

Filled in at step 7.

## Review

Filled in as the gates run.
