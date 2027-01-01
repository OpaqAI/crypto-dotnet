# Issue #86: release checksums a consumer can check, and a checked hand-off between jobs

Issue: [#86](https://github.com/OpaqAI/crypto-dotnet/issues/86), milestone 3.0.0. Branch
`chore/release-checksums-issue-86`, started at `2954407`, the head of
[PR #156](https://github.com/OpaqAI/crypto-dotnet/pull/156) (#68). That has since merged as `3c08cdc`,
and `main` is merged in, so the pull request targets `main`.

The owner approved this issue with the milestone plan (decision D6), so the plan gate is met as long
as the work stays inside that decision. Nothing here departs from it. PRD: FR-20, FR-21 and FR-22.

## What is there today

`pack` writes `SHA256SUMS.txt` with one line, the SHA-256 of the `.nupkg` before nuget.org signs it.
Nothing authenticates the file, and the line cannot match the package nuget.org serves. `smoke` and
`publish` use whatever artifact named `package` arrives, and any job in the run can replace it.
`publish` pushes `artifacts/*.nupkg`. The package check looks for one file and for `runtimes/`.

## Facts checked first

- **The content hash links the two copies.** For 2.0.0, `dotnet nuget verify --all` on the nuget.org
  file prints the content hash `P4yILXig…MHJYw==`. That is the base64 SHA-512 of the GitHub release
  asset, and the `contentHash` in `.nupkg.metadata`. The plain SHA-512 of the nuget.org file differs.
  So a consumer does not have to unpack the package. Where the consumer may safely read that hash took
  two adversarial rounds to settle, see Review.
- **Attesting SHA-512.** In `actions/attest` v4.2.2 (`src/subject.ts`), `subject-path` always uses
  SHA-256. `subject-checksums` takes SHA-256 or SHA-512, from a file or a string.
  `gh attestation verify --digest-alg sha512` finds such an attestation: tried on a public project.
- **Which flag ties an attestation to a workflow and a ref.** `--repo` alone accepts any workflow on
  any ref of the repository. `--cert-identity` compares the whole identity,
  `…/.github/workflows/release.yml@refs/tags/v3.0.0`. `--signer-workflow` ignores the ref, and older
  `gh` versions matched it as a prefix. Tried on jq's public tag-triggered attestation: another
  workflow, another tag and a branch are refused.
- **The attestation is not post-quantum.** It is an ECDSA P-256 signature over a SHA-256 digest, with
  a P-384 certificate authority and Rekor's P-256 or Ed25519 log keys. SHA-512 covers the file only.
- **`.psmdcp` is no longer a generated name.** NuGet writes
  `package/services/metadata/core-properties/nuget.psmdcp` since
  [NuGet.Client#7503](https://github.com/NuGet/NuGet.Client/pull/7503). Every NetCrypto release in
  the local cache since 1.7.1 has it. So the list can be exact, with no pattern.

## Decisions

1. **`SHA512SUMS.txt` replaces `SHA256SUMS.txt`.** One SHA-512 line for each package file, in the
   format `shasum -a 512 -c` reads, and one line
   `# NuGet contentHash of NetCrypto <version>: <base64>`.
2. **Digests travel as a job output.** `pack` has one output, `sha512`, with a line for each of the
   three files it hands on. `smoke` and `publish` recompute the lines over everything they downloaded
   and compare the whole text, so a changed, missing, extra or renamed file fails. The step is the
   same few lines of shell in both jobs, and a test keeps them equal.
3. **A separate `attest` job** after `pack` and `smoke`, with `id-token: write` and
   `attestations: write` only and no environment. Its one step gives `actions/attest` the `pack`
   output itself. It downloads nothing, so it cannot attest anything else. `publish` needs it.
   - `actions/attest` rather than `actions/attest-build-provenance`: the latter is now a wrapper
     around the former.
   - It has to run before `publish`, so an attestation can exist for a package that was never
     published. The documentation says so.
4. **Exact names** in the upload, the push and the GitHub release.
5. **`.github/check-package.py`** compares the entry names of both packages with an exact list. It
   also runs on the Linux leg of `build.yml`, so that a change to the package is found in its pull
   request and not at the tag.
6. **`smoke` compares the content hash** NuGet computed when it installed the package with the line in
   `SHA512SUMS.txt`, on all three systems.
7. **Consumers hash the file they downloaded**, with a four-line C# program that calls NuGet's own
   `GetContentHash` and prints nothing else. They already have the .NET 10 SDK, which the package needs.

## Work

- [x] `check-package.py` and its tests
- [x] `release.yml`: digests, hand-off check, attest job, exact names
- [x] `build.yml`: package check on the Linux leg
- [x] Workflow tests that run the steps' own shell
- [x] PRD FR-20 to FR-22, README, changelog, concept question 4
- [x] Pull request against `main`: [#159](https://github.com/OpaqAI/crypto-dotnet/pull/159)
- [x] The two points of its external review, see "External review"
- [x] Re-review: an [independent functional review](https://github.com/OpaqAI/crypto-dotnet/pull/159#issuecomment-8287337163)
  of `95a5245` found no open fault. It did not test adversarial inputs
- [x] #159 merged as `4b4d841`, identical to `95a5245`
- [ ] Independent adversarial test of the README steps. Not done: **waived by the owner** on 1 January 2027, after the
  merge. README says that the steps have not had one

## Acceptance evidence

- [x] Script tests, pin check and actionlint pass; each new test fails when its guard is undone
- [x] A package packed here, and one packed on a runner, match the list
- [x] On a runner, from a temporary workflow with no publish rights: the unchanged artifact passes on
  three systems, and a changed file, an extra file and a missing file fail
- [x] The consumer's steps run against 2.0.0 as far as they go, and the verify command against another
  project's attestation
- [ ] Independent adversarial pass, with each finding checked. Two rounds are done. The third, on the
  final README steps, did not run. On 1 January 2027 the owner decided to open the pull request
  without it and to ask the external reviewer to test those steps. The reviewer did not, and the owner then
  **waived** the third round

Not run from this branch: the attestation itself. It would be a permanent public record that vouches
for a test package. It first runs at a real release.

## Not in scope

The SBOM and author signing (#69), repository settings, tag protection, and version bumps.

## Review

Local runs are on macOS arm64, with the commands in README, "Building from source". No C# changed, so
the .NET suite was not run here. CI runs it on the pull request.

### Gates

| Gate | Result |
| --- | --- |
| Script tests | 42 tests, OK |
| `check-pinned-actions.py` | `All 13 action references in 2 files are pinned.` |
| actionlint 1.7.12 with shellcheck | no findings |
| Mutations: 97 edits to the workflows, `check-package.py` and the README, one at a time in a copy | every one fails a test |
| `check-package.py` on a package packed here (SDK 10.0.405) and on a runner (SDK 11.0.101) | both match the list |
| `check-package.py` on the published 2.0.0 package | refused: the five `runtimes/` files |

`actions/attest` v4.2.2 is `1e69f48acb82d1966a394da916b4c1698aa569d6`: a lightweight tag in
`actions/attest`, on a signed commit.

### On a runner

A temporary workflow, generated from `release.yml`'s own steps and since removed, ran them in
[run 53163726540](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53163726540). It had a read-only
token, no environment, no secrets and no `id-token`. Another job replaced the artifact `package` under
the same name between the checks. The run is red because the last three cases must fail.

| Case | Hand-off check |
| --- | --- |
| Unchanged, on Linux, macOS and Windows, then as in `publish` | passes |
| [A changed package](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53163726540/job/164630633555) | fails, and the next step does not run |
| [An extra package](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53163726540/job/164630747407) | fails, and the next step does not run |
| [A missing file](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53163726540/job/164630844729) | fails, and the next step does not run |

### The consumer's steps, run for real

- On 2.0.0 they stop where they should: that release has no `SHA512SUMS.txt`. The content hash of the
  nuget.org file is `P4yILXig…MHJYw==`, the SHA-512 of the GitHub release asset.
- With a 2.0.0 list written by `release.yml`'s own step, and a stand-in for `gh`, the last command prints
  the line in bash and zsh. With 1.9.1 under the 2.0.0 file name it prints nothing.
- The verify command on public attestations: jq 1.8.2 passes with its own workflow and tag, and is
  refused with another tag or workflow. Without `--cert-identity` it passes. A SHA-512 subject
  (`0mniteck/.pki`) passes with its identity and is refused with another ref.

### Adversarial pass

| Round | Finding | Outcome |
| --- | --- | --- |
| 1 | The README took the hash from text that `dotnet nuget verify` prints, and a package chooses some of that text. A false match was possible | Reproduced, steps rewritten |
| 1 | A second run in the same folder, or pasting into zsh, gave a false alarm | Fixed |
| 1 | Tests missed the workflow's permissions and triggers, the smoke systems, a step added to `publish`, and the check in `build.yml` | Tests added |
| 1 | "Re-run all jobs" after the push gives a list that cannot match nuget.org | Documented in the README. The external review then asked for a guard, see below |
| 1 | A zip made by hand can show NuGet other entries than Python sees | Limit stated. It needs control of the `pack` job, which also controls the digests |
| 2 | The rewritten steps read the hash from the packages folder, where a package has put its own files. A false match was possible | Reproduced, steps rewritten to hash the downloaded file |
| 2 | The stand-in for `gh` in the tests ignored its arguments | The test compares every command in full |
| 3 | None: the agent was stopped by the model provider's safeguards before it reported | **Not done**, waived by the owner |

Neither round got a changed, extra, renamed or missing file through to `publish`, or another workflow,
tag or branch past the verify command. The hostile packages from both rounds do not match the final
steps. That was my own check, not an independent one.

### External review

[The review](https://github.com/OpaqAI/crypto-dotnet/pull/159#pullrequestreview-6584745758) of `dc8cb50`
asked for one change and named one coverage gap. It did no adversarial testing.

**Duplicate-version retry.** `publish` now pushes the package without `--skip-duplicate`. If that fails, it
downloads the version from nuget.org into a new folder with `dotnet package download`, and goes on only if
the content hash NuGet records is the one in `SHA512SUMS.txt`. Otherwise it stops before the GitHub
release and says what to do. One part differs from the suggestion to push again with `--skip-duplicate`:
after a duplicate, `dotnet` does not send the symbols, so they have a push of their own.

These are the step's own lines with the real `dotnet`, a feed on loopback and a stand-in for `gh`. Each case
ran with 3.0.0 and 3.0.0-rc.1, on macOS (SDK 10.0.405) and
[on a runner](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53172192351) (SDK 11.0.101), from a
temporary workflow on a branch that is now deleted.

| Package push | On the feed | Symbol push | GitHub release |
| --- | --- | --- | --- |
| works | nothing | works | created |
| 409 | the same package | works | created |
| 409 | the same package | 409 | created |
| 500 | the same package | works | created |
| works | the same package | 500 | not created; a retry is the second row |
| 409 | another package | not tried | not created |
| 409 | not readable yet | not tried | not created |
| 500 or 403 | nothing | not tried | not created |
| feed unreachable | | not tried | not created |

An independent correctness review, which was not an adversarial pass, found that a prerelease could never
complete a retry, because `dotnet package download` needs `--prerelease` for one. Reproduced with
`1.0.0-preview.2` on nuget.org, and fixed. It also found two sentences that said too much.

**README hash program.** `build.yml` takes it out of the README and runs it on the package the Linux leg
packed. With the real `dotnet`, these fail: another package name, a version that does not exist (above or
below the newest), a second line that is wrong, missing or names a vulnerable version, and another hash.
NuGet only warns when it replaces a missing version, so the step makes warnings errors. The unit test now
names both packages.

### Not shown

- The attestation itself. It first runs at a real release. If it fails, `publish` does not run and
  nothing is published. A public workflow with the same action, commit and two permissions
  [succeeded](https://github.com/PegaProx/project-pegaprox/actions/runs/49568102686).
- The consumer's steps on Windows. On Linux only the hash program runs, in `build.yml`.
- A retry at a real release: nuget.org's own answers, and GitHub's "Re-run failed jobs".

### Slip

Commit `cec0db2` included Python cache files, which hold a local folder path. They are removed in the
next commit but stay in the branch's history.
