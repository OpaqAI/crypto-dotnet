# Issue #86: release checksums a consumer can check, and a checked hand-off between jobs

Issue: [#86](https://github.com/OpaqAI/crypto-dotnet/issues/86), milestone 3.0.0. Branch
`chore/release-checksums-issue-86`, started at `2954407`, the head of
[PR #156](https://github.com/OpaqAI/crypto-dotnet/pull/156) (#68). The pull request is stacked on it.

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
  So a consumer needs no unpacking and no new tool.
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
6. **`smoke` makes the consumer's comparison** on all three systems: the content hash NuGet recorded
   when it installed the package against the line in `SHA512SUMS.txt`.

## Work

- [ ] `check-package.py` and its tests
- [ ] `release.yml`: digests, hand-off check, attest job, exact names
- [ ] `build.yml`: package check on the Linux leg
- [ ] Workflow tests that run the steps' own shell
- [ ] PRD FR-20 to FR-22, README, changelog, concept question 4
- [ ] Gates below
- [ ] Pull request, stacked on #156

## Acceptance evidence

- [ ] Script tests, pin check and actionlint pass; each new test fails when its guard is undone
- [ ] A package packed here, and one packed on a runner, match the list
- [ ] On a runner, from a temporary workflow with no publish rights: the unchanged artifact passes on
  three systems, and a changed file, an extra file and a missing file fail
- [ ] The consumer's steps run against 2.0.0 as far as they go, and the verify command against another
  project's attestation
- [ ] Independent adversarial pass, with each finding checked

Not run from this branch: the attestation itself. It would be a permanent public record that vouches
for a test package. It first runs at a real release.

## Not in scope

The SBOM and author signing (#69), repository settings, tag protection, and version bumps.

## Review

To be filled in.
