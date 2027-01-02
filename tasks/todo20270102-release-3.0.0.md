# NetCrypto 3.0.0 release

Branch `chore/release-3.0.0`, from `main` at `0e68aa0` (#169). The owner asked for this pull request on 2 January 2027.
**It stops before the tag.** Tagging and publishing need a separate instruction.

## State on 2 January 2027

- The latest tag, GitHub release and NuGet package are `2.0.0`.
- Milestone 3.0.0 has one open issue, #166. The owner added it after the other ten were closed. Its fix has to merge first, and this branch
  then takes `main` in, moves its changelog entries under the 3.0.0 heading, and runs the checks again.

## Phase 1: release pull request

- [x] 1. `Directory.Build.props`: `NetCryptoVersion` from `2.0.0` to `3.0.0`.
- [x] 2. `CHANGELOG.md`: everything under `[Unreleased]` moves under `## [3.0.0] - 2027-01-02`. `[Unreleased]` compares from `v3.0.0`, and a
  `[3.0.0]` link compares `v2.0.0...v3.0.0`.
- [x] 3. Public API: delete the 205 `*REMOVED*` entries from `PublicAPI.Shipped.txt`, add the 35 new ones, keep ordinal order, and reset
  `PublicAPI.Unshipped.txt` to `#nullable enable`.
- [x] 4. `SECURITY.md`: 3.0.0 is the minimum version with every fix, because it has a Security section. Only the latest stable release gets fixes,
  as before.
- [x] 5. Look for other version statements. `README.md`, the PRD and the concept document already describe 3.0.0.
- [x] 6. Verify, see Review.
- [ ] 7. Merge `main` in after #166, and verify again.
- [ ] 8. If the tag is not pushed on 2 January 2027, change the date in the changelog heading and in the `SECURITY.md` anchor
  `#300---2027-01-02` before the merge.
- [ ] 9. The owner reviews and merges.

No statement in `src/` changes, so neither the adversarial gate nor the input validation gate applies. The analyzer checks the API files
against the compiled assembly.

## Phase 2: tag and publish (only after a separate instruction)

- [ ] 10. The merge commit `M` is on `origin/main`, and its `build.yml` push run passed.
- [ ] 11. The owner confirms that the nuget.org Trusted Publishing policy names the environment `nuget-release`. 2.0.0 was published through this
  workflow from this repository, so the rest of the policy works.
- [ ] 12. `git tag -a v3.0.0 -m "NetCrypto 3.0.0" M`, and push the tag. `release.yml` runs `release-metadata`, `pack`, `smoke` on three
  systems and `attest`. Nothing reaches NuGet before the approval in step 13.
- [ ] 13. When `publish` waits, report the run's head SHA, which must be `M`. **The owner approves the `nuget-release` deployment.** A NuGet
  version can be unlisted but never replaced.
- [ ] 14. Check the publication: the tag, the GitHub release with `SHA512SUMS.txt` and both packages, nuget.org listing 3.0.0, and the README's
  "Verifying a release" steps from start to finish. This is the first release on which they can run.
- [ ] 15. Close milestone 3.0.0, remove the worktree, and tell the downstream issues that the package is out.

If a job before `publish` fails, nothing is published. Fix the cause on `main`; a new tag needs the owner's agreement. If `publish` fails, follow
"Releasing" in the README.

## Review

On macOS arm64, in Release, before the commit:

- `python3 .github/check-release.py v3.0.0` passes, and refuses `v2.0.0` and `v3.0.1`.
- A script compared the API files with `main`: the difference is exactly the 205 removals and the 35 additions. The shipped list goes from 572 to
  402 entries, in ordinal order.
- `dotnet build NetCrypto.sln -warnaserror`: no warning. 4,064 + 97 tests pass, none skipped. All ten samples exit 0, and the API coverage check
  passes.
- The 49 script tests pass, and all 13 action references are pinned.
- The local pack gives `NetCrypto.3.0.0.nupkg` and `.snupkg`, with version 3.0.0 and the OpaqAI URLs. `check-package.py` accepts their contents.
- The release smoke program passed on macOS and Linux (arm64) with a package built from `0e68aa0`, which has the same `src/`. It was not run on
  Windows.
