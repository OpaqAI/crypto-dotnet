# Issue #68: pin GitHub Actions to full commit SHAs

Issue: [#68](https://github.com/OpaqAI/crypto-dotnet/issues/68), milestone 3.0.0. Branch
`chore/pin-actions-issue-68`, started on the #151 branch at `6159b52`.
[PR #154](https://github.com/OpaqAI/crypto-dotnet/pull/154) has since merged as `f72b7c0`, so this
pull request targets `main`.

The owner approved this issue with the milestone plan, so the plan gate is met as long as the work
stays inside the issue. Nothing here departs from it. PRD: FR-20 and FR-21.

## What is there today

`build.yml` has three `uses:` and `release.yml` has eleven, all by major tag, for five actions. The
issue's table describes 1.9.1, before #151 removed the native jobs and `rust-audit.yml`.

| Action | `build.yml` | `release.yml` |
| --- | --- | --- |
| `actions/checkout@v4` | 2 | 4 |
| `actions/setup-dotnet@v4` | 1 | 3 |
| `actions/upload-artifact@v4` | | 1 |
| `actions/download-artifact@v4` | | 2 |
| `NuGet/login@v1` | | 1 |

## Decisions

1. **The four `actions/*` majors move, `NuGet/login` stays on v1.** Every v4 above declares
   `using: node20`. GitHub
   [removed Node 20 from its runners on 23 September 2026](https://github.blog/changelog/2026-09-23-node-20-is-no-longer-available-in-github-actions).
   The v4 actions still run only because the runner forces them onto Node 24, and every job carries
   a warning that says so. Each one moves to its newest release, as GitHub's notice asks. The newest
   release of each was at least eight weeks old on 1 January 2027.

   | Action | From | To | Breaking changes in between, and why they do not apply |
   | --- | --- | --- | --- |
   | `actions/checkout` | v4 | v7.0.1 | v6 stores the token outside `.git/config`; nothing here reads it. v7 refuses fork code under `pull_request_target`; not used here. |
   | `actions/setup-dotnet` | v4 | v6.1.0 | Node 24 and ES modules only. |
   | `actions/upload-artifact` | v4 | v7.0.2 | Node 24 and ES modules. The new `archive` input defaults to the old behaviour. |
   | `actions/download-artifact` | v4 | v8.0.2 | v5 changes the path of downloads by ID; these are by name. v8 **fails** on a digest mismatch, where v4 only warned. |
   | `NuGet/login` | v1 | v1.2.0 | The same commit `v1` points to today. |

2. **How each SHA was resolved.** `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>
   'refs/tags/<tag>^{}'` against the action's own repository. The `^{}` line is the commit behind an
   annotated tag; no such line means the tag points at the commit itself. Then the commits API
   confirmed each is a commit, and `action.yml` at that commit was read for its runtime.

   | Action | Tag | Commit | Tag kind | Signed | On the repository's branch |
   | --- | --- | --- | --- | --- | --- |
   | `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | lightweight | yes | `main` |
   | `actions/setup-dotnet` | v6.1.0 | `0f4a354dd5547a28c70b7853dbd95d5b67886e73` | lightweight | yes | `main` |
   | `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | lightweight | yes | `main` |
   | `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | lightweight | yes | `main` |
   | `NuGet/login` | v1.2.0 | `8d196754b4036150537f80ac539e15c2f1028841` | lightweight | **no** | head of `releases/v1` |

   `NuGet/login`'s moving `v1` tag is annotated (`ebc737b6…`) and peels to the same commit. Against
   `main` that commit adds only the built `dist/index.js`. All five run on Node 24 and are plain
   JavaScript actions, so none pulls in a further action that could be unpinned.

3. **`publish` keeps two actions.** `actions/checkout` and `actions/setup-dotnet` go.
   `actions/download-artifact` stays: `gh run download` would need `actions: read`, and this job's
   permissions are not to change. `NuGet/login` stays: it is NuGet's own OIDC exchange, and the
   alternative is hand-written credential code.
   - `gh release create` finds the repository from `GH_REPO`. To prove: run it outside a git
     checkout.
   - `dotnet` comes from the runner image. `ubuntu-latest` is Ubuntu 26.04 since November 2026, and
     its image lists SDKs 10.0.405 and 11.0.101 with `/usr/bin/dotnet` linked. In the last `main`
     build `setup-dotnet` installed nothing: it found 10.0.405 already there. To prove: run
     `dotnet nuget push` on that image with no checkout and no `setup-dotnet`.

4. **The check parses YAML.** `.github/check-pinned-actions.py` walks every `uses` key that a YAML
   parser finds in the workflows and in any `action.yml` under `.github/`. Text matching would miss
   quoted keys, flow style, anchors and escapes. It needs PyYAML, which the other scripts do not. At
   first it relied on the runner image's copy; see "External review" for what replaced that.
   - Accepted: `owner/repo[/path]@<40 lower-case hex>`, `docker://image@sha256:<64 hex>`, and
     `$/.github/…` naming a file the check has also read.
   - Refused: everything else, a file it cannot parse, and a run that finds no workflow. `./` is
     refused because in a step it means the workspace. GitHub recommends `$/` for both actions and
     reusable workflows in the same repository. No local action exists today.
   - It cannot tell whether a SHA really belongs to the named repository or matches the version
     comment. That stays with the reviewer, and the PRD gives the command.

5. **Dependabot** watches `github-actions` weekly, and nothing else.

6. **Not done here.** The repository setting (after the merge, by the milestone orchestrator), the
   checksum step (#86), floating runner images and SDK patches (#85). GitHub's newer
   [workflow lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)
   are reported to the orchestrator as a possible follow-up, because the issue asks for SHA pins.

## Work

- [x] Pin every `uses:` line, with an exact version comment (fourteen today, twelve after the next item)
- [x] Cut `publish` to two actions, with a reason for each
- [x] `.github/check-pinned-actions.py` and its tests, run in `release-checks`
- [x] Update `test_check_release_workflow.py` for SHA pins and the shape of `publish`
- [x] `.github/dependabot.yml`
- [x] PRD FR-20 and FR-21, changelog
- [x] Gates below
- [x] [Pull request #156](https://github.com/OpaqAI/crypto-dotnet/pull/156) open; its checks passed at
  `9773bd9` ([run 53156465484](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53156465484))

## Acceptance evidence

- [x] The check passes on the branch and fails on a deliberately unpinned line
- [x] All `.github` tests pass, and the changed ones fail without the change
- [x] actionlint on both workflows
- [x] `gh release create` and `dotnet nuget push` shown working without a checkout
- [x] Upload and download at the new versions shown working together on a runner
- [x] Independent adversarial pass, with each finding checked

## Review

These are the results before the external review, on macOS arm64 with Python 3.12.7 and PyYAML 6.0.3.
"External review" below has the later ones. No C# changed, so the .NET suite
was not run locally; CI runs it on the pull request.

### Gates

| Gate | Command | Result |
| --- | --- | --- |
| The check passes on the branch | `python3 .github/check-pinned-actions.py` | `All 12 action references in 2 files are pinned.`, exit 0 |
| It fails on one unpinned line | `NuGet/login@v1` put back in a copy | `.github/workflows/release.yml:165: not pinned to a full commit SHA: 'NuGet/login@v1'`, exit 1 |
| It fails on the old workflows | the check over `.github` from the base branch | all 14 references reported, exit 1 |
| Script tests | `python3 -m unittest discover -s .github -p 'test_check_*.py'` | 22 tests, OK |
| Mutations | 35 edits to the check, `build.yml` and `release.yml`, one at a time | every one fails a test |
| Workflow syntax | actionlint 1.7.12 with shellcheck, from its release archive, checksum verified | no findings |

### The publish job on a real runner

A temporary workflow, added in `b6cea6e` and removed in `03991fc`, ran the two publish commands on
`ubuntu-latest` in [run 53151991631](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53151991631).
It had a read-only token, no OIDC permission, and talked only to a mock server on the runner.

- Image `ubuntu-26.04`, version `20261220.41.1`.
- `upload-artifact` v7.0.2 and `download-artifact` v8.0.2 worked together. The downloaded package
  matched its checksum.
- No git checkout was present. `dotnet nuget push` with the image's SDK 11.0.101 sent the `.nupkg`
  and the `.snupkg`. The old job would have used the same SDK: it had no `global.json`, and
  `setup-dotnet` found 10.0.405 already installed beside it.
- `gh release create --verify-tag --generate-notes` 2.108.0 with `GH_REPO` checked the tag, created a
  draft, uploaded three assets and published it. Without `GH_REPO` it fails (run locally).
- PyYAML 6.0.3 is present for the system Python 3.14.4. The image's documentation does not list it,
  which is the weakness the external review raised.

Not shown: the real NuGet token exchange, a real release, and `download-artifact` v8 on macOS and
Windows. All three run for the first time at the next tag. `smoke` uses the download on all three
systems, and it runs before `publish`.

### Adversarial pass

Three rounds by independent agents. The first two compared the check with GitHub's published workflow
parser from `actions/runner`. I reproduced each bypass before fixing it.

| Round | Finding | Outcome |
| --- | --- | --- |
| 1 | The key `${{ 'uses' }}` is read by GitHub as `uses` and was not seen | Fixed and tested |
| 1 | `./folder@<sha>` and paths with `..` passed as pinned remote actions | Fixed and tested |
| 1 | `./` resolves in the workspace, where an earlier step may have put other code | `./` refused, `$/` accepted |
| 1 | False failure on a CodeQL configuration, and on an environment variable named `USES` | Fixed: only workflows and action files are read, and the key is case-sensitive |
| 1 | The wiring test missed `if: false`, `continue-on-error` and path filters | Fixed: the test reads the parsed `build.yml` |
| 1 | `.gitattributes` could show the check another file than GitHub reads; `.github/yaml.py` could replace the parser | Not fixed. Both need a deliberate edit that the pull request shows, like an edit to the check itself. The docstring and the PRD state that limit |
| 1 | Nothing requires the check to pass before a merge | Owner's settings, see below |
| 1, 2 | A local Docker action can name a mutable `image:` | Limit stated. No such action exists |
| 2 | A workflow file named only `.yml` was never read, and GitHub runs such files | Fixed and tested |
| 2 | The text said `./` is the workspace; that is not so for a reusable workflow | Text corrected |
| 2 | `Action.yml` was not read, and the publish test missed flow style | Fixed and tested |
| 2 | A `uses` key that is not an action, such as an input name, is refused | Kept: it fails safe, and the message explains the `${{` rule |
| 3 | No bypass and no false sentence. An action two folders deep had no test | Test added |

Attacks that found nothing: about 511,000 and 350,000 generated workflows compared with GitHub's
parser, where a control with a known hole was caught both times; tags, aliases, merge keys, multiple
documents and odd encodings; all five pins resolved again; and the publish job's retry behaviour.

Left as they are: a folder or a dangling symlink with a workflow's name ends in a traceback, exit 1.

### External review

[The review at `2954407`](https://github.com/OpaqAI/crypto-dotnet/pull/156) found no blocker and asked
for one change: PyYAML was an undeclared dependency. Without the runner image's copy, the check and two
test files stop with `ModuleNotFoundError`. Accepted.

- `.github/requirements.txt` pins PyYAML 6.0.5 with the hashes of 24 wheels: Python 3.12 to 3.15 on
  Linux, macOS and Windows, x64 and Arm64. The hashes come from PyPI. I downloaded all 24 wheels and
  each one matched, including the one CI installs (`33a42822…`, Python 3.14 on Linux x64).
- `release-checks` installs it into a virtual environment with `--require-hashes` and
  `--only-binary :all:`, then runs the check and the tests with that Python. README has the same four
  commands, and a test compares them with the job.
- `release.yml` is unchanged. The two scripts it runs import only the standard library.
- Between 6.0.3 and 6.0.5, PyYAML's Python code changed only in `constructor.py`, a flag in `nodes.py`
  and the version. The check uses `yaml.compose`, which does not run the constructor, so the earlier
  comparisons with GitHub's parser still apply.

| Gate | Result |
| --- | --- |
| The job's own steps, from a clean environment | pass on macOS with Python 3.12.7 and 3.14.7, and on Ubuntu 26.04 with 3.14.4 and a system PyYAML 6.0.3 that the environment did not see |
| Wrong hash | the install exits 1, and no later step runs; the check on its own then stops with `ModuleNotFoundError` |
| Requirement removed | the install exits 0, and the check step fails the job |
| Mutations | 53 edits, 52 fail a test. The other prints `\` instead of `/` in paths, which only Windows can show |
| Runner probe, `23f760d`, since removed | [run 53162767066](https://github.com/OpaqAI/crypto-dotnet/actions/runs/53162767066): README's commands on macOS with Python 3.15.3, the first three on Windows with 3.12.10, and a wrong hash refused on Linux |
| actionlint | no findings |

An independent agent checked the first version, `9923f59`. I reran its cases against the fixes myself;
it did not review the fixes.

| Finding | Outcome |
| --- | --- |
| README said the tests run on Windows. Seven cases fail there, because they replace `gh` with a script that Windows does not start | README says which commands work there |
| `PYTHONPATH`, or a file such as `.github/yaml.py`, could stand in for the installed package | Every command uses `-I`. The test files still import from their own folder, so the docstring's limit on edits to `.github` stands |
| No wheel for Python 3.15, which the macOS runner has | PyYAML 6.0.5 instead of 6.0.3 |
| A comment said a missing requirement fails the install step. It fails the next one | Comment corrected |
| The commands left `__pycache__` in `git status` | Ignored |
| The test accepted another action in place of `checkout` | Fixed |
| Nothing tests `requirements.txt` itself; a changed hash looks like a routine update | pip enforces the format. The file tells reviewers to compare hashes with PyPI |

Not run: macOS Intel, Windows Arm64, and Alpine or other musl systems, which the hashes do not cover.

### Open, for the owner or a later issue

- The repository setting that requires SHA-pinned actions, after the merge (D7). It does not cover
  reusable workflows; this check does.
- `main` has no required checks, so a red `release-checks` does not block a merge. The release
  admission script does require a green `build.yml` run on `main`.
- GitHub made [workflow lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)
  generally available in October 2026 and says they supersede SHA pinning for repositories that
  adopt them.
- GitHub raises Dependabot alerts only for actions referenced by version, not by SHA. The weekly
  update pull requests are the signal instead.
