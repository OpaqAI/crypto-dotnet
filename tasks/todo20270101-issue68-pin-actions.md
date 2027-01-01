# Issue #68: pin GitHub Actions to full commit SHAs

Issue: [#68](https://github.com/OpaqAI/crypto-dotnet/issues/68), milestone 3.0.0. Branch
`chore/pin-actions-issue-68`, stacked on `feat/remove-pairing-schemes-issue-151`
([PR #154](https://github.com/OpaqAI/crypto-dotnet/pull/154)) at `6159b52`.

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
   parser finds in any YAML file under `.github/`. Text matching would miss quoted keys, flow style,
   anchors and escapes. It needs PyYAML, which the other scripts do not. If the runner image ever
   drops it, the check fails; it does not pass.
   - Accepted: `owner/repo[/path]@<40 lower-case hex>`, `docker://image@sha256:<64 hex>`, and a
     local `./.github/…` or `$/.github/…` reference whose file the check has also read.
   - Refused: everything else, a file it cannot parse, and a run that finds no workflow.
   - It cannot tell whether a SHA really belongs to the named repository or matches the version
     comment. That stays with the reviewer, and the PRD gives the command.

5. **Dependabot** watches `github-actions` weekly, and nothing else.

6. **Not done here.** The repository setting (after the merge, by the milestone orchestrator), the
   checksum step (#86), floating runner images and SDK patches (#85). GitHub's newer
   [workflow lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)
   are reported to the orchestrator as a possible follow-up, because the issue asks for SHA pins.

## Work

- [ ] Pin every `uses:` line, with an exact version comment (fourteen today, twelve after the next item)
- [ ] Cut `publish` to two actions, with a reason for each
- [ ] `.github/check-pinned-actions.py` and its tests, run in `release-checks`
- [ ] Update `test_check_release_workflow.py` for SHA pins and the shape of `publish`
- [ ] `.github/dependabot.yml`
- [ ] PRD FR-20 and FR-21, changelog
- [ ] Gates below, then the pull request

## Acceptance evidence

- [ ] The check passes on the branch and fails on a deliberately unpinned line
- [ ] All `.github` tests pass, and the changed ones fail without the change
- [ ] actionlint on both workflows
- [ ] `gh release create` and `dotnet nuget push` shown working without a checkout
- [ ] Upload and download at the new versions shown working together on a runner
- [ ] Independent adversarial pass, with each finding checked
- [ ] Pull request checks green

## Review

To be filled in.
