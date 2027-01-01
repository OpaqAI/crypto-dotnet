# Pairing-based schemes: remove from NetCrypto 3.0.0, and issue triage

Source: [pqc-impact-report-20261230.md](pqc-impact-report-20261230.md), "Which algorithms to stop
using", and its [validation record](pqc-impact-validation-20261231.md). Issues read on
31 December 2026 at `main` @ `b9a03ae` (NetCrypto 2.0.0).

Status: **applied on GitHub on 31 December 2026** after the owner approved. The removal issue is
[#151](https://github.com/OpaqAI/crypto-dotnet/issues/151). Nothing in `src/` has been changed.

## Decision input

The owner confirmed on 31 December 2026 that no system in production uses the pairing features,
and that backward compatibility for them is not a constraint. The report had listed production
reliance on BBS as unconfirmed.

The first version of this plan kept the code and added a switch, to avoid breaking DataProofs and
NetDid in a minor release. That reason no longer holds, so the plan is now removal.

The owner also said not to worry about `KeyType.P521`. Its numeric value changes from 7 to 5 when
the two BLS members are removed, and the plan does not pin it.

## Recommended posture: remove in 3.0.0

Delete plain BLS, BBS, blind BBS, pseudonyms and holder custody. A gate would leave a quarter of
the source and a native supply chain in place for code nobody runs.

| What goes | Size |
| --- | --- |
| Source named for BBS, BLS or zkryptium | 21 files, about 3,100 of 13,000 lines in `src/NetCrypto` |
| Other source files that reference those types | 21 files, including `DefaultCryptoProvider`, `KeyType`, `JwkConverter`, both key stores and `ServiceCollectionExtensions` |
| Public API | 204 of 572 entries |
| Native code | The `native/zkryptium-ffi` crate, five native payloads, the `natives` and `rust-audit` jobs in `release.yml`, and `rust-audit.yml` |
| Dependency | `Nethermind.Crypto.Bls` |
| Other | `samples/NetCrypto.Samples.Bbs`, `tools/bbs-cross-check`, the BBS half of `.github/smoke/Program.cs` |

Three consequences to accept:

- **The stack loses unlinkable selective disclosure.** No standard offers it without pairings.
  NetCrypto 2.0.0 stays the last version with it, at tag `v2.0.0`.
- **NetCrypto ships no native library afterwards.** Option C in #71, a Rust post-quantum backend
  "through the existing native pipeline", would have to rebuild that pipeline.
- **The downstream libraries need their own removal release.** A library compiled against the BBS
  types fails at run time when NetCrypto 3.0.0 is resolved beside it. NetDid drops BLS keys and
  DataProofs drops `bbs-2023` in the release that moves each to NetCrypto 3.0.0. Credentials, the
  wallet SDK and the wallet platform follow.

## Milestone

Between two reads on 31 December, milestone 13 was renamed from 2.1.0 to 3.0.0 ("Post-quantum
Compliance initial drop. Breaking changes"), and #110, #107, #85, #84 and #47 were taken off it.
This plan fits that state and does not move those five. The milestone still shows a due date of
2 January 2027.

## Issue triage (OpaqAI/crypto-dotnet)

| Issue | Action | Reason |
| --- | --- | --- |
| New | **Create** the removal issue (draft below). Labels `post-quantum-prep`, `high priority`. Milestone 3.0.0. | No open issue owns the verdict. |
| #34 BBS native library on more platforms | **Close as not planned.** | A feature for code that is being removed. |
| #47 BBS `Sign` exception type | **Close as not planned**, linking the removal issue. | The method is removed. |
| #50 BBS buffer sizes overflow | **Close as not planned**, linking the removal issue. | The provider is removed. |
| #67 BBS native library loaded by bare name | **Close as not planned**, linking the removal issue. | No native library remains to load. |
| #90 Stale native library in tests and the BBS sample | **Close as not planned**, linking the removal issue. | The crate and the sample are removed. |
| #84 Nethermind.Crypto.Bls unlisted | **Close as not planned**, linking the removal issue. | The dependency is removed. |
| #73 Algorithm policy | **Edit.** Remove the `IBbsCryptoProvider` decorator, the BBS operation and BLS from the done-when. | The policy covers six key types after removal. |
| #75 Provider swap seam | **Edit.** Remove BBS from the title and from item 2. | The BBS seam is gone. |
| #76 Fixed non-approved parameters | **Edit.** Remove the BBS ciphersuite item and its done-when. Retitle to KeyAgreement and ConcatKdf. | Same. |
| #80 Key purposes | **Edit.** Remove the G2 done-when and the G2 clause in the title. | Same. The NIST-curve part stays. |
| #74 Telemetry | **Edit.** Remove the four `bbs.*` operation tags. | Same. |
| #77 Docs | **Edit.** Remove the `bbs-2023` note. The approval column uses the report's verdicts. | Same. |
| #70 Post-quantum tracking | **Edit.** Replace the plan line and the paragraph that record BBS and BLS as protocol-bound exceptions with a link to the removal issue. | Superseded wording. |
| #71 Post-quantum backend | **Comment only.** Option C no longer has an existing native pipeline. | It changes the cost of one option. |
| #69, #85, #86 Provenance, reproducibility, checksums | **Comment only.** Their native-binary items apply only if #71 selects a native backend. | The package ships no native binary after removal. |
| #72 KEM design | **Comment only.** Its evidence cites `KeyStoreOperation.BbsSign`, which is removed. | Cross-reference. |

Each edit keeps the evidence sections as they are, because they describe 1.9.1. It changes only
titles, proposed fixes and done-when lists, and adds one line at the top saying what changed.

The six issues closed as not planned are listed in the removal issue, so they can be reopened if
the removal is dropped.

## Draft of the new issue

**Title:** Remove pairing-based schemes in 3.0.0: plain BLS, BBS, blind BBS, pseudonyms and holder
custody

> ## Summary
>
> The US government statement of 30 December 2026 lists elliptic-curve pairing-based cryptography
> among the families that "should be mitigated immediately". The
> [impact report](https://github.com/OpaqAI/crypto-dotnet/blob/main/tasks/pqc-impact-report-20261230.md) gives plain BLS and every BBS
> operation the verdict "Do not use". No system in production uses them, so NetCrypto 3.0.0
> removes them instead of gating them.
>
> ## What is removed
>
> - `IBbsCryptoProvider`, `DefaultBbsCryptoProvider`, holder binding, pseudonyms and holder-state
>   custody, with their registrations in `AddNetCrypto()`.
> - Plain BLS: `KeyType.Bls12381G1` and `KeyType.Bls12381G2`, signing and verification in
>   `DefaultCryptoProvider`, key generation, JWK and Multikey handling, and
>   `BlsPublicKeyValidator`.
> - The key-store operation `BbsSign` and every BLS and BBS algorithm id.
> - The `native/zkryptium-ffi` crate, the five native payloads, the `natives` and `rust-audit`
>   jobs, and `rust-audit.yml`.
> - The `Nethermind.Crypto.Bls` dependency.
> - `samples/NetCrypto.Samples.Bbs` and `tools/bbs-cross-check`.
>
> That is 21 source files, about 3,100 of 13,000 lines in `src/NetCrypto`, and 204 of 572 public
> API entries. Another 21 source files reference these types.
>
> ## Constraints
>
> - A BLS12-381 JWK or multicodec key (`0xea`, `0xeb`) is refused with the same typed error as any
>   unsupported key type (NFR-3).
> - The package ships no native library afterwards. Option C in #71 would need a new pipeline.
>   The old one is at tag `v2.0.0`.
> - No standard offers unlinkable selective disclosure without pairings. 2.0.0 is the last version
>   with it.
>
> ## Done when
>
> - [ ] No public API entry, source file, test, sample, workflow step or package asset refers to
>       BBS, BLS12-381 or zkryptium. `PublicAPI.Unshipped.txt` lists each removal.
> - [ ] `Nethermind.Crypto.Bls` is not referenced, and the package has no `runtimes/` folder.
> - [ ] Every import path refuses a BLS12-381 key, with tests.
> - [ ] The PRD (FR-3, FR-5, FR-7b, FR-8, FR-9, FR-17, FR-21, FR-22), the concept document, the
>       README, the changelog and `CLAUDE.md` are updated.
> - [ ] The release workflow and the smoke test pass without the native jobs.
> - [ ] The `input-validation-sweep` and `adversarial-pass` skills have been run on the changed
>       import paths.
>
> ## Supersedes
>
> #34, #47, #50, #67, #84 and #90, closed as not planned. Pairing items were removed from #70,
> #73, #74, #75, #76, #77 and #80.
>
> ## Follow-up outside this repository
>
> NetDid and DataProofs remove BLS keys and `bbs-2023` in the release that moves each to NetCrypto
> 3.0.0. Credentials, the wallet SDK and the wallet platform follow.

## Steps

- [x] Owner approves removal and the triage table.
- [x] Create the removal issue on milestone 3.0.0.
- [x] Close #34, #47, #50, #67, #84 and #90 as not planned, each with a comment that links it.
- [x] Edit #73, #75, #76, #80, #74, #77 and #70 as listed.
- [x] Comment on #71, #69, #85, #86 and #72.
- [x] Report the final state of each issue.

## Not in this batch

- **Code.** The removal starts from the new issue through `issue-kickoff`, in a worktree.
- **Downstream repositories.** `moisesja/credentials-dotnet` has 14 open `bbs-2023` feature
  issues, including epic #25 and #43, both on milestone 1.3.0. Under removal they close as not
  planned. Its #73 (upgrade NetCrypto to 1.9.1) should be retargeted. `moisesja/net-wallet-sdk`
  #24 and `OpaqAI/dataproofs-dotnet` #97 are in the same position. A second batch can do this.
- **nuget.org.** Whether to deprecate NetCrypto 2.0.0 and older once 3.0.0 is published.

## Review

Applied on 31 December 2026. Before any change, the seven bodies and titles to be edited were
compared with the copies the drafts were made from, and all matched.

| Change | Result, read back from GitHub |
| --- | --- |
| #151 created | Open, labels `post-quantum-prep` and `high priority`, milestone 3.0.0 |
| #34, #47, #50, #67, #84, #90 | Closed with reason "not planned". The last comment on each links #151. |
| #73, #74, #77, #70 | Body edited. Each matches its draft, apart from one trailing newline. |
| #75, #76, #80 | Title and body edited. Each matches its draft, apart from one trailing newline. |
| #71, #69, #85, #86, #72 | Open, with a new comment that links #151 |

The repository has 22 open issues, down from 27. Milestone 3.0.0 has 5 open (#151, #89, #88, #86,
#70) and 5 closed, and still shows a due date of 2 January 2027.

The earlier text of each edited issue is in GitHub's edit history. A closed issue can be reopened
from #151's "Supersedes" list.

### Milestone clean-up, later on 31 December

At the owner's request milestone 3.0.0 now holds five open issues: #151, #70, #71, #72 and #68.

- Removed from the milestone: #86, #88 and #89 (open), and #34, #50, #67 and #90 (closed as not
  planned). Merged PR #150 stays on it.
- Added: #71 and #72, which #70 depends on.
- Added as crucial: #68 (pin GitHub Actions to commit SHAs). It is rated Medium, it guards the job
  that will publish 3.0.0, and #151 rewrites the same workflow.
- Read and left off: #69, #79, #80, #81, #82, #85, #86, #87, #88, #89, #107 and #110. All are
  rated Low or Informational except #69, a Medium missing control that #151 partly dissolves.
  #110 would change an exception type, but the owner took it off the milestone earlier that day.

Still open:

- The removal itself, from #151 through `issue-kickoff`.
- The second batch in `moisesja/credentials-dotnet`, `moisesja/net-wallet-sdk` and
  `OpaqAI/dataproofs-dotnet`.
- The due date on milestone 3.0.0.
