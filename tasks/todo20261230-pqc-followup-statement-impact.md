# Impact of the 30 December 2026 USG follow-up statement on post-quantum cryptography

Read-and-report task. The owner asked how far NetCrypto and its downstream systems are
affected by the statement at
<https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/>,
how each downstream system uses the primitives, which standard uses which cryptography, and
which should not be used at all. No source change is in scope. The earlier audit against the
NSA advisory of 1 December is in [audit-report-20261203-cnsa-pqc.md](audit-report-20261203-cnsa-pqc.md).

The report is a document outside the repository:
<https://claude.ai/artifact/R1X9RZ3aUGkdmfQuvAB8JD>. This file records the plan and the result.
A Markdown copy is [pqc-impact-report-20261230.md](pqc-impact-report-20261230.md), exported from
that document at revision 27 at the owner's request. The drawn timeline is a table in the copy.

- [x] Read the statement from a primary copy. `nsa.gov` refuses automated fetches (HTTP 403),
      so read the CISA and NIST copies and compare them.
- [x] Read NIST's revised transition schedule (status definitions, dates, the legacy-use and
      hybrid rules) and check what it says about X25519, secp256k1 and pairing-friendly curves.
- [x] Inventory NetCrypto at `main` (`784517c`, 2.0.0): every primitive, its parameters, its
      backend, the pairing-based surface added in 2.0.0, and the defaults.
- [x] Inventory each downstream checkout that references NetCrypto, read-only: dataproofs-dotnet,
      credentials-dotnet, didcomm-dotnet, net-did, zcap-dotnet, net-wallet-sdk and net-wallet-mcp,
      opaqai-wallet-platform, personal-data-store, and the two example applications.
- [x] Research the replacement each affected standard has today (W3C cryptosuites, JOSE and
      COSE, DIDComm, multicodec, BBS) and which .NET backends supply ML-KEM and ML-DSA.
- [x] Spot-check the inventory agents' claims against source before relying on them.
- [x] Write the report: exposure, downstream use, the standard-to-cryptography map, the
      do-not-use list with replacements, sources and limits.
- [x] Have the finished report checked by a reviewer that did not write it.
- [x] Add the review section below.

## Review

**Outcome.** Every public-key algorithm NetCrypto ships is named by the statement or is on
NIST's deprecation schedule. The symmetric ciphers, KDFs and hashes are not.

| Verdict in the report | Algorithms | Basis |
| --- | --- | --- |
| Do not use | Plain BLS, BBS, blind BBS and BBS pseudonyms on BLS12-381; `bbs-2023` | The statement lists "Elliptic Curve Pairing-based cryptography" among the three families that are "the most vulnerable and should be mitigated immediately". NIST's schedule has no pairing-based row. |
| End by 2027 | Ed25519, X25519, P-256, secp256k1 | The statement says these "should be quickly transitioned". NIST: deprecated now, disallowed for new signatures and new key establishment after 31 December 2027. X25519 and secp256k1 are covered by the statement's wording, not by name. |
| Interim | P-384, P-521 | Acceptable until 31 December 2028, deprecated until 31 December 2032, then disallowed. |
| Keep | AES-256-GCM, AES-256 key wrap, A256CBC-HS512, HKDF, Concat KDF, SHA-2 | Not named; acceptable with no change date. |
| Adopt | ML-KEM, ML-DSA, SLH-DSA | Not implemented anywhere in the stack (issues #70 to #73). |

**Findings that need a decision.**

- Pairing-based code is 204 of 572 public API entries (36%), up from 44 of 430 at `v1.9.1`.
  Release 2.0.0 added blind BBS, pseudonyms and holder custody two weeks before the statement.
- Seven local checkouts pin NetCrypto 1.7.1 or older, which accepts forged BBS proofs (fixed in
  1.8.0): credentials-dotnet, net-wallet-sdk, net-wallet-mcp, opaqai-wallet-platform (`dev`),
  personal-data-store, privacy-clinical-ai-framework and tax-filing-agentic-example. Three of them
  verify `bbs-2023` proofs when a host opts in: credentials-dotnet (`UseBbs2023()`), net-wallet-sdk
  and the wallet platform's Core (`AddCredentialsDotnet()`). No wallet host, service or sample in
  the platform makes that call. Remote branches were not checked.
- Confidentiality rests on X25519 in DIDComm envelopes (first-choice curve, no forward secrecy,
  30-day default mediator retention) and in the personal data store (the tenant key is sealed to
  each node with X25519; the planned record-package format wraps content keys with X25519).
- P-384 is available today in DataProofs, Credentials and DidComm. ZcapLd has no P-384 suite, the
  wallets accept Ed25519 or P-256 only, and did:webvh and did:ethr fix their control keys.
- Replacements: ML-DSA for JOSE and COSE is stable (RFC 9964). Data Integrity post-quantum suites
  are a W3C first public working draft. Hybrid KEMs for JWE are an IETF draft in working-group last
  call. DIDComm has no DIF post-quantum profile. No standard gives unlinkable selective disclosure
  without pairings. .NET's built-in ML-KEM and ML-DSA do not run on macOS.

**How it was checked.**

- The statement's wording was read from the CISA and NIST copies by two independent fetches,
  which agree on the four families and on which three are "most vulnerable".
- NIST's schedule was read from its downloadable table. The rows for ECDSA and ECDH on P-256 and
  P-384, Ed25519, DSA, ML-KEM, ML-DSA, AES key wrap, CBC with HMAC and SHA-256 were read directly
  in the downloaded CSV. A search of the whole CSV finds no row for X25519, Curve25519, secp256k1,
  a pairing-friendly curve, BLS or BBS.
- Ten read-only inventory agents, one per repository or pair, reported with `path:line` evidence.
  The claims the report relies on were re-read in source afterwards: the version pins, the default
  registries and curve preference, the BBS registration paths, the API counts, the key-type list
  and the changelog entry on forged proofs.
- An independent reviewer agent, given 25 code claims and told to refute them, returned 20
  confirmed, 5 overstated and none wrong. One overstatement was in the report's text: DidComm
  picks P-384 or P-521 when the parties share no X25519 or P-256 key, or when the caller pins a
  recipient key, not "only when no party offers" the smaller curves. That sentence was corrected.
  The other four concerned how the checklist was phrased; the report's own sentences already
  carried the qualification (the agent wallet limits identity keys, not custody, to Ed25519; Vault
  holds `hmac` and `aes256-gcm96` keys beside `ed25519` signing keys; only private keys, not all
  wallet rows, are encrypted at rest; the clinical example's Ed25519 audit records and its
  P-256-anchored ledger are two separate trails).
- The rendered timeline in the report was looked at as an image after it was published.
- Nothing was built or run, and no repository other than this one was modified.

**Limits.** `nsa.gov` and the DIF DIDComm specification page could not be fetched. Nobody has
published how much strength any curve lost, so the verdicts follow the government's ranking.
Transport security and deployed systems were not assessed.

## Reconciliation with the independent assessment of 31 December

The owner supplied a second assessment of the same statement ("NetCrypto after the December 30
post-quantum advisory", independent, 31 December 2026 UTC, NetCrypto 2.0.0 at `784517c`) and
asked for the report to be reconciled with it. Read-and-report again: no source change.

- [x] List every point where the assessment corrects, qualifies or adds to the report.
- [x] Check each point against source or a primary document before accepting it: the
      A256CBC-HS512 key size, the "default" wording, Ed448, the X25519 and secp256k1 basis, the
      FIPS note in RFC 10024, RFC 9864's identifier deprecations, DIDComm v2.1's algorithm lists,
      the workload identity provider, the deploy and portal checkouts, and the wallet's outer
      presentation signature.
- [x] Compare local heads with the remote default branches, which the assessment did and the
      report did not.
- [x] Update the report so each fact stands as verified, and add a section that says how each
      point was resolved.
- [ ] Record the lesson in `tasks/lessons.md` (CLAUDE.md §3). Written as L65 in the primary
      checkout's working tree and left uncommitted. By 23:18 on 30 December `lessons.md` was back
      at its committed content, restored by someone other than this session, so the lesson is not
      recorded. It has not been re-added, pending the owner's word.
- [x] Add the outcome below.

### Reconciliation outcome

The two documents agree on the priorities, on the classification of all eight key types, on the
API counts (204 of 572 and 44 of 430) and on the version picture (four systems on 2.0.0, seven
before 1.8.0, three with a `bbs-2023` opt-in that no shipped wallet uses). Every correction the
assessment raised was checked and holds. None was rejected.

| Point | Checked against | Result in the report |
| --- | --- | --- |
| Forged-proof defect is separate from the statement | `CHANGELOG.md` 1.8.0 and 1.9.0 | Its own item in the bottom line; "upgrading does not remove the pairing risk" |
| No universal signing default | Library call sites: algorithm follows the caller's key | "Default" removed from the lead, the timeline title and the downstream section |
| Interim path depends on the operation | DIDComm `signature.md` and `encryption.md` on the spec repository's main branch; didcomm-dotnet PRD lines 95 and 96 | `ES384` marked as outside DIDComm's signed-message list; P-384 key agreement marked as required by DIDComm |
| Ed448 is not exempt | Statement wording; NIST CSV row for Ed448 | Own row in the statement table |
| A256CBC-HS512 key size | `AesCbcHmacCipher.cs`: 64-byte key, 32-byte tag | NetCrypto table corrected |
| X25519 and secp256k1 have no NIST row | Search of the whole NIST CSV: no match | Split into their own verdict row; the timeline marks them as policy, not NIST |
| Legacy use is narrow | NIST condition text on the verifying rows | New bullet in the statement section and a sentence in the bottom line |
| X25519 hybrid and FIPS | RFC 10024 sections 5 and 6 | Hybrids bullet rewritten |
| No basis for asserting how a break unfolds | The statement gives no detail | Paragraph rewritten to quote the BBS draft only; the pseudonym-linkage inference removed |
| Wallet presentations are linkable | Doc comment in `CredentialsDotnetProofDeriver.cs` (platform) | New bullet and a paragraph |
| RFC 9864 identifier deprecations | RFC 9864 sections 4.1, 4.2 and 4.4 | Note under the JOSE table and in the replacements table |
| Workload grant signer is implemented | `opaqai-wag-wip` at `5da8b90`: PR 28 merged 30 December, after the report's first read at `3e1e558` | "Plans" replaced; row added to two tables |
| Additional paths | Deploy repository, portal Muse drafts branch, August platform snapshot | Three rows added to the downstream table |
| Remote heads | `git ls-remote` on fifteen repositories | Eleven match the remote default branch; clinical, tax, deploy and portal differ. Limits updated |

Not checked: the assessment's count of 108 verified source references, its count of seven lock
files in the workload identity provider, and its note on DataProofs' testing against NetCrypto 1.9.1.

One difference remains, in a label only: the report says "Do not use" where the assessment says
"Stop new use now. Remove as sole evidence of trust". The report adopts the assessment's time
windows (today, first week, 30 days, 90 days) and says they are the assessment's.

The primary checkout changed during this work: at the first run it was on `main` at `784517c`; when
the reconciliation began it was on `docs/pqc-impact-validation` at `456f077`, the commit that adds
the assessment. No git command that changes state was run there. The lesson drafted as L65 is not
in [lessons.md](lessons.md); see the unchecked item above.
