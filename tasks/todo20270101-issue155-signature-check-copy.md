# Issue #155: sign and check over separate copies of the data

Branch `fix/signature-check-copy-issue-155`, from `312dd3a`, the head of
`fix/peer-key-rejection-issue-110` (PR #157, open). Milestone 3.0.0.
Governing requirements: NFR-6 rule 3, FR-7b rule 11, FR-7.

The 3.0.0 milestone plan covers this issue as item 3a and the issue states the fix, so this plan needs no
separate approval. It stops and goes back to the owner only if the work has to leave that fix.

## The defect

- `CapableInMemoryKeyStore.SignAsync` copies the caller's data once. It hands that array to the injected
  `ICryptoProvider` and then verifies the signature against the same array. A provider that overwrites the
  array and signs the new content passes the check, so the caller gets a signature over data it did not ask
  for.
- `KeyPairSigner.SignAsync` hands the provider a span over the caller's own buffer, so a provider can
  change the caller's data.

## Design

- **Store:** one snapshot of the caller's data, taken where it is taken today, which the store keeps and
  verifies against. The provider gets a clone of it, made just before the provider is called. The clone comes
  from the snapshot, not from a second read of the caller's memory, so the two are equal even if the caller
  changes its buffer meanwhile. `SignDigestAsync` makes both copies before it takes the lock. For 32 bytes the
  place does not matter. Here the data can be 1 MiB, and a request refused for its key or while waiting for the
  lock should not cost a second copy (lesson L28).
- **`KeyPairSigner.SignAsync`:** the provider gets a copy, made inside the provider call, where the caller's
  buffer is read today. The signer's disposal, the token, the pair's disposal, the key type and the key length
  are still reported before anything is copied.
- **`KeyPairSigner.SignAsync`, the way back:** the signer returns the provider's own array, so a provider that
  keeps it can change the signature after the caller has it. Rule 3 covers both directions, and the issue
  asks the PRD to say that this member follows rule 3. The signer returns a copy. It adds no check: a `null`
  from the provider is still returned as `null`.
- **Not cleared after use.** Copies of data and digests are not key material. FR-18 covers key material only,
  and `SignDigestAsync` and `KeyInstanceSigner` do not clear theirs.
- **Limit, unchanged:** the copy stops a provider that writes to the memory it was handed. Code that
  computes its way to other memory in the process cannot be stopped (FR-7b rule 11, lesson L25).

## Checklist

- [x] Read the issue, the milestone plan, #110's review, NFR-6, FR-7b, FR-18 and the lessons
- [ ] Reproduce the issue's table on the unfixed code
- [ ] Tests first, seen failing for the intended reason
- [ ] `CapableInMemoryKeyStore.SignAsync` and `KeyPairSigner.SignAsync`
- [ ] Sweep of every place that hands data, a digest, a peer key or key material to an injected component
- [ ] XML docs, PRD (NFR-6, FR-7b, FR-7), CHANGELOG
- [ ] Table again on the fixed code, and the cost of the extra copy, small and at the store's bound
- [ ] Release build with warnings as errors, full suite, ten samples, ApiCoverageCheck
- [ ] Each new test fails with its part of the fix undone, in a copy of the tree
- [ ] `adversarial-pass` by an independent agent, finished before the pull request opens
- [ ] Pull request on `fix/peer-key-rejection-issue-110`: `Refs #155`, no closing reference, checks green

## Acceptance evidence

| Criterion | Evidence |
| --- | --- |
| A provider that overwrites its input cannot get a signature past the store's check | Theory over the eight signing algorithms |
| The same holds when it writes from another thread during the check | Test with a writer thread and a 1 MiB input |
| A provider cannot change the caller's buffer through either member | Tests on both members, all algorithms |
| Each new test fails with the fix reverted | Altered copies of the tree |

## Out of scope

The five older behaviours in #110's Review, a signature check in `KeyPairSigner`, workflows, version bump,
`PublicAPI` promotion, tag.
