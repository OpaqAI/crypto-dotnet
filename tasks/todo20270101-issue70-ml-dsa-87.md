# Issue #70: ML-DSA-87, end to end

Branch `feat/ml-dsa-87-issue-70`, from `feat/post-quantum-api-issue-72` at `610ea65`. Milestone 3.0.0. This is pull
request 2 of the design in [`todo20270101-issue72-post-quantum-api.md`](todo20270101-issue72-post-quantum-api.md):
sections 3.4 to 3.9, FR-26 in section 5, and section 6. That design was put to the owner, so this plan does not repeat it
and adds no approval stop. #161 and #163 must merge first.

**Fixed by the design:** pure ML-DSA-87, empty context, hedged, no options. Private keys are the 32-byte seed. JWK for
ML-DSA-87 only. No hybrid. Two of these are defaults the owner was told about and did not object to, not approvals: no
context, and the reference store's 512-byte alias limit.

**Not in this pull request:** #73, #74, #75, #76, #77, and the older gaps already reported: JSON output of `KeyPair`,
`KeyPairSigner` not checking signatures, the pinning test, and the `algorithm` parameter name.

## Steps

1. [ ] Red: the enum member alone fails `KeyTypeDispatchTests`. Then the lengths, multicodec, generator, validity.
2. [ ] Sign and verify in `DefaultCryptoProvider`; the store id `ml-dsa-87` and its 4627-byte signature length.
3. [ ] Multikey in the `u` form.
4. [ ] JWK: `AKP`, with the check that both halves of a private JWK match.
5. [ ] #155 with a 4627-byte signature: `ProviderDataCopyTests`, `BeforeSignatureCheck`, the store's own check and
   `KeyInstanceSigner`'s.
6. [ ] Vectors through the public API: NIST key generation, RFC 9964's example, Wycheproof. Each runs on all five platforms.
7. [ ] Samples; README with the conformance table and its approval column; PRD FR-26 and the amendments; concept;
   changelog.
8. [ ] Merge #163's branch forward for the last time. Then undo each guard once and see its test fail.
9. [ ] Full suite, samples, `ApiCoverageCheck`, README checks, `input-validation-sweep`, and `adversarial-pass` by an
   independent agent on the final code.
10. [ ] Pull request, based on #163's branch, with #70's plan items and "Done when" boxes answered one by one.

## Review

(Filled in at the end.)
