# Post-quantum cryptography impact report: NetCrypto and downstream systems

As of 30 December 2026, reconciled with the [independent assessment](pqc-impact-validation-20261231.md) of 31 December. Saved from the [live report](https://claude.ai/artifact/R1X9RZ3aUGkdmfQuvAB8JD), which draws the timeline below as a chart. Plan and verification record: [todo20261230-pqc-followup-statement-impact.md](todo20261230-pqc-followup-statement-impact.md).

## Bottom line

Every public-key algorithm in the stack needs a transition. Pairing-based BBS and BLS are in the statement's "mitigate immediately" group. Ed25519, which signs most authorizations here, and P-256 lose NIST approval for new use after 31 December 2027.

**Ed25519 and P-256 lose NIST approval for new use after 2027**

| Family | Through 31 December 2027 | 2028 | 2029 to 2032 | 2033 and later |
| --- | --- | --- | --- | --- |
| Pairing-based: BLS and BBS on BLS12-381 | Mitigate immediately | Mitigate immediately | Mitigate immediately | Mitigate immediately |
| Ed25519 and P-256 | Deprecated | Not allowed for new use | Not allowed for new use | Not allowed for new use |
| P-384 and P-521 | Acceptable | Acceptable | Deprecated | Not allowed for new use |
| Symmetric and hashes: AES-256, HKDF, SHA-2 | Acceptable | Acceptable | Acceptable | Acceptable |
| Post-quantum: ML-KEM and ML-DSA, not in the stack | Acceptable | Acceptable | Acceptable | Acceptable |

Dates are from NIST's transition schedule of 30 December 2026. Pairing-based schemes, X25519 and secp256k1 have no NIST row. The pairing verdict follows the statement, and X25519 and secp256k1 follow Ed25519 and P-256 by policy.

"Not allowed for new use" still permits verifying a signature made before the cut-off. A new login, presentation, delegation or status list signed with an old key counts as new use.

Nothing in the statement or in NIST's schedule shows that a key was accessed, a credential forged or a message decrypted. Whether anything in production relies on BBS is unconfirmed.

1. **Today: stop new reliance on BBS and BLS12-381.** Block new issuance, new derived presentations and any decision that rests on a BBS proof alone. The statement also accepts compensating controls, so this is the stricter of its options. `bbs-2023` is implemented in DataProofs and is an opt-in in Credentials, the wallet SDK and the wallet platform.
2. **This week: fix the forged-proof defect, which is separate from the statement.** NetCrypto 1.7.1 and older accepts forged BBS proofs, and Credentials, the wallet SDK and the wallet platform pin such versions. The floor for that fix is 1.8.0, and 1.9.0 adds further BBS checks. Upgrading does not remove the pairing risk.
3. **Within 30 days: protect what stays sensitive for years.** The personal data store delivers tenant keys with X25519, and DIDComm prefers X25519. Recorded ciphertext can be opened later, and no later fix reaches it.
4. **Within 90 days: move signatures, one operation at a time.** P-384 is a bridge for Data Integrity proofs and JOSE `ES384`. DIDComm's signed-message list lacks it, and ZcapLd, the wallets, did:webvh and did:ethr have no P-384 path. Where a standard exists, go straight to ML-DSA.
5. **Throughout: build the post-quantum backend.** Nothing in the stack implements ML-KEM or ML-DSA, and .NET's built-in versions do not run on macOS.

The symmetric layer is unaffected: AES-256, HKDF and SHA-2 stay. DSA and finite-field Diffie-Hellman, the other two families the statement singles out, appear nowhere in the code. VPN and gateway settings were not checked. The time windows above are the independent assessment's proposal.

## The 30 December statement

The statement names four algorithm families to migrate to post-quantum cryptography "on an accelerated timeline" and marks three of them for immediate mitigation. Pairing-based cryptography is one of the three.

ODNI, ONCD, NSA, CISA and NIST issued it for the private sector, as a follow-up to their 2 December statement. It cites mathematical discoveries by "U.S. frontier SI labs" that "pose a risk to some traditional public key cryptography". It sets no dates. The dates below come from NIST's transition schedule, revised the same day, which the statement links.

| Family, in the statement's words | Statement | NIST schedule |
| --- | --- | --- |
| "DSA (Digital Signature Algorithm)" | Most vulnerable: "should be mitigated immediately" | Signing disallowed now. |
| "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)" | Most vulnerable: mitigate immediately | New key establishment disallowed now. |
| "Elliptic Curve Pairing-based cryptography" | Most vulnerable: mitigate immediately | No row. The schedule lists no pairing-friendly curve. |
| "Cryptography based on Prime Field Elliptic Curves other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or Ed25519)" | "Should be quickly transitioned" | P-256 and Ed25519 are deprecated now. Signing and new key establishment are disallowed after 31 December 2027. Verifying, and recomputing keys for data already protected, continue as legacy use. |
| P-384 and P-521 | Exempted by name from the fourth family. Usable as an interim step while NIST approves them. | Acceptable until 31 December 2028, then deprecated. Disallowed for new use after 31 December 2032. |
| RSA of 2048 bits or more | Not named | The same dates as P-384. |
| Ed448 | Not named. It is a prime-field curve other than P-384 or P-521, so the fourth family's wording covers it. | The same dates as P-384. NetCrypto does not implement it. |
| AES, SHA-256 and larger, SHA-3, HMAC with keys of 128 bits or more | Not named | Acceptable, with no change date. |
| ML-KEM, ML-DSA, SLH-DSA | The migration target | Acceptable. NIST's recommended defaults are ML-KEM-768 and ML-DSA-65. |

Sources: [CISA copy of the statement](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography) · [NIST copy](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [NIST transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines)

- **Mitigation accepted for the three most vulnerable.** Configure or update to approved cryptography, apply compensating controls that eliminate exposure to adversary attack, or add layers of protection until the update is possible.
- **Interim step.** Where post-quantum algorithms cannot be deployed yet, industry "should migrate" to algorithms NIST still approves. Owners of national security systems should move to CNSA 2.0, or CNSA 1.0 until 2.0 is possible.
- **Legacy use is narrow.** After a cut-off, NIST allows verifying a signature only if it was made while the algorithm was acceptable or deprecated. A new login challenge, presentation, delegation or status list is new protection, even with an old key.
- **Hybrids.** NIST lets a deprecated or disallowed curve remain one input to an approved hybrid key establishment with ML-KEM. It may also remain one component of a dual signature whose other component is approved. A verifier that accepts either signature alone still has a classical-only route.
- **Priority order.** High-value assets come first. Then weigh algorithm brittleness, long-term confidentiality, keys under trust infrastructure and authentication, exposure to attack, and time to transition.
- **What it leaves open.** It does not say that any algorithm is broken, how much strength was lost, or whether the attacks are classical or quantum. It says "Our assessment has not changed"; on 2 December that assessment was no "immediate and widespread threat".
- **Curves it does not name.** X25519 and secp256k1 are prime-field curves other than P-384 and P-521, so the fourth family's wording covers them. NIST's schedule has no row for either. Its ECDSA rows let a curve outside the list take the status of its strength only if the curve meets FIPS 140 implementation guidance. Assume no grace period or legacy exception for either.

## Which algorithms to stop using

Stop using pairing-based cryptography now, and start nothing new on Ed25519, X25519, P-256 or secp256k1. P-384 and P-521 are the interim choice, and the symmetric layer stays.

| Verdict | Applies to | Basis | In practice |
| --- | --- | --- | --- |
| **Do not use** | Pairing-based schemes on BLS12-381: plain BLS signatures, BBS, blind BBS, holder binding, BBS pseudonyms | The statement calls the family "most vulnerable" and says it "should be mitigated immediately". It also accepts compensating controls and added layers, so stopping is this report's stricter default. NIST approves no pairing-based scheme. | No new issuance, no new derived presentations and no new features. A BBS or BLS proof should not be the only evidence that something is authentic. Verify existing proofs only under an exception with an end date. |
| **End by 2027** | Ed25519, ECDSA and ECDH on P-256 | The statement names them and says they "should be quickly transitioned". NIST marks them deprecated now and disallows new signatures and new key establishment after 31 December 2027. | Nothing new on these curves. After the date they may verify earlier signatures, or serve as one half of an approved hybrid or dual signature. |
| **End by 2027** | X25519, secp256k1 | The statement's wording on prime-field curves covers them, but it does not name them, and NIST's schedule has no row for either. The same exit date is this report's recommendation. | Treat them like Ed25519 and P-256. Assume no NIST approval, grace period or legacy exception. |
| **Interim** | ECDSA and ECDH on P-384 and P-521, RSA of 2048 bits or more | The statement's interim step is "algorithms that remain approved" by NIST. These are acceptable until 31 December 2028 and disallowed for new use after 31 December 2032. | A bridge for signatures, key agreement, key wrapping and certificates where no post-quantum option is available yet. The statement does not call them safe. Only P-384 is in CNSA 1.0. |
| **Keep** | AES-256-GCM, AES-256 key wrap, AES-256-CBC with HMAC-SHA-512, HKDF, Concat KDF, SHA-256, SHA-384, SHA-512 | Not named. NIST lists AES, HMAC and these hashes as acceptable with no change date. It covers HKDF only as an SP 800-56C two-step derivation. | No action on the ciphers. A new content cipher does not help while its key still arrives by X25519 or P-256. XChaCha20-Poly1305 and Keccak-256 are also untouched, but neither is a NIST algorithm. NIST deprecates CBC with HMAC as a key-wrapping method only, and the stack uses it for content. |
| **Adopt** | ML-KEM, ML-DSA, SLH-DSA | The statement's migration target. NIST's defaults are ML-KEM-768 and ML-DSA-65. CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87. | Not implemented anywhere in the stack. |

The statement is advice to the private sector, not a regulation. The dates bind anyone who must follow NIST's schedule, such as suppliers to US federal agencies. For everyone else they are the planning dates the government now recommends.

The statement gives no basis for saying which property of a pairing-based scheme fails, or by how much. The [CFRG BBS draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-16) says the scheme rests on the discrete-logarithm problem and is not post-quantum secure. It also says the confidentiality of a BBS proof holds against adversaries with unbounded resources, and it rates BLS12-381 at about 117 bits.

Unlinkability is already limited in the wallets. They wrap each `bbs-2023` derivation in a presentation signed with the holder's own key, and that signature links one presentation to the next. Replacing BBS is therefore a privacy decision as well as a cryptographic one.

## What NetCrypto 2.0.0 implements

Every public-key algorithm in NetCrypto 2.0.0 falls under the statement's wording or NIST's deprecation schedule. Its ciphers, key derivation functions and hashes are not.

Pairing-related declarations are 204 of the 572 public API entries (36%). In 1.9.1 they were 44 of 430 (10%). The count measures API surface, not how often the code runs or how many deployments use it. Release 2.0.0, published on 15 December, added blind BBS, pseudonyms and holder custody.

| Algorithm | What NetCrypto exposes | Backend | Verdict |
| --- | --- | --- | --- |
| Plain BLS signatures on BLS12-381, keys in G1 or G2 | Sign and verify through `ICryptoProvider`, key generation, JWK and Multikey encodings, key-store algorithms `bls12381g1-basic` and `bls12381g2-basic` | Nethermind.Crypto.Bls 1.0.5 | Do not use |
| BBS signatures and proofs, suite BLS12-381-SHA-256, CFRG draft 10 | `IBbsCryptoProvider`: sign, verify, derive a proof, verify a proof | zkryptium 0.9.0, a native library for five platforms | Do not use |
| Blind BBS holder binding and per-verifier pseudonyms, CFRG drafts 05, with durable holder custody | New in 2.0.0, including key-store signing for both | zkryptium 0.9.0 | Do not use |
| Ed25519 | Signatures. It is value 0 of `KeyType`, so an unset key type means Ed25519 | NSec 26.4.0 (libsodium) | End by 2027 |
| X25519 | Raw ECDH, the `KeyAgreement` helper (fixed to X25519 with HKDF-SHA-256), and Ed25519-to-X25519 conversion | NSec 26.4.0 | End by 2027 |
| P-256 | ECDSA with SHA-256, ECDH | .NET base class library | End by 2027 |
| secp256k1 | ECDSA, and recoverable signatures over a caller's digest for Ethereum | NBitcoin.Secp256k1 4.0.0 | End by 2027 |
| P-384 and P-521 | ECDSA with SHA-384 and SHA-512, ECDH | .NET base class library | Interim |
| AES-256-GCM, AES-256 key wrap, A256CBC-HS512 | Content encryption and key wrap. AES-GCM and key wrap take a 32-byte key. A256CBC-HS512 takes a 64-byte key, half for HMAC-SHA-512 and half for AES-256 | .NET base class library | Keep |
| XChaCha20-Poly1305 | Content encryption | NSec 26.4.0 | Keep |
| HKDF with SHA-256, SHA-384 or SHA-512; Concat KDF with SHA-256 | Key derivation | .NET base class library and managed code | Keep |
| SHA-256, SHA-384, SHA-512, Keccak-256 | Hashing | .NET base class library and managed code | Keep |
| ML-KEM, ML-DSA, SLH-DSA, hybrids | Nothing yet. Tracked in issues [70](https://github.com/OpaqAI/crypto-dotnet/issues/70), [71](https://github.com/OpaqAI/crypto-dotnet/issues/71) and [72](https://github.com/OpaqAI/crypto-dotnet/issues/72) | None chosen yet | Adopt |

- **What can be left out.** BBS sits behind its own interfaces and an optional native library, so an application can leave it unused. Plain BLS cannot be removed. It is part of `ICryptoProvider`, `KeyType`, the JWK converter and the key-store capability list.
- **What is on by default.** `AddNetCrypto()` always registers the BBS provider, holder binding and custody services. No setting restricts NetCrypto to an approved set of algorithms ([issue 73](https://github.com/OpaqAI/crypto-dotnet/issues/73)).
- **What is absent.** DSA, finite-field Diffie-Hellman, RSA, SHA-1, AES-128 and AES-192 have no code path.
- **What blocks post-quantum keys.** `KeyType` is a closed list of eight. Key, signature and peer-input lengths are fixed tables sized for classical keys. No encapsulate or decapsulate operation exists.
- **The release gate depends on BBS.** The package smoke test fails unless BBS, holder binding and pseudonyms all work on the platform under test.

## How the downstream systems use it

Ed25519 is the signing key that every wallet and application here creates, and X25519 is the first choice for messages and key delivery. The libraries have no signing default of their own: the caller's key decides. DataProofs implements `bbs-2023`, and three systems above it verify such proofs when a host opts in.

| System, as checked out | NetCrypto | Signs with | Encrypts or agrees keys with | Pairing-based use |
| --- | --- | --- | --- | --- |
| NetDid 5.0.0 | 2.0.0 | Ed25519 for did:webvh control and log proofs. secp256k1 for did:ethr. Any of the eight key types for did:key and did:peer. | Nothing itself. It derives an X25519 key-agreement key for every Ed25519 did:key. | Creates and resolves BLS12-381 keys in did:key and did:peer. `AddNetDid()` registers the BBS services. |
| DataProofs 3.0.0 | 2.0.0 | The caller's key: Ed25519, P-256, P-384 or secp256k1, across Data Integrity, JWS, COSE and SD-JWT | JWE with ECDH on X25519, P-256, P-384 or P-521, set by the recipient's key | `bbs-2023` with holder binding and pseudonyms. Opt-in, but `CreateWithRdfcSuites()` includes it. |
| Credentials 1.2.0 | 1.7.1 | The issuer's signer decides. Presentation binding defaults to `eddsa-jcs-2022`. | Nothing | Derives and verifies `bbs-2023` behind `UseBbs2023()`. Issuance is refused. |
| DidComm 2.0.0 | 2.0.0 | The held key decides: `EdDSA`, `ES256`, `ES256K`, or `ES384`, which DIDComm v2.1 does not list | Every envelope. X25519 is preferred, then P-256, P-384, P-521. | None |
| ZcapLd 7.0.0 | 2.0.0 | Ed25519 or P-256 on every delegation, invocation and revocation, following the signer's key | Nothing | None. It refuses a BLS did:key. |
| Wallet SDK (NetWallet 0.3.0) | 1.2.0 | Ed25519, fixed for pairwise DIDs and SD-JWT key binding. Capabilities and presentations accept Ed25519 or P-256 only. | DIDComm authcrypt with a new X25519 key per connection | Verifies and derives `bbs-2023` once `AddCredentialsDotnet()` is called |
| Wallet platform, `dev` branch | 1.7.1 | Ed25519 keys held in Vault Transit, for identities and capabilities. Passkeys with ES256 or EdDSA. Mutual-TLS certificates on P-256. | DIDComm authcrypt on X25519, from a custody store that holds X25519 agreement keys only. Private keys rest under AES-256-GCM or inside Vault. RSA wraps keys for Vault import and the optional Azure tier. | Registers `bbs-2023` verification and derivation only when a host opts in, and no shipped wallet does. Custody refuses BBS signing. |
| Agent wallet MCP 0.3.0 | 1.1.0 | Ed25519 only at the identity layer: did:webvh with pre-rotation, did:key, capabilities | No messages. Keys rest under AES-256-GCM. The key-encryption key is AES key wrap, Vault Transit, or RSA-OAEP with SHA-256 on Azure Managed HSM. | Not reachable |
| Personal data store | 1.7.1 | Ed25519 on every request, delegation, node and registry proof. P-256 is accepted for capabilities and passkeys. | The tenant key is sealed to each node with X25519. Record packages wrap content keys with X25519. Data at rest is AES-256-GCM. | None called |
| Workload identity provider, `dev` branch | 2.0.0, transitive | Grants of type `oauth-wag+jwt`, signed with `ES256` on P-256 | Nothing in its source | None in its source |
| Wallet deployment repository | 1.7.1, through platform release 0.9.1 | Mutual-TLS authorities and certificates on P-256 only | An RSA-3072 key in Azure Key Vault unseals Vault | None in its source |
| Wallet portal, Muse drafts branch | 1.7.1 | Verifies capability invocations signed with Ed25519 only | Nothing in its source | None in its source |
| Clinical AI example | 1.7.1 | Ed25519 on capabilities, tokens, agent cards and audit records. P-256 for the transparency-log anchor. | Nothing at the application layer | None |
| Tax filing example | 1.7.1 | Ed25519 identities and capabilities through wallet platform 0.7.2. P-256 passkeys and operator enrolment. | DIDComm grant messages on X25519, on loopback only | None called |

- **Recorded messages cannot be protected afterwards.** DIDComm envelopes prefer X25519 and have no forward secrecy, because the recipient's key is static. For did:key and did:peer that public key travels in the message header. The mediator keeps queued messages for up to 30 days by default, which says nothing about copies made elsewhere.
- **The personal data store puts X25519 in front of long-lived data twice.** A recorded provisioning exchange later yields the tenant key, which opens sync traffic and unwraps the data key. Rotating the tenant key rewraps the data key without replacing it. The record-package format, already implemented in the SDK, stores X25519-wrapped content keys beside the ciphertext. No node stores or syncs packages yet, so the format can still change.
- **For signatures the exposure is forgery from the day a key can be broken.** ZcapLd root capabilities never expire, and a did:key controller is the public key itself. The clinical example signs audit records it must keep for six years.
- **P-384 is a bridge for some operations only.** It works today for Data Integrity proofs, JOSE `ES384` and DIDComm key agreement, which DIDComm v2.1 requires peers to support. DIDComm's signed-message list has no `ES384`. ZcapLd has no P-384 suite, the wallets accept Ed25519 or P-256 only, and did:webvh and did:ethr fix their control keys.
- **The forged-proof defect is separate from the statement.** Nine checkouts in the table pin or resolve NetCrypto 1.7.1 or older, which accepts forged BBS proofs. An August snapshot of the platform pins 1.4.0. The floor for the fix is 1.8.0. Credentials, the wallet SDK and the wallet platform can verify `bbs-2023` proofs on those pins when a host opts in.
- **Unlinkability is not delivered end to end today.** The wallets sign the outer presentation of a `bbs-2023` derivation with the holder's key, which links presentations.

* **New P-256 use shipped on 30 December.** The workload identity provider merged a grant signer fixed to `ES256`. The deploy provisioner refuses any mutual-TLS key that is not P-256.

## Which standard uses which cryptography

Each standard takes the verdict of the public-key algorithm under it. Only the `bbs-2023` family and BLS12-381 keys are in the do-not-use group. The P-384 variants of ECDSA and ECDH are the only interim option these standards offer.

Formats that only carry a signature take the verdict of the algorithm that signs them. That covers VC-JOSE-COSE, JWT, CWT, SD-JWT and Bitstring Status List credentials.

### Identifiers

| Standard and identifier | Cryptography | Implemented in | Verdict |
| --- | --- | --- | --- |
| did:key and did:peer with an Ed25519 (`z6Mk`), X25519 (`z6LS`), P-256 or secp256k1 key | The key is the identifier. An Ed25519 document also carries an X25519 key derived from it. | NetDid. Its samples use Ed25519. | End by 2027 |
| did:key and did:peer with a P-384 or P-521 key | The same construction on the larger curves. did:key gives these keys no key-agreement role. | NetDid | Interim |
| did:key and did:peer with a BLS12-381 G1 or G2 key (`0xea`, `0xeb`) | Pairing-curve keys. A G2 key can be a BBS issuer key. G1 and G2 keys also sign plain BLS. A BLS key in a DID document does not show that BBS is in use. | NetDid | Do not use |
| did:webvh 1.0 | Ed25519 update keys. `eddsa-jcs-2022` proofs on every log entry and witness approval. SHA-256 for the identifier, the entry chain and pre-rotation. | NetDid. It accepts no other key type for control. | End by 2027 |
| did:ethr (ERC-1056) | A secp256k1 identifier and owner. Recoverable ECDSA over Keccak-256 on every transaction. | NetDid | End by 2027 |

A DID whose identifier is its key cannot change algorithm, so moving a did:key or did:peer identity off Ed25519 means a new DID. did:webvh keeps the DID through a rotation, but only from one Ed25519 key to another.

### Proofs on credentials and capabilities

| Standard and identifier | Cryptography | Implemented in | Verdict |
| --- | --- | --- | --- |
| `eddsa-rdfc-2022`, `eddsa-jcs-2022` (W3C Recommendation) | Ed25519 with SHA-256. The specification allows no other curve. | DataProofs. Credentials uses `eddsa-jcs-2022` by default to bind presentations. | End by 2027 |
| `ecdsa-rdfc-2019`, `ecdsa-jcs-2019` with a P-256 key (W3C Recommendation) | ECDSA P-256 with SHA-256 | DataProofs, Credentials | End by 2027 |
| `ecdsa-rdfc-2019`, `ecdsa-jcs-2019` with a P-384 key | ECDSA P-384 with SHA-384 | DataProofs, Credentials | Interim |
| `ecdsa-sd-2023` | ECDSA P-256. Its steps fix P-256 for the per-proof key. | Not implemented | End by 2027 |
| `bbs-2023`, with its holder-binding and pseudonym options (W3C Candidate Recommendation Draft) | BBS over BLS12-381 with a G2 issuer key | DataProofs, all options. Credentials and the wallet SDK derive and verify. | Do not use |
| `Ed25519Signature2020`, `EcdsaSecp256r1Signature2019` (legacy linked-data signatures) | Ed25519, ECDSA P-256 | DataProofs.Legacy | End by 2027 |
| ZCAP-LD delegation, invocation and revocation proofs | The two legacy suites above, over RDFC-1.0 and SHA-256. No P-384 suite exists. | ZcapLd | End by 2027 |

`bbs-2023` is the only unlinkable suite in the W3C Data Integrity family. The EdDSA, ECDSA and quantum-resistant specifications all state that they do not provide unlinkable disclosure.

### JOSE, COSE and DIDComm

| Standard and identifier | Cryptography | Implemented in | Verdict |
| --- | --- | --- | --- |
| JWS `EdDSA` (RFC 8037), COSE −8 | Ed25519 | DataProofs, Credentials, DidComm | End by 2027 |
| JWS `ES256` (RFC 7518), COSE −7 | ECDSA P-256 | DataProofs, Credentials, DidComm | End by 2027 |
| JWS `ES256K` (RFC 8812), COSE −47 | ECDSA secp256k1 | DataProofs, Credentials, DidComm | End by 2027 |
| JWS `ES384` (RFC 7518), COSE −35 | ECDSA P-384 | DataProofs and Credentials. DidComm signs with it too, although DIDComm v2.1 does not list it. | Interim |
| JWE and DIDComm v2.1 envelopes: `ECDH-ES+A256KW` (anoncrypt) and `ECDH-1PU+A256KW` (authcrypt) on X25519 or P-256 | Elliptic-curve key agreement, Concat KDF with SHA-256, AES-256 key wrap. DIDComm v2.1 marks P-256 as deprecated in favour of P-384. | DataProofs. DidComm, where X25519 is the first choice. | End by 2027 |
| The same two modes on P-384 or P-521 | The same construction on the larger curves. DIDComm v2.1 requires P-384 support and makes P-521 optional. | DataProofs. DidComm picks them when the parties share no X25519 or P-256 key, or when the caller pins a recipient key. No setting reorders the preference. | Interim |
| JWE content encryption `A256CBC-HS512`, `A256GCM`, `XC20P`, and key wrap `A256KW` | AES-256 and XChaCha20-Poly1305. DIDComm requires `A256CBC-HS512`, and authcrypt always uses it. | DataProofs, DidComm | Keep |

`ES512` is not implemented, so P-521 cannot sign in JOSE or COSE. DIDComm v2.1 lists only `EdDSA`, `ES256` and `ES256K` for signed messages, so `ES384` there needs testing with each peer.

[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) deprecates JOSE `EdDSA` and COSE −8, −7 and −35 for new deployments. Its fully specified COSE identifier for P-384 is ESP384 (−51), which DataProofs does not accept. JOSE `ES384` is not on its list.

### In the applications

| Mechanism | Cryptography | Used in | Verdict |
| --- | --- | --- | --- |
| WebAuthn passkeys, COSE −7 (`ES256`) and −8 (`EdDSA`) | ECDSA P-256 or Ed25519 | Wallet platform, where a person's passkey approves and revokes grants. Personal data store admin sign-in. | End by 2027 |
| Mutual-TLS client and service certificates | ECDSA P-256. The deploy provisioner refuses any other key. | Wallet platform: agent proxy and application access to hosted wallets | End by 2027 |
| Workload authorization grants, type `oauth-wag+jwt` | `ES256` on P-256, fixed in the signer and in the key publisher | Workload identity provider | End by 2027 |
| Vault Transit signing keys, type `ed25519` | Ed25519. The Vault adapter signs with no other key type. | Wallet platform custody | End by 2027 |
| libsodium sealed box | X25519 with XSalsa20-Poly1305 | Personal data store, to deliver a tenant key to a node | End by 2027 |
| Personal data store record package, profile `core/1` | X25519 ECDH-ES, Concat KDF, AES-256 key wrap, AES-256-GCM content, Ed25519 manifest signature | Personal data store SDK and reader. No node stores or syncs packages yet. | End by 2027 |
| RSA-OAEP key wrap | RSA-4096 with AES-KWP for Vault key import. RSA-3072 for Vault auto-unseal. RSA-OAEP with SHA-256 on Azure Managed HSM, where the operator picks the modulus. | Wallet platform and its deployment | Interim |

Sources: [EdDSA cryptosuites](https://www.w3.org/TR/vc-di-eddsa/) · [ECDSA cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/) · [BBS cryptosuites](https://www.w3.org/TR/vc-di-bbs/) · DIDComm [signing](https://raw.githubusercontent.com/decentralized-identity/didcomm-messaging/main/docs/spec-files/signature.md) and [encryption](https://raw.githubusercontent.com/decentralized-identity/didcomm-messaging/main/docs/spec-files/encryption.md) source

## What replaces what

Signatures in JOSE and COSE have a stable post-quantum replacement today. Data Integrity suites and message encryption have drafts only, and unlinkable selective disclosure has no replacement.

| Need | Interim, in the stack today | Post-quantum replacement | State of the replacement |
| --- | --- | --- | --- |
| Signatures in JWS, JWT, SD-JWT, VC-JOSE-COSE and CWT | JOSE `ES384`. In COSE, −35 works today, but RFC 9864 prefers ESP384 (−51), which DataProofs lacks. | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` with key type `AKP` | Stable: [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/), May 2026. An ML-DSA-65 public key is 1,952 bytes and a signature 3,309, so headers, DID lengths and storage limits need testing. [SLH-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/) is approved and awaits publication. |
| Data Integrity proofs on credentials, capabilities and DID logs | `ecdsa-rdfc-2019` or `ecdsa-jcs-2019` with a P-384 key | `mldsa44-rdfc-2024`, `mldsa44-jcs-2024`, `slhdsa128-rdfc-2024`, `slhdsa128-jcs-2024` | Experimental: [W3C Quantum-Resistant Cryptosuites](https://www.w3.org/TR/vc-di-quantum-resistant/), first public working draft, June 2026. It says not to use it in production. It defines no ML-DSA-65 or ML-DSA-87 suite, and nothing for ZCAP or did:webvh. |
| Selective disclosure | SD-JWT signed with `ES384`. Presentations are linkable. | SD-JWT signed with ML-DSA. The W3C draft adds `mldsa44-sd-2024`, also linkable. | [SD-JWT, RFC 9901](https://datatracker.ietf.org/doc/rfc9901/), is stable. No standard offers unlinkable disclosure without pairings. |
| Message encryption in JWE and DIDComm | ECDH on P-384, which DIDComm v2.1 requires peers to support | Hybrid HPKE in JWE: `HPKE-9` (ML-KEM-768 with X25519), `HPKE-8` (ML-KEM-768 with P-256), `HPKE-10` (ML-KEM-1024 with P-384) | Unstable: [JOSE HPKE PQ and PQ/T registrations](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/), in working-group last call. DIDComm has no post-quantum profile. One vendor merged an [X25519 with ML-KEM-768 extension](https://github.com/affinidi/affinidi-tdk-rs/pull/1217) on 7 December and calls it "not a DIF standard". |
| Keys in DID documents | Multikey for P-384 (`0x1201`) and P-521 (`0x1202`) | Multikey for ML-DSA (`0x1210` to `0x1212`), ML-KEM-768 (`0x120c`), ML-KEM-1024 (`0x120d`) and ML-KEM-768 with X25519 (`0x120e`) | Registered as drafts in the [multicodec table](https://raw.githubusercontent.com/multiformats/multicodec/master/table.csv). A registry entry implements nothing by itself. NetDid's did:webvh accepts only Ed25519 update keys, and did:ethr control is secp256k1 by construction. |

- **Backend.** .NET's built-in `MLKem` and `MLDsa` need OpenSSL 3.5 on Linux, are listed for Windows 11 Insider builds only, and are unsupported on Apple platforms ([Microsoft's support table](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography), updated 8 December 2026). NetCrypto ships for macOS, so it needs a backend of its own on all five platforms ([issue 71](https://github.com/OpaqAI/crypto-dotnet/issues/71)).
- **Parameter sets.** NIST's defaults are ML-KEM-768 and ML-DSA-65, and CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87. Issues 70 to 72 target the CNSA sets. Whether general-purpose profiles also get 768 and 65 is an open decision.
- **Hybrids.** NIST lets ECDH on P-256 or P-384 remain one input of an approved hybrid with ML-KEM. X25519 has no NIST row. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) says its TLS group X25519MLKEM768 still permits FIPS-approved key derivation when the ML-KEM part is certified. It warns against assuming the same in other protocols, so this does not cover a JWE hybrid.
- **Transport.** RFC 10024 standardizes `X25519MLKEM768` for TLS 1.3. The host platform sets it, not this code. Hybrid TLS protects one connection. It does not change a stored JWE, a sealed tenant key or a signature.

## Reconciliation with the independent assessment

An independent assessment of 31 December reviewed this report against the same statement. It confirms the priorities. Every point it raised was checked against source or a primary document, and each holds.

| Point raised | What the evidence shows |
| --- | --- |
| The forged-proof defect is separate from the statement. | NetCrypto's 1.8.0 release notes describe a defect in proof verification. 1.9.0 adds a cap on verification work and BLS key checks. Neither changes the status of the pairing family. |
| There is no universal signing default. | The libraries take the algorithm from the caller's key. The wallets, the agent wallet and the personal data store fix Ed25519. |
| The interim path depends on the operation. | DIDComm v2.1 lists `EdDSA`, `ES256` and `ES256K` for signed messages. For key agreement it requires X25519, P-384 and P-256, marks P-256 deprecated in favour of P-384, and makes P-521 optional. |
| Ed448 is not exempt. | The statement exempts only P-384 and P-521. Ed448 is a prime-field curve, NIST gives it the later dates, and NetCrypto does not implement it. |
| A256CBC-HS512 takes a 64-byte key. | `AesCbcHmacCipher` splits 64 bytes into a 32-byte HMAC key and a 32-byte AES key, and emits a 32-byte tag. |
| X25519 and secp256k1 have no NIST row. | A search of NIST's whole table finds neither. Its note on other ECDSA curves is conditional on FIPS 140 guidance. |
| Legacy use is narrow. | NIST's condition reads "Only for signatures generated when the algorithm, curves, and keys were acceptable or deprecated." |
| An X25519 hybrid is not automatically outside FIPS. | RFC 10024 section 5 says all three TLS groups permit FIPS-approved key derivation. Section 6 warns against assuming the same in other protocols. |
| The statement supports no claim about how a break would unfold. | It gives no technical detail. This report quotes only what the BBS draft itself says. |
| Unlinkability is already limited. | A comment in the wallets' own code says the holder signature on the outer presentation is linkable across presentations. |
| RFC 9864 deprecates some identifiers. | It deprecates JOSE `EdDSA` and COSE −8, −7, −35 and −36 for new deployments, and registers ESP384 as −51. DataProofs accepts only the four older COSE identifiers. |
| Some software is implemented, not proposed. | The workload identity provider merged its `ES256` grant signer on 30 December. The personal data store's package SDK and reader exist. Node storage and sync do not. |
| More paths rely on NetCrypto than the eleven systems. | The workload identity provider, the deployment repository, a portal branch and an August platform snapshot are covered in the tables above. |
| Local heads should be compared with remotes. | For eleven of fifteen repositories the commit reviewed equals the remote default branch. The clinical, tax, deploy and portal checkouts differ. |

Three of the assessment's statements were not checked here: its count of 108 verified source references, its count of seven lock files in the workload identity provider, and its note on DataProofs' testing against NetCrypto 1.9.1.

The two documents differ in one label. This report says "Do not use" where the assessment says "Stop new use now. Remove as sole evidence of trust". The actions are the same. The time windows in the bottom line are the assessment's.

The assessment is [pqc-impact-validation-20261231.md](pqc-impact-validation-20261231.md), in this folder.

## Sources and limits

The statement was read from the CISA and NIST copies, which match. The NSA page refuses automated requests.

- **Statement and schedule.** [CISA copy](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography) and [NIST copy](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) of the 30 December statement. The [2 December joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). NIST's [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) and their [data table](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv), both updated 30 December.
- **W3C and DIF.** [EdDSA](https://www.w3.org/TR/vc-di-eddsa/), [ECDSA](https://www.w3.org/TR/vc-di-ecdsa/), [BBS](https://www.w3.org/TR/vc-di-bbs/) and [Quantum-Resistant](https://www.w3.org/TR/vc-di-quantum-resistant/) cryptosuites. DIDComm Messaging [signing](https://raw.githubusercontent.com/decentralized-identity/didcomm-messaging/main/docs/spec-files/signature.md) and [encryption](https://raw.githubusercontent.com/decentralized-identity/didcomm-messaging/main/docs/spec-files/encryption.md) source files.
- **IETF and IRTF.** [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/), [RFC 9901](https://datatracker.ietf.org/doc/rfc9901/), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [JOSE HPKE PQ and PQ/T](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/), [SLH-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/), [the BBS signature scheme, draft 16](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-16).
- **Registries and platforms.** The [multicodec table](https://raw.githubusercontent.com/multiformats/multicodec/master/table.csv) and Microsoft's [.NET cross-platform cryptography table](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography).
- **Earlier work.** The [audit of 3 December](audit-report-20261203-cnsa-pqc.md) against the NSA advisory of 1 December.

Limits on what this report can claim:

- **Code was read from local checkouts on 30 December 2026.** For NetCrypto, the five libraries, both wallet libraries, the wallet platform, the personal data store and the workload identity provider, the commit reviewed equals the remote default branch. The clinical, tax, deploy and portal checkouts are on other branches or behind their remote.
- **A source path shows capability, not use.** No deployed manifest, provider setting, negotiated connection or message count was measured. Production reliance on any algorithm, BBS included, is unknown.
- **Nothing was built or run.** The inventory comes from source and package metadata.
- **Three verdicts are a reading, not a quotation.** The statement and NIST's schedule name neither X25519, secp256k1 nor BLS12-381. X25519 and secp256k1 fall under the statement's wording on prime-field curves, and BLS12-381 under its wording on pairings.
- **The statement gives no technical detail.** Nobody has published how much strength any curve lost. The verdicts follow the government's ranking, not an independent estimate.
- **DIDComm v2.1 was read from the main branch of its source repository.** The published page refused automated requests, and the text may differ from the tagged release.
- **NIST's schedule was read through its downloadable table.** The last sixth of the web page and most of the JSON file were not read.
- **Transport, VPN and gateway settings were not assessed.** Each host platform sets its own TLS key exchange.
