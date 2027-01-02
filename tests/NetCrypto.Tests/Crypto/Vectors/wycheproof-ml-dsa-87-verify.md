# Wycheproof ML-DSA-87 verification (FIPS 204)

`wycheproof-ml-dsa-87-verify.json` is a whole, unchanged copy of
[`testvectors_v1/mldsa_87_verify_test.json`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_87_verify_test.json)
from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`. Only the file name is different. NetCrypto added it on
2027-01-01.

SHA-256: `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`

It has 241 cases. `WycheproofMlDsa87Tests` checks the SHA-256 and the counts, and runs every case through the
public provider:

| Cases | Context | What NetCrypto's `Verify` must do |
|---|---|---|
| 69 valid | none, or empty | return `true` |
| 161 invalid | none | return `false`. Three of them have a signature of 4626 or 4628 bytes. |
| 4 invalid | none | throw `ArgumentException` naming `publicKey`, because the key is 2591 or 2593 bytes. Wycheproof, like FIPS 204, expects a refusal. NetCrypto refuses too, but with an exception, as it does for Ed25519 (PRD FR-26). |
| 2 valid | 7 and 255 bytes | return `false`, because the public API always uses an empty context. The test also gives the internal operation the context, and there the signature is valid. |
| 5 invalid | 256 bytes | return `false` |

No case reaches a key store: a store only signs, and the file has no private keys.

Wycheproof's signing files are not copied. `mldsa_87_sign_seed_test.json` lists deterministic signatures, and
NetCrypto's public API makes hedged ones, which differ each time. NIST's signing vectors
(`nist-acvp-ml-dsa-87-siggen-fips204.json`) cover both kinds one step below the public API.

## License

The Wycheproof vectors are under the Apache License, Version 2.0, the same license as this repository. Its
text is in [`LICENSE`](../../../../LICENSE).
