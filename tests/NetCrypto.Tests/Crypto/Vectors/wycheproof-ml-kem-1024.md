# Wycheproof ML-KEM-1024 (FIPS 203)

`wycheproof-ml-kem-1024.json` is a whole, unchanged copy of
[`testvectors_v1/mlkem_1024_test.json`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_test.json)
from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`. Only the file name is different. NetCrypto added it on
2027-01-01.

SHA-256: `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a`

It has 202 cases, and every one starts from the 64-byte seed, the only private key NetCrypto takes:

| Cases | Covers |
|---|---|
| 162 valid | key generation from the seed, then the shared secret for a ciphertext. In 31 of them the ciphertext does not match the key, and the published secret is the implicit-rejection one. |
| 20 invalid | a seed that is not 64 bytes |
| 20 invalid | a ciphertext that is not 1568 bytes |

`WycheproofMlKem1024Tests` checks the SHA-256 and the counts, and runs every case through the public
provider and through the reference key store.

Wycheproof's separate encapsulation file (`mlkem_1024_encaps_test.json`) is not copied. Its refused keys
have coefficients that are too large, which `MlKem1024Tests` tries at every position and NIST's key check
(`nist-acvp-ml-kem-1024-keycheck-fips203.json`) covers with published keys.

## License

The Wycheproof vectors are under the Apache License, Version 2.0, the same license as this repository. Its
text is in [`LICENSE`](../../../../LICENSE).
