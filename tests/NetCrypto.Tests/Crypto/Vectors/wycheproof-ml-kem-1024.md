# Wycheproof ML-KEM-1024 (FIPS 203)

`wycheproof-ml-kem-1024.json` is a whole, unchanged copy of
[`testvectors_v1/mlkem_1024_test.json`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_1024_test.json)
from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`. Only the file name is different. NetCrypto added it on
2027-01-01.

SHA-256: `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a`

It has 202 cases, and every one gives the private key as a seed, the only form NetCrypto takes:

| Cases | Covers | Runs through |
|---|---|---|
| 162 valid | key generation from the seed, then the shared secret for a ciphertext. In 31 of them the ciphertext does not match the key, and the published secret is the implicit-rejection one. | key generator, provider, key store |
| 20 invalid | a ciphertext that is not 1568 bytes | provider, key store |
| 20 invalid | a seed that is not 64 bytes | key generator, provider |

`WycheproofMlKem1024Tests` checks the SHA-256 and the counts. All 202 cases reach the public provider, and 182
reach the reference key store. The 20 with a seed of the wrong length do not: the key generator refuses the
seed, so there is no key to store.

Wycheproof's separate encapsulation file (`mlkem_1024_encaps_test.json`) is not copied. Its refused keys
have coefficients that are too large, which `MlKem1024Tests` tries at every position and NIST's key check
(`nist-acvp-ml-kem-1024-keycheck-fips203.json`) covers with published keys.

## License

The Wycheproof vectors are under the Apache License, Version 2.0, the same license as this repository. Its
text is in [`LICENSE`](../../../../LICENSE).
