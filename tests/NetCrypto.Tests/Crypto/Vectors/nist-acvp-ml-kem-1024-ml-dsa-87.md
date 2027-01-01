# NIST ACVP ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204)

The six JSON files listed below are **reduced copies** of `internalProjection.json` files published by
the National Institute of Standards and Technology (NIST) in
[ACVP-Server](https://github.com/usnistgov/ACVP-Server). NetCrypto changed them on 2027-01-01: the test
groups for other parameter sets and for operations NetCrypto does not offer were removed, and the JSON
was written out again. The groups that remain are whole, with every case and every field as published.

## Source files

Five files come from commit `a9496ad1031556369a9d2c1f20371ff2f50783c0`, the one the ECDSA vectors in this
folder are pinned to. That commit has no key-check groups, so those come from a later one,
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (v1.1.0.44).

| Published file | Name the script expects | SHA-256 |
|---|---|---|
| [`ML-KEM-keyGen-FIPS203` at `a9496ad`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) | `ML-KEM-keyGen-FIPS203.json` | `27e86a4f2b88f2220e2e67b4237404caca2749de09b7d01e5e7da8efeff85791` |
| [`ML-KEM-encapDecap-FIPS203` at `a9496ad`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) | `ML-KEM-encapDecap-FIPS203.json` | `e2171eb30ade86e95aa1735e8e00fa3467d2a2229914ebfd9ef91c1a605673c4` |
| [`ML-KEM-encapDecap-FIPS203` at `c719d09`](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) | `ML-KEM-encapDecap-FIPS203-v1.1.0.44.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| [`ML-DSA-keyGen-FIPS204` at `a9496ad`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json) | `ML-DSA-keyGen-FIPS204.json` | `a815e7f1266cc54525240ced5aec2f005545c1d86b200a981cb24d21ed326402` |
| [`ML-DSA-sigGen-FIPS204` at `a9496ad`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json) | `ML-DSA-sigGen-FIPS204.json` | `1d8780668ab357feed8eb58c324b6f6a842ae95a1e6c514dda3393e83369ee97` |
| [`ML-DSA-sigVer-FIPS204` at `a9496ad`](https://github.com/usnistgov/ACVP-Server/blob/a9496ad1031556369a9d2c1f20371ff2f50783c0/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json) | `ML-DSA-sigVer-FIPS204.json` | `1be0f21a6a3dbea6dc442a5b1b0340eb5912ee2bfa3bd9a86cf04c1c7a17aecf` |

## Files in this folder

| File | Groups (`tgId`) | Covers | SHA-256 |
|---|---|---|---|
| `nist-acvp-ml-kem-1024-keygen-fips203.json` | 3 (25 cases) | key generation from `d` and `z` | `7475b4539b22e970c7d91ac387893be91f4c4f29aa9e4b66c8379f99be349ff1` |
| `nist-acvp-ml-kem-1024-encapdecap-fips203.json` | 3 (25), 6 (10) | encapsulation with a given `m`; decapsulation, 5 of the 10 with a changed ciphertext (implicit rejection) | `cc66ba5bd8f4beb0779cce32128dd555e0c3653599a5b0730f3bf780370a075d` |
| `nist-acvp-ml-kem-1024-keycheck-fips203.json` | 11 (10), 12 (10) | decapsulation-key check, 5 with a wrong hash; encapsulation-key check, 5 with a coefficient above the modulus | `d04bc9bff82a0003387f94522172c8c5e0918ce91e72ea9b3cd09ee625025594` |
| `nist-acvp-ml-dsa-87-keygen-fips204.json` | 3 (25) | key generation from the seed | `8006e9086b260ebc3369ada750139b49248627e3f3d5fa8ccde53569e3d2766d` |
| `nist-acvp-ml-dsa-87-siggen-fips204.json` | 11 (15), 23 (15) | signing, external interface, pure: deterministic, then hedged | `994737f061825d65bd7e25105ca3805609481c3657992df381eab451eba73201` |
| `nist-acvp-ml-dsa-87-sigver-fips204.json` | 5 (15) | verification, external interface, pure: 3 valid signatures and 12 that must fail | `fed0179e15145161e9547e63212d4efd7bda135844b24183c19a2dd1a0bec74d` |

To make them again, download the source files under the names above and run

```bash
python3 -I reduce-nist-acvp-post-quantum.py <folder with the downloads> <output folder>
```

The script refuses a download whose SHA-256 differs. `NistAcvpPostQuantumTests` checks the SHA-256 of each
reduced file, the number of cases in each group and how many must fail, and runs every case.

## Groups left out

| Groups | Reason |
|---|---|
| ML-KEM-512, ML-KEM-768, ML-DSA-44, ML-DSA-65 | NetCrypto offers only the largest parameter set of each. |
| ML-DSA-87 signing 12 and 24, verification 6 (HashML-DSA, `preHash`) | NetCrypto offers pure ML-DSA only. |
| ML-DSA-87 signing 5, 6, 17, 18, 29 and 30, verification 11 and 12 (internal interface, with and without an external µ) | NetCrypto does not take a formatted message or a precomputed µ. Groups 29 and 30 are the ones built to need many rejected signing attempts, so **that case is not covered by a published vector here**. |

The decapsulation and signing cases carry the expanded private key and no seed. NetCrypto takes only
seeds, so the tests import those keys with BouncyCastle and then call the same code production calls. The
decapsulation-key check (group 11) likewise covers BouncyCastle's import, which production does not use.

Three groups also run through the public API: both key-generation groups, and the encapsulation-key check
(group 12). The others run only below it: the public API takes no expanded private key and no random bytes from
the caller, and its context is always empty, as in only one of the 15 verification cases. No case reaches a key
store.

## License

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
