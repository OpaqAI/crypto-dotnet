"""Cut NIST's ML-KEM and ML-DSA vector files down to the groups NetCrypto tests.

Usage: python3 -I reduce-nist-acvp-post-quantum.py <folder with the six downloads> <output folder>

nist-acvp-ml-kem-1024-ml-dsa-87.md lists the downloads. A file whose SHA-256 is not the one below is
refused. Kept groups are copied whole: no case and no field is dropped, changed or reordered.
"""
import hashlib
import json
from pathlib import Path
import sys

# download name: (its SHA-256, output name, the tgId of each group to keep)
FILES = {
    "ML-KEM-keyGen-FIPS203.json": (
        "27e86a4f2b88f2220e2e67b4237404caca2749de09b7d01e5e7da8efeff85791",
        "nist-acvp-ml-kem-1024-keygen-fips203.json", [3]),
    "ML-KEM-encapDecap-FIPS203.json": (
        "e2171eb30ade86e95aa1735e8e00fa3467d2a2229914ebfd9ef91c1a605673c4",
        "nist-acvp-ml-kem-1024-encapdecap-fips203.json", [3, 6]),
    "ML-KEM-encapDecap-FIPS203-v1.1.0.44.json": (
        "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
        "nist-acvp-ml-kem-1024-keycheck-fips203.json", [11, 12]),
    "ML-DSA-keyGen-FIPS204.json": (
        "a815e7f1266cc54525240ced5aec2f005545c1d86b200a981cb24d21ed326402",
        "nist-acvp-ml-dsa-87-keygen-fips204.json", [3]),
    "ML-DSA-sigGen-FIPS204.json": (
        "1d8780668ab357feed8eb58c324b6f6a842ae95a1e6c514dda3393e83369ee97",
        "nist-acvp-ml-dsa-87-siggen-fips204.json", [11, 23]),
    "ML-DSA-sigVer-FIPS204.json": (
        "1be0f21a6a3dbea6dc442a5b1b0340eb5912ee2bfa3bd9a86cf04c1c7a17aecf",
        "nist-acvp-ml-dsa-87-sigver-fips204.json", [5]),
}


def main(source, target):
    for name, (expected, output, groups) in FILES.items():
        raw = Path(source, name).read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            sys.exit(f"{name}: SHA-256 is {actual}, expected {expected}")

        document = json.loads(raw)
        document["testGroups"] = [group for group in document["testGroups"] if group["tgId"] in groups]
        if [group["tgId"] for group in document["testGroups"]] != groups:
            sys.exit(f"{name}: expected groups {groups}")

        reduced = (json.dumps(document, indent=2) + "\n").encode("ascii")
        Path(target, output).write_bytes(reduced)
        print(hashlib.sha256(reduced).hexdigest(), output, len(reduced))


if __name__ == "__main__":
    main(*sys.argv[1:])
