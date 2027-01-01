"""Require the packed .nupkg and .snupkg to hold exactly the expected entries.

It compares names only, each exactly once and in exact case. It says nothing about what an entry
contains: the smoke job runs the assembly. It catches a mistake in the project, and trusts the zip
file `dotnet pack` wrote: one made by hand can show NuGet other entries than Python sees.
A file added to the package on purpose is added here too.
"""
from collections import Counter
from pathlib import Path
import sys
import zipfile


COMMON = [
    "NetCrypto.nuspec",
    "[Content_Types].xml",
    "_rels/.rels",
    # A fixed name since NuGet/NuGet.Client#7503. Older SDKs generate one, and are refused.
    "package/services/metadata/core-properties/nuget.psmdcp",
]
EXPECTED = {
    "nupkg": [*COMMON, "README.md", "lib/net10.0/NetCrypto.dll", "lib/net10.0/NetCrypto.xml"],
    "snupkg": [*COMMON, "lib/net10.0/NetCrypto.pdb"],
}


def main(folder, version):
    problems = []
    for extension, expected in EXPECTED.items():
        name = f"NetCrypto.{version}.{extension}"
        with zipfile.ZipFile(Path(folder, name)) as package:
            # `orig_filename` is the name as stored. `filename` is cut at a NUL character.
            entries = [entry.orig_filename for entry in package.infolist()]
        print(f"{name}:", *map(repr, entries), sep="\n  ")
        problems += [f"{name}: unexpected {entry!r}" for entry in (Counter(entries) - Counter(expected)).elements()]
        problems += [f"{name}: missing {entry!r}" for entry in (Counter(expected) - Counter(entries)).elements()]
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    main(*sys.argv[1:])
