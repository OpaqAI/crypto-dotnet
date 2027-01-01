"""Exercise check-package.py on packages built here."""
from pathlib import Path
import contextlib
import importlib.util
import io
import tempfile
import unittest
import warnings
import zipfile

spec = importlib.util.spec_from_file_location("check_package", Path(__file__).with_name("check-package.py"))
check_package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_package)

PSMDCP = "package/services/metadata/core-properties/nuget.psmdcp"
NUPKG = ["_rels/.rels", "NetCrypto.nuspec", "README.md", "lib/net10.0/NetCrypto.dll", "lib/net10.0/NetCrypto.xml",
         "[Content_Types].xml", PSMDCP]
SNUPKG = ["_rels/.rels", "NetCrypto.nuspec", "lib/net10.0/NetCrypto.pdb", "[Content_Types].xml", PSMDCP]


class PackageTests(unittest.TestCase):
    def run_check(self, nupkg=NUPKG, snupkg=SNUPKG):
        """Return the failure message, or None when the check passes."""
        with tempfile.TemporaryDirectory() as folder:
            for extension, entries in {"nupkg": nupkg, "snupkg": snupkg}.items():
                with zipfile.ZipFile(Path(folder, f"NetCrypto.3.0.0.{extension}"), "w") as package, \
                        warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # duplicate names
                    for entry in entries:
                        # Set after construction, so that an odd name is stored as written.
                        info = zipfile.ZipInfo("x")
                        info.filename = entry
                        package.writestr(info, "")
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    check_package.main(folder, "3.0.0")
                except SystemExit as failure:
                    return str(failure.code)

    def test_expected_packages_pass_in_any_order(self):
        self.assertIsNone(self.run_check())
        self.assertIsNone(self.run_check(NUPKG[::-1], SNUPKG[::-1]))

    def test_unexpected_entries_are_refused(self):
        for entry in [
                "runtimes/linux-x64/native/libzkryptium_ffi.so", "lib/net10.0/Other.dll", "lib/net9.0/NetCrypto.dll",
                "build/NetCrypto.targets", "tools/install.ps1", ".signature.p7s", "lib/net10.0/",
                "lib/net10.0/NetCrypto.dll",                # twice
                "LIB/net10.0/NetCrypto.dll", "readme.md",   # another case
                "/README.md", "./README.md", "../README.md", "lib//net10.0/NetCrypto.dll",
                "lib\\net10.0\\NetCrypto.dll", "README.md ", "README.md\0.exe", "",
                "package/services/metadata/core-properties/0123456789abcdef0123456789abcdef.psmdcp"]:
            with self.subTest(entry=entry):
                self.assertIn(f"NetCrypto.3.0.0.nupkg: unexpected {entry!r}", self.run_check([*NUPKG, entry]))
                self.assertIn(f"NetCrypto.3.0.0.snupkg: unexpected {entry!r}", self.run_check(snupkg=[*SNUPKG, entry]))

    def test_every_missing_entry_is_refused(self):
        for extension, entries in {"nupkg": NUPKG, "snupkg": SNUPKG}.items():
            for entry in entries:
                with self.subTest(extension=extension, entry=entry):
                    rest = [other for other in entries if other != entry]
                    self.assertEqual(self.run_check(**{extension: rest}),
                                     f"NetCrypto.3.0.0.{extension}: missing {entry!r}")

    def test_replaced_entry_is_reported_both_ways(self):
        renamed = [entry.replace("NetCrypto.dll", "netcrypto.dll") for entry in NUPKG]
        self.assertEqual(self.run_check(renamed).splitlines(), [
            "NetCrypto.3.0.0.nupkg: unexpected 'lib/net10.0/netcrypto.dll'",
            "NetCrypto.3.0.0.nupkg: missing 'lib/net10.0/NetCrypto.dll'"])

    def test_missing_package_is_a_failure(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(FileNotFoundError):
            check_package.main(folder, "3.0.0")


if __name__ == "__main__":
    unittest.main()
