"""Pin the release workflow's admission, hand-off and publishing wiring."""
from pathlib import Path
import base64
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).with_name("workflows") / "release.yml"
BUILD = WORKFLOW.with_name("build.yml")


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        jobs = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        cls.jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", jobs))

    def test_admission_checks_out_history_and_runs_before_pack(self):
        metadata = self.jobs["release-metadata"]
        self.assertRegex(
            metadata,
            r"(?m)^      - uses: actions/checkout@[0-9a-f]{40} # v\d+\.\d+\.\d+\n"
            r"        with:\n          fetch-depth: 0$",
        )
        self.assertRegex(metadata, r"(?m)^        run: python3 \.github/check-release-commit\.py$")
        self.assertRegex(metadata, r'(?m)^        run: python3 \.github/check-release\.py "\$GITHUB_REF_NAME"$')
        self.assertRegex(self.jobs["pack"], r"(?m)^    needs: release-metadata$")

    def test_publish_uses_protected_environment_after_every_job(self):
        self.assertRegex(self.jobs["publish"], r"(?m)^    environment: nuget-release$")
        self.assertRegex(self.jobs["publish"], r"(?m)^    needs: \[pack, smoke, attest\]$")

    def test_publish_runs_two_actions_and_needs_no_checkout(self):
        steps = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["publish"]["steps"]
        self.assertEqual([step["uses"].split("@")[0] for step in steps if "uses" in step],
                         ["actions/download-artifact", "NuGet/login"])
        # Without a checkout, gh finds the repository only through GH_REPO. Losing it would fail
        # the release step after the package is already on NuGet.
        release = next(step for step in steps if "gh release create" in step.get("run", ""))
        self.assertEqual(release["env"].get("GH_REPO"), "${{ github.repository }}")

    def test_nuget_login_and_push_precede_github_release(self):
        publish = self.jobs["publish"]
        login = publish.index("        uses: NuGet/login@")
        push = publish.index("          dotnet nuget push ")
        release = publish.index("          gh release create ")
        self.assertLess(login, push)
        self.assertLess(push, release)
        self.assertIn("--verify-tag", publish[release:])


class HandOffTests(unittest.TestCase):
    """Run the workflow's own shell on small files, to follow them from `pack` to a consumer."""
    NUPKG, SNUPKG, SUMS = "NetCrypto.3.0.0.nupkg", "NetCrypto.3.0.0.snupkg", "SHA512SUMS.txt"
    CONTENT_HASH = base64.b64encode(hashlib.sha512(b"package").digest()).decode()
    CHECKED = {"smoke": "localfeed", "publish": "artifacts"}   # job: download folder

    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        cls.jobs = cls.workflow["jobs"]
        cls.build_jobs = yaml.safe_load(BUILD.read_text(encoding="utf-8"))["jobs"]

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()   # macOS has a link in the path
        self.stubs = self.root / "stubs"
        self.stubs.mkdir()
        packed = self.root / "artifacts"
        packed.mkdir()
        (packed / self.NUPKG).write_bytes(b"package")
        (packed / self.SNUPKG).write_bytes(b"symbols")
        self.run_step("pack", "Write SHA512SUMS.txt", VERSION="3.0.0").check_returncode()
        output = (self.root / "output").read_text()
        self.digests = re.fullmatch(r"sha512<<EOF\n(.*)\nEOF\n", output, re.S)[1]

    def step(self, job, name):
        steps = {**self.jobs, **self.build_jobs}[job]["steps"]
        return next(step for step in steps if step.get("name", "").startswith(name))

    def run_step(self, job, name, **env):
        step = self.step(job, name)
        # What GitHub runs for `shell: bash`, and when no shell is named.
        shell = ["bash", "--noprofile", "--norc", "-eo", "pipefail"] if "shell" in step else ["bash", "-e"]
        return self.run_shell(shell, re.sub(r"\$\{\{.*?\}\}", "EXPRESSION", step["run"]),
                              step.get("working-directory", "."), **{**step.get("env", {}), **env})

    def run_shell(self, shell, script, folder=".", **env):
        env = {**os.environ, "GITHUB_OUTPUT": str(self.root / "output"), "GITHUB_REF_NAME": "v3.0.0",
               "RUNNER_TEMP": str(self.root), "HOME": str(self.root), "TMPDIR": str(self.root),
               "PATH": f"{self.stubs}{os.pathsep}{os.environ['PATH']}", **env}
        return subprocess.run([*shell, "-c", script], cwd=self.root / folder, env=env, capture_output=True, text=True)

    def stub(self, command, script):
        path = self.stubs / command
        path.write_text(f"#!/bin/bash\n{script}\n")
        path.chmod(0o755)

    def line(self, name):
        content = (self.root / "artifacts" / name).read_bytes()
        return f"{hashlib.sha512(content).hexdigest()} *{name}"

    def test_manifest_has_the_digests_and_the_content_hash(self):
        self.assertEqual((self.root / "artifacts" / self.SUMS).read_text().splitlines(), [
            self.line(self.NUPKG), self.line(self.SNUPKG),
            f"# NuGet contentHash of NetCrypto 3.0.0: {self.CONTENT_HASH}"])

    def test_job_output_has_every_file_and_is_what_later_jobs_read(self):
        names = [self.NUPKG, self.SNUPKG, self.SUMS]
        self.assertEqual(self.digests.splitlines(), [self.line(name) for name in names])
        pack = self.jobs["pack"]
        self.assertEqual(pack["outputs"], {"sha512": "${{ steps.digests.outputs.sha512 }}"})
        self.assertEqual(self.step("pack", "Write SHA512SUMS.txt")["id"], "digests")
        upload = pack["steps"][-1]
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual(upload["with"]["path"].replace("${{ env.VERSION }}", "3.0.0").split(),
                         [f"artifacts/{name}" for name in names])

    def test_package_contents_are_checked_before_the_digests_are_taken(self):
        names = [step.get("name") for step in self.jobs["pack"]["steps"]]
        check = names.index("Check the package contents")
        self.assertEqual(names[check - 1], "Pack")
        self.assertTrue(names[check + 1].startswith("Write SHA512SUMS.txt"))
        self.assertEqual(self.step("pack", "Check the package contents")["run"],
                         'python3 .github/check-package.py artifacts "${VERSION}"')

    def test_every_pull_request_checks_the_package_contents(self):
        step = self.step("build-test", "Package contents check")
        self.assertEqual(set(step), {"name", "if", "shell", "run"})
        self.assertEqual(step["if"], "runner.os == 'Linux'")
        legs = self.build_jobs["build-test"]["strategy"]["matrix"]["include"]
        self.assertIn("ubuntu-latest", [leg["os"] for leg in legs])
        self.assertEqual(step["run"].splitlines()[-1], "python3 .github/check-package.py artifacts 0.0.0")

    def check_files(self, job, expected=None):
        return self.run_step(job, "Check the files", EXPECTED=self.digests if expected is None else expected)

    def test_later_jobs_accept_only_the_files_pack_handed_on(self):
        def add(name, content=b""):
            def change(folder):
                (folder / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).write_bytes(content)
            return change

        def rename(name, new):
            return lambda folder: (folder / name).rename(folder / new)

        changes = {
            "changed package": add(self.NUPKG, b"other"),
            "changed symbols": add(self.SNUPKG, b"other"),
            "changed manifest": add(self.SUMS, b"other"),
            "missing package": lambda folder: (folder / self.NUPKG).unlink(),
            "missing symbols": lambda folder: (folder / self.SNUPKG).unlink(),
            "missing manifest": lambda folder: (folder / self.SUMS).unlink(),
            "nothing": lambda folder: [path.unlink() for path in folder.iterdir()],
            "extra package": add("NetCrypto.Extra.3.0.0.nupkg"),
            "extra file that sorts first": add("!.nupkg"),
            "extra hidden file": add(".extra"),
            "extra file in a folder": add(f"netcrypto/3.0.0/{self.NUPKG}"),
            "extra empty folder": lambda folder: (folder / "extra").mkdir(),
            "extra name with a line break": add("a\nb"),
            "renamed": rename(self.NUPKG, "NetCrypto.3.0.1.nupkg"),
            "renamed by case": rename(self.NUPKG, "netcrypto.3.0.0.nupkg"),
            "swapped names": lambda folder: [add(self.NUPKG, b"symbols")(folder), add(self.SNUPKG, b"package")(folder)],
        }
        for job, folder in self.CHECKED.items():
            for name, change in {"unchanged": None, **changes}.items():
                with self.subTest(job=job, change=name), tempfile.TemporaryDirectory(dir=self.root) as parent:
                    received = Path(parent, folder)
                    received.mkdir()
                    for path in (self.root / "artifacts").iterdir():
                        (received / path.name).write_bytes(path.read_bytes())
                    if change:
                        change(received)
                    root, self.root = self.root, Path(parent)
                    try:
                        result = self.check_files(job)
                    finally:
                        self.root = root
                    self.assertEqual(result.returncode == 0, change is None, result.stdout + result.stderr)

    def test_missing_digests_are_a_failure(self):
        (self.root / "localfeed").mkdir()
        for job in self.CHECKED:
            self.assertNotEqual(self.check_files(job, expected="").returncode, 0)

    def test_files_are_checked_right_after_the_download(self):
        checks = []
        for job, folder in self.CHECKED.items():
            steps = self.jobs[job]["steps"]
            download = next(i for i, step in enumerate(steps) if "download-artifact@" in step.get("uses", ""))
            self.assertEqual(steps[download]["with"], {"name": "package", "path": folder})
            checks.append(dict(steps[download + 1]))
            self.assertEqual(checks[-1].pop("working-directory"), folder)
        self.assertEqual(checks[0], checks[1])
        self.assertEqual(set(checks[0]), {"name", "shell", "env", "run"})   # no `if` or `continue-on-error`
        self.assertEqual(checks[0]["env"]["EXPECTED"], "${{ needs.pack.outputs.sha512 }}")
        self.assertEqual(self.jobs["smoke"]["needs"], "pack")
        self.assertEqual(self.jobs["smoke"]["strategy"]["matrix"],
                         {"os": ["ubuntu-latest", "macos-latest", "windows-latest"]})

    def test_publish_runs_nothing_else_between_the_check_and_the_release(self):
        names = [step.get("name", "").split(" (")[0] for step in self.jobs["publish"]["steps"]]
        self.assertEqual(names, ["", "Check the files against the digests from pack", "NuGet login",
                                 "Push to NuGet", "Create GitHub release with checksums"])

    def test_attestation_covers_the_pack_output_and_holds_no_publishing_rights(self):
        attest = self.jobs["attest"]
        self.assertEqual(set(attest), {"name", "needs", "runs-on", "permissions", "steps"})   # no environment
        self.assertEqual(attest["needs"], ["pack", "smoke"])
        self.assertEqual(attest["permissions"], {"id-token": "write", "attestations": "write"})
        [step] = attest["steps"]
        self.assertEqual(set(step), {"uses", "with"})
        self.assertTrue(step["uses"].startswith("actions/attest@"))
        self.assertEqual(step["with"], {"subject-checksums": "${{ needs.pack.outputs.sha512 }}"})

    def test_no_job_runs_after_a_failure_and_rights_stay_where_they_are(self):
        # YAML 1.1 reads the key `on` as true.
        self.assertEqual(self.workflow[True], {"push": {"tags": ["v*"]}})
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        rights = {}
        for name, job in self.jobs.items():
            for part in [job, *job["steps"]]:
                self.assertFalse({"if", "continue-on-error"} & set(part), name)
            writes = sorted(right for right, level in job.get("permissions", {}).items() if level == "write")
            if writes or "environment" in job:
                rights[name] = (job.get("environment"), writes)
        self.assertEqual(rights, {"attest": (None, ["attestations", "id-token"]),
                                  "publish": ("nuget-release", ["contents", "id-token"])})

    def test_publish_sends_the_checked_files_by_name(self):
        for name in ("NetCrypto.9.9.9.nupkg", "Other.3.0.0.nupkg", "NetCrypto.9.9.9.snupkg"):
            (self.root / "artifacts" / name).write_bytes(b"extra")
        for command in ("dotnet", "gh"):
            self.stub(command, f'printf "%s\\n" "$@" >> "$RUNNER_TEMP/{command}.log"')
        self.run_step("publish", "Push to NuGet").check_returncode()
        self.run_step("publish", "Create GitHub release").check_returncode()
        for command, names in {"dotnet": [self.NUPKG, self.SNUPKG], "gh": [self.SUMS, self.NUPKG, self.SNUPKG]}.items():
            sent = [arg for arg in (self.root / f"{command}.log").read_text().splitlines() if "artifacts" in arg]
            self.assertEqual(sent, [f"artifacts/{name}" for name in names])

    def test_release_follows_only_if_nuget_has_this_package(self):
        # `dotnet` as it behaves with a real feed: a duplicate is a failure without --skip-duplicate, and
        # the symbols go up with a package only if that push works. $PUBLISHED is what nuget.org has.
        self.stub("dotnet", """
            echo "$*" | sed 's/ --output .*//' >> "$RUNNER_TEMP/commands.log"
            result() { case "$1 $2" in works*|"duplicate --skip-duplicate") ;; *) exit 1 ;; esac; }
            case "$1 $2 $3" in
            "nuget push "*.nupkg) result "$PACKAGE" "${*: -1}" ;;
            "nuget push "*.snupkg) result "$SYMBOLS" "${*: -1}" ;;
            "package download "*) folder=${*: -1}
                rmdir "$folder" || exit 1   # it has to be there, and empty
                mkdir -p "$folder/netcrypto/3.0.0"
                echo "$PUBLISHED" > "$folder/netcrypto/3.0.0/.nupkg.metadata"
                echo "a message"
                exit "$DOWNLOAD" ;;
            esac""")
        self.stub("gh", 'echo "gh $1 $2" >> "$RUNNER_TEMP/commands.log"')
        nuget = "--source https://api.nuget.org/v3/index.json"
        package = f"nuget push artifacts/{self.NUPKG} {nuget} --api-key EXPRESSION --no-symbols"
        symbols = f"nuget push artifacts/{self.SNUPKG} {nuget} --api-key EXPRESSION --skip-duplicate"
        # Without --prerelease, `dotnet` does not find an exact version such as 3.0.0-rc.1.
        download = f"package download NetCrypto@3.0.0 --prerelease {nuget}"
        release = "gh release create"
        same = f'{{"contentHash": "{self.CONTENT_HASH}"}}'
        other = f'{{"contentHash": "{base64.b64encode(hashlib.sha512(b"other").digest()).decode()}"}}'
        wait, give_up = "choose Re-run failed jobs", "release a new version"
        for name, package_push, symbol_push, published, downloads, commands, message in [
                ("first run", "works", "works", "", "1", [package, symbols, release], None),
                ("the release failed before", "duplicate", "duplicate", same, "0",
                 [package, download, symbols, release], None),
                ("the symbols failed before", "duplicate", "works", same, "0",
                 [package, download, symbols, release], None),
                ("nuget.org took it, but the client saw an error", "fails", "works", same, "0",
                 [package, download, symbols, release], None),
                ("the symbols fail", "works", "fails", "", "1", [package, symbols], ""),
                ("the symbols fail again", "duplicate", "fails", same, "0", [package, download, symbols], ""),
                ("another package is there", "duplicate", "works", other, "0", [package, download], give_up),
                ("another package is there, and the push fails", "fails", "works", other, "0",
                 [package, download], give_up),
                ("a duplicate that cannot be read yet", "duplicate", "works", "", "1", [package, download], wait),
                ("the push fails and nothing is there", "fails", "works", "", "1", [package, download], wait),
                ("the download fails part way", "duplicate", "works", same, "1", [package, download], wait),
                ("no hash was recorded", "duplicate", "works", "{}", "0", [package, download], wait),
                ("an empty hash was recorded", "duplicate", "works", '{"contentHash": ""}', "0",
                 [package, download], give_up)]:
            with self.subTest(name):
                result = self.run_step("publish", "Push to NuGet", PACKAGE=package_push, SYMBOLS=symbol_push,
                                       PUBLISHED=published, DOWNLOAD=downloads)
                if result.returncode == 0:   # as GitHub does, see the test for `if` above
                    self.run_step("publish", "Create GitHub release").check_returncode()
                log = self.root / "commands.log"
                self.assertEqual(log.read_text().splitlines(), commands, result.stdout + result.stderr)
                log.unlink()
                self.assertEqual(result.returncode == 0, message is None)
                errors = re.findall(r"(?m)^::error::.*", result.stdout)
                self.assertEqual(len(errors), 1 if message else 0)
                self.assertIn(message or "", "".join(errors))

    def test_smoke_compares_the_hash_nuget_recorded(self):
        (self.root / "artifacts").rename(self.root / "localfeed")
        (self.root / ".github/smoke").mkdir(parents=True)
        (self.root / ".github/smoke/Program.cs").touch()
        self.stub("dotnet", """echo "$*" >> "$RUNNER_TEMP/dotnet.log"
            [ "$1" != add ] || { mkdir -p "$NUGET_PACKAGES/netcrypto/3.0.0"
            printf '{\\n  "version": 2,\\n  "contentHash": "%s",\\n  "source": "x"\\n}' "$RECORDED" \\
              > "$NUGET_PACKAGES/netcrypto/3.0.0/.nupkg.metadata"; }""")
        other = base64.b64encode(hashlib.sha512(b"other").digest()).decode()
        for recorded, passes in {self.CONTENT_HASH: True, other: False, "": False}.items():
            with self.subTest(recorded=recorded):
                result = self.run_step("smoke", "Build + run smoke app", RECORDED=recorded)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                self.assertEqual((self.root / "dotnet.log").read_text().splitlines()[-2:],
                                 ["add package NetCrypto --version 3.0.0", "run --configuration Release"])
                shutil.rmtree(self.root / "smoke")

    def test_readme_steps_match_only_the_attested_package(self):
        readme = (WORKFLOW.parents[2] / "README.md").read_text(encoding="utf-8")
        section = re.search(r"(?ms)^## Verifying a release\n(.*?)^## ", readme)[1]
        # Hash the downloaded file, and print nothing else. A package can choose text that `dotnet nuget
        # verify` prints, and files in the packages folder. build.yml runs the program for real, which
        # covers the two version numbers.
        [program] = re.findall(r"```csharp\n(.*?)```", section, re.S)
        self.assertEqual(re.sub(r"@\d+\.\d+\.\d+\n", "@VERSION\n", program),
                         "#:package NuGet.Packaging@VERSION\n"
                         "#:package System.Security.Cryptography.Pkcs@VERSION\n"
                         "using var package = new NuGet.Packaging.PackageArchiveReader(args[0]);\n"
                         "Console.Write(package.GetContentHash(CancellationToken.None));\n")
        [script] = re.findall(r"```bash\n(.*?)```", section, re.S)
        for command, does in {
                "curl": "",
                "dotnet": '[ -z "$COMPUTED" ] || printf "warning: a build message\\n%s" "$COMPUTED"',
                # Like gh, this refuses to replace a file unless it is told to.
                "gh": """case "$1 ${*: -1}" in
                    "release --clobber") cp artifacts/SHA512SUMS.txt . ;;
                    attestation*) cmp -s artifacts/SHA512SUMS.txt SHA512SUMS.txt && exit "$ATTESTED" ;;
                    esac"""}.items():
            self.stub(command, f'echo "{command} $*" >> "$RUNNER_TEMP/commands.log"\n{does}')
        other = base64.b64encode(hashlib.sha512(b"other").digest()).decode()
        for computed, attested, matches in [(self.CONTENT_HASH, "0", True), (self.CONTENT_HASH, "1", False),
                                            (other, "0", False), ("", "0", False)]:
            with self.subTest(computed=computed, attested=attested):
                (self.root / "SHA512SUMS.txt").write_text("from an older release")
                result = self.run_shell(["bash"], script, COMPUTED=computed, ATTESTED=attested)
                self.assertEqual(result.stdout.splitlines(),
                                 [f"# NuGet contentHash of NetCrypto 3.0.0: {computed}"] if matches else [])
                self.assertEqual(result.returncode == 0, matches)
                log = self.root / "commands.log"
                self.assertEqual(log.read_text().splitlines(), [
                    "curl -fsSO https://api.nuget.org/v3-flatcontainer/netcrypto/3.0.0/netcrypto.3.0.0.nupkg",
                    "gh release download v3.0.0 --repo OpaqAI/crypto-dotnet --pattern SHA512SUMS.txt --clobber",
                    "dotnet run content-hash.cs netcrypto.3.0.0.nupkg",
                    "gh attestation verify SHA512SUMS.txt --repo OpaqAI/crypto-dotnet --digest-alg sha512 "
                    "--cert-identity https://github.com/OpaqAI/crypto-dotnet/.github/workflows/"
                    f"{WORKFLOW.name}@refs/tags/v3.0.0"])
                log.unlink()

    def test_every_pull_request_runs_the_readme_program(self):
        names = [step.get("name") for step in self.build_jobs["build-test"]["steps"]]
        self.assertEqual(names[names.index("Package contents check") + 1], "README content hash check")
        step = self.step("build-test", "README content hash check")
        self.assertEqual(set(step), {"name", "if", "shell", "env", "run"})
        self.assertEqual(step["if"], "runner.os == 'Linux'")
        self.assertEqual(step["env"], {"TreatWarningsAsErrors": "true"})

        readme = (WORKFLOW.parents[2] / "README.md").read_text(encoding="utf-8")
        (self.root / "README.md").write_text(readme, encoding="utf-8")
        (self.root / "artifacts/NetCrypto.0.0.0.nupkg").write_bytes(b"package")
        self.stub("dotnet", """ls -A > "$RUNNER_TEMP/files.log"; cp content-hash.cs "$RUNNER_TEMP/program.log"
            [ "$*" = "run content-hash.cs $RUNNER_TEMP/artifacts/NetCrypto.0.0.0.nupkg" ] || exit 1
            printf 'a build message\\n%s' "$COMPUTED"; exit "$STATUS" """)
        other = base64.b64encode(hashlib.sha512(b"other").digest()).decode()
        for computed, status, passes in [(self.CONTENT_HASH, "0", True), (self.CONTENT_HASH, "1", False),
                                         (other, "0", False), ("", "0", False)]:
            with self.subTest(computed=computed, status=status):
                result = self.run_step("build-test", "README content hash check", COMPUTED=computed, STATUS=status)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)
                self.assertEqual((self.root / "files.log").read_text(), "content-hash.cs\n")
                program = (self.root / "program.log").read_text(encoding="utf-8")
                self.assertTrue(program.startswith("#:package NuGet.Packaging@"))
                self.assertIn(f"```csharp\n{program}```\n", readme)


if __name__ == "__main__":
    unittest.main()
