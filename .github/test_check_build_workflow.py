"""Pin the build workflow to one leg per supported RID, each proving where it runs (PRD FR-20)."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).with_name("workflows") / "build.yml"
ROOT = WORKFLOW.parents[2]
RIDS = ["linux-arm64", "linux-x64", "osx-arm64", "osx-x64", "win-x64"]


class BuildWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["build-test"]
        cls.steps = cls.job["steps"]
        cls.rid_step = next(step for step in cls.steps if "EXPECTED_RID" in step.get("env", {}))

    def test_there_is_one_leg_per_supported_rid(self):
        matrix = self.job["strategy"]["matrix"]
        self.assertEqual(list(matrix), ["include"])
        self.assertEqual(sorted(leg["rid"] for leg in matrix["include"]), RIDS)
        self.assertEqual(self.job["runs-on"], "${{ matrix.os }}")
        self.assertFalse(self.job["strategy"]["fail-fast"])

    def test_the_job_has_only_these_parts_and_steps(self):
        # No `if`, `needs`, `env` or `continue-on-error`. An environment variable can filter out every test.
        self.assertEqual(sorted(self.job), ["name", "runs-on", "steps", "strategy"])
        checkout, setup, *steps = self.steps
        self.assertEqual(sorted(checkout), ["uses"])   # no other ref
        self.assertRegex(checkout["uses"], "^actions/checkout@")
        self.assertEqual(sorted(setup), ["uses", "with"])
        self.assertRegex(setup["uses"], "^actions/setup-dotnet@")
        self.assertEqual([step.get("name") for step in steps], [
            "Require the RID this leg is named for", "Build (warnings as errors)", "Test", "Run all samples",
            "API coverage check", "Package contents check", "README content hash check"])
        self.assertEqual({step["shell"] for step in steps}, {"bash"})   # `shell: "true {0}"` would run nothing

    def test_the_release_build_has_every_project(self):
        solution = (ROOT / "NetCrypto.sln").read_text(encoding="utf-8-sig")
        projects = [path.relative_to(ROOT).as_posix() for path in ROOT.glob("*/*/*.csproj")]
        self.assertIn("tests/NetCrypto.Tests/NetCrypto.Tests.csproj", projects)
        listed = dict(re.findall(r'"([^"]+\.csproj)", "(\{[^}]+\})"', solution.replace("\\", "/")))
        self.assertEqual(sorted(listed), sorted(projects))
        for project, guid in listed.items():
            self.assertIn(f"{guid}.Release|Any CPU.Build.0 = Release|Any CPU", solution, project)

    def test_every_leg_builds_runs_the_whole_suite_and_checks_api_coverage(self):
        for command in ("dotnet build NetCrypto.sln --configuration Release -warnaserror",
                        "dotnet test NetCrypto.sln --configuration Release --no-build",
                        "dotnet run --project tools/ApiCoverageCheck --configuration Release --no-build -- samples"):
            step = next((step for step in self.steps if step.get("run") == command), None)
            self.assertIsNotNone(step, command)
            self.assertEqual(sorted(step), ["name", "run", "shell"])

    def test_every_sample_runs_and_has_to_succeed(self):
        step = next(step for step in self.steps if step.get("name") == "Run all samples")
        self.assertEqual(sorted(step), ["name", "run", "shell"])
        samples = sorted(f"samples/{path.parent.name}/" for path in ROOT.glob("samples/*/*.csproj"))
        for failing in (None, *samples):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as folder:
                for sample in samples:
                    Path(folder, sample).mkdir(parents=True)
                result = self.run_step(step, f'[ "$1 $2" = "run --project" ] && [ "$3" != "{failing}" ]', folder)
                self.assertEqual(result.returncode == 0, failing is None)
                ran = samples[:samples.index(failing) + 1] if failing else samples
                self.assertEqual(result.stdout.splitlines(), [f"=== {sample} ===" for sample in ran])

    def test_the_rid_is_checked_before_anything_is_built(self):
        self.assertEqual(sorted(self.rid_step), ["env", "name", "run", "shell"])
        self.assertEqual(self.rid_step["env"], {"EXPECTED_RID": "${{ matrix.rid }}"})
        build = next(i for i, step in enumerate(self.steps) if step.get("run", "").startswith("dotnet build"))
        self.assertLess(self.steps.index(self.rid_step), build)

    def test_the_rid_check_accepts_only_the_expected_rid(self):
        for actual, accepted in (("linux-arm64", True), ("linux-x64", False), ("linux-arm", False), ("", False)):
            with self.subTest(actual=actual), tempfile.TemporaryDirectory() as folder:
                info = f"printf 'Runtime Environment:\\r\\n RID:         {actual}\\r\\n'"
                result = self.run_step(self.rid_step, info, folder, EXPECTED_RID="linux-arm64")
                self.assertEqual(result.returncode == 0, accepted)

    def run_step(self, step, dotnet, folder, **env):
        """Run the step's own script in `folder`, with the shell script `dotnet` in place of dotnet."""
        path = Path(folder, "dotnet")
        path.write_text(f"#!/bin/sh\n{dotnet}\n")
        path.chmod(0o755)
        return subprocess.run(["bash", "-c", step["run"]], cwd=folder, capture_output=True, text=True,
                              env={"PATH": f"{folder}:/usr/bin:/bin", **env})


if __name__ == "__main__":
    unittest.main()
