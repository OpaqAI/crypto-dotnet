"""Pin the build workflow to one leg per supported RID, each proving where it runs (PRD FR-20)."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).with_name("workflows") / "build.yml"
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

    def test_every_leg_builds_runs_the_whole_suite_and_checks_api_coverage(self):
        self.assertNotIn("continue-on-error", self.job)
        self.assertNotIn("if", self.job)
        for command in ("dotnet build NetCrypto.sln --configuration Release -warnaserror",
                        "dotnet test NetCrypto.sln --configuration Release --no-build",
                        "dotnet run --project tools/ApiCoverageCheck --configuration Release --no-build -- samples"):
            step = next((step for step in self.steps if step.get("run") == command), None)
            self.assertIsNotNone(step, command)
            self.assertEqual(sorted(step), ["name", "run", "shell"])

    def test_every_sample_runs_and_has_to_succeed(self):
        step = next(step for step in self.steps if step.get("name") == "Run all samples")
        self.assertEqual(sorted(step), ["name", "run", "shell"])
        for failing in (None, "samples/A/", "samples/B/"):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as folder:
                for sample in ("A", "B"):
                    Path(folder, "samples", sample).mkdir(parents=True)
                result = self.run_step(step, f'[ "$1 $2" = "run --project" ] && [ "$3" != "{failing}" ]', folder)
                self.assertEqual(result.returncode == 0, failing is None)
                self.assertIn(f"=== {failing or 'samples/B/'} ===", result.stdout)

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
