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

    def test_every_leg_builds_and_runs_the_whole_suite(self):
        self.assertNotIn("continue-on-error", self.job)
        self.assertNotIn("if", self.job)
        for command in ("dotnet build NetCrypto.sln --configuration Release -warnaserror",
                        "dotnet test NetCrypto.sln --configuration Release --no-build"):
            step = next((step for step in self.steps if step.get("run") == command), None)
            self.assertIsNotNone(step, command)
            self.assertEqual(sorted(step), ["name", "run", "shell"])

    def test_the_rid_is_checked_before_anything_is_built(self):
        self.assertEqual(self.rid_step["env"], {"EXPECTED_RID": "${{ matrix.rid }}"})
        self.assertNotIn("if", self.rid_step)
        build = next(i for i, step in enumerate(self.steps) if step.get("run", "").startswith("dotnet build"))
        self.assertLess(self.steps.index(self.rid_step), build)

    def test_the_rid_check_accepts_only_the_expected_rid(self):
        for actual, accepted in (("linux-arm64", True), ("linux-x64", False), ("linux-arm", False), ("", False)):
            with self.subTest(actual=actual):
                self.assertEqual(self.run_rid_step(actual, expected="linux-arm64"), accepted)

    def run_rid_step(self, actual, expected):
        """Run the step's own script with a stand-in for dotnet that reports the RID `actual`."""
        with tempfile.TemporaryDirectory() as folder:
            dotnet = Path(folder) / "dotnet"
            dotnet.write_text(f"#!/bin/sh\nprintf 'Runtime Environment:\\r\\n RID:         {actual}\\r\\n'\n")
            dotnet.chmod(0o755)
            return subprocess.run(
                ["bash", "-c", self.rid_step["run"]], capture_output=True,
                env={"PATH": f"{folder}:/usr/bin:/bin", "EXPECTED_RID": expected},
            ).returncode == 0


if __name__ == "__main__":
    unittest.main()
