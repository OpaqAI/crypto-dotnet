"""Exercise the action-pinning check on small workflow trees."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


GUARD = Path(__file__).with_name("check-pinned-actions.py").resolve()
BUILD = Path(__file__).with_name("workflows") / "build.yml"
README = Path(__file__).parents[1] / "README.md"
SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
DIGEST = "sha256:" + "0123456789abcdef" * 4


def workflow(step):
    return f"on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{step}\n"


class PinnedActionsTests(unittest.TestCase):
    def check(self, files):
        with tempfile.TemporaryDirectory() as temp:
            for name, content in files.items():
                path = Path(temp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content.encode("utf-8"))
            return subprocess.run([sys.executable, GUARD], cwd=temp, capture_output=True, text=True)

    def assert_accepted(self, files):
        result = self.check(files)
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_refused(self, files, message):
        result = self.check(files)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_pinned_references_are_accepted(self):
        cases = [
            ("version comment", f"      - uses: actions/checkout@{SHA} # v7.0.1"),
            ("no comment", f"      - uses: actions/checkout@{SHA}"),
            ("single quotes", f"      - uses: 'actions/checkout@{SHA}'"),
            ("double quotes", f'      - uses: "actions/checkout@{SHA}" # v7.0.1'),
            ("odd spacing", f"      -   uses  :    actions/checkout@{SHA}   # v7.0.1"),
            ("subdirectory", f"      - uses: github/codeql-action/init@{SHA}"),
            ("image digest", f"      - uses: docker://ghcr.io/example/tool@{DIGEST}"),
            ("image tag and digest", f"      - uses: docker://alpine:3.22@{DIGEST}"),
            ("commented-out step", f"      - uses: actions/checkout@{SHA}\n      # - uses: actions/cache@v4"),
            ("dotted repository", f"      - uses: example/.github/.hidden/a.b@{SHA}"),
            ("text in a script", "      - run: |\n          echo 'uses: actions/checkout@v4'"),
            ("Windows line endings", f"      - uses: actions/checkout@{SHA}\r\n        with:\r\n          path: x"),
        ]
        for name, step in cases:
            with self.subTest(name=name):
                self.assert_accepted({".github/workflows/build.yml": workflow(step)})

    def test_unpinned_references_are_refused(self):
        cases = [
            ("major tag", "- uses: actions/checkout@v4", "actions/checkout@v4"),
            ("exact tag", "- uses: actions/checkout@v7.0.1", "actions/checkout@v7.0.1"),
            ("branch", "- uses: actions/checkout@main", "actions/checkout@main"),
            ("no ref", "- uses: actions/checkout", "actions/checkout"),
            ("SHA only in the comment", f"- uses: actions/checkout@v4 # {SHA}", "actions/checkout@v4"),
            ("short SHA", f"- uses: actions/checkout@{SHA[:12]}", f"@{SHA[:12]}"),
            ("39 digits", f"- uses: actions/checkout@{SHA[:39]}", f"@{SHA[:39]}"),
            ("41 digits", f"- uses: actions/checkout@{SHA}0", f"@{SHA}0"),
            ("not hex", f"- uses: actions/checkout@{'g' * 40}", "g" * 40),
            ("branch named after a SHA", f"- uses: actions/checkout@{SHA}-fix", f"@{SHA}-fix"),
            ("branch ending in a SHA", f"- uses: actions/checkout@refs/heads/{SHA}", "refs/heads"),
            ("trailing line break", f'- uses: "actions/checkout@{SHA}\\n"', "actions/checkout@"),
            ("single quotes", "- uses: 'actions/checkout@v4'", "actions/checkout@v4"),
            ("double quotes", '- uses: "actions/checkout@v4"', "actions/checkout@v4"),
            ("quoted key", '- "uses": actions/checkout@v4', "actions/checkout@v4"),
            ("escaped key", '- "\\x75ses": actions/checkout@v4', "actions/checkout@v4"),
            ("odd spacing", "-   uses  :    actions/checkout@v4", "actions/checkout@v4"),
            ("value on the next line", "- uses:\n          actions/checkout@v4", "actions/checkout@v4"),
            ("folded value", "- uses: >-\n          actions/checkout@v4", "actions/checkout@v4"),
            ("explicit key", "- ? uses\n        : actions/checkout@v4", "actions/checkout@v4"),
            ("flow style", "- {name: x, uses: actions/checkout@v4}", "actions/checkout@v4"),
            ("key by alias", "- name: &key uses\n        *key : actions/checkout@v4", "actions/checkout@v4"),
            ("value by alias", "- name: &ref actions/checkout@v4\n        uses: *ref", "actions/checkout@v4"),
            ("expression as the key", "- ${{ 'uses' }}: actions/checkout@v4", "actions/checkout@v4"),
            ("quoted expression as the key", "- \"${{'uses'}}\": actions/checkout@v4", "actions/checkout@v4"),
            ("folder named like a pin", f"- uses: ./tools/setup@{SHA}", "./tools/setup@"),
            ("path out of the action", f"- uses: actions/checkout/../../x/y@{SHA}", "actions/checkout/../"),
            ("path out of the owner", f"- uses: ../checkout@{SHA}", "../checkout@"),
            ("empty path segment", f"- uses: actions/checkout//x@{SHA}", "actions/checkout//x@"),
            ("expression", "- uses: actions/checkout@${{ matrix.ref }}", "matrix.ref"),
            ("not a string", "- uses: [actions/checkout@v4]", "tag:yaml.org,2002:seq"),
            ("empty", "- uses:", "not pinned"),
            ("image tag", "- uses: docker://alpine:3.22", "docker://alpine:3.22"),
            ("image without tag", "- uses: docker://alpine", "docker://alpine"),
            ("short digest", f"- uses: docker://alpine@{DIGEST[:-1]}", "docker://alpine@"),
        ]
        for name, step, message in cases:
            with self.subTest(name=name):
                self.assert_refused({".github/workflows/build.yml": workflow("      " + step)}, message)

    def test_second_of_two_references_is_found_and_located(self):
        step = f"      - uses: actions/checkout@{SHA} # v7.0.1\n      - uses: actions/cache@v4"
        self.assert_refused({".github/workflows/build.yaml": workflow(step)},
                            ".github/workflows/build.yaml:7: not pinned to a full commit SHA: 'actions/cache@v4'")

    def test_reusable_workflows(self):
        for ref, accepted in [(SHA, True), ("v1", False), ("main", False)]:
            content = f"jobs:\n  call:\n    uses: example/ci/.github/workflows/test.yml@{ref}\n"
            with self.subTest(ref=ref):
                if accepted:
                    self.assert_accepted({".github/workflows/build.yml": content})
                else:
                    self.assert_refused({".github/workflows/build.yml": content}, f"test.yml@{ref}")

    def test_references_to_this_repository(self):
        pinned = f"runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@{SHA}\n"
        files = {
            ".github/workflows/build.yml": workflow("      - uses: $/.github/actions/setup"),
            ".github/workflows/call.yml": "jobs:\n  call:\n    uses: $/.github/workflows/build.yml\n",
            ".github/actions/setup/action.yml": pinned,
        }
        self.assert_accepted(files)
        self.assert_refused({**files, ".github/actions/setup/action.yml": pinned.replace(SHA, "v4")},
                            ".github/actions/setup/action.yml:4:")

    def test_workspace_paths_and_unread_files_are_refused(self):
        action = "runs:\n  using: composite\n  steps: []\n"
        for reference in ("./.github/actions/setup", "./", "../other/action", "$/tools/setup", "$/",
                          "$/.github/actions/missing", "$/.github/actions/setup@v1",
                          "$/.github/../tools/setup"):
            with self.subTest(reference=reference):
                self.assert_refused({
                    ".github/workflows/build.yml": workflow(f"      - uses: {reference}"),
                    ".github/actions/setup/action.yml": action,
                    "tools/setup/action.yml": action,
                }, repr(reference))

    def test_other_configuration_under_github_is_not_read(self):
        self.assert_accepted({
            ".github/workflows/build.yml": workflow("      - run: make\n        env:\n          USES: x"),
            ".github/codeql/codeql-config.yml": "queries:\n  - uses: security-extended\n",
        })

    def test_unusual_file_names_are_checked(self):
        unpinned = workflow("      - uses: actions/cache@v4")
        for name in ("workflows/.yml", "workflows/.yaml", "workflows/..yml", "workflows/CI.YML",
                     "actions/setup/Action.yml", "actions/group/setup/action.yml"):
            with self.subTest(name=name):
                self.assert_refused({
                    ".github/workflows/build.yml": workflow(f"      - uses: actions/checkout@{SHA}"),
                    f".github/{name}": unpinned,
                }, f".github/{name}:6:")

    def test_unused_composite_action_is_checked(self):
        self.assert_refused({
            ".github/workflows/build.yml": workflow("      - run: make"),
            ".github/actions/setup/action.yaml": "runs:\n  steps:\n    - uses: actions/cache@v4\n",
        }, ".github/actions/setup/action.yaml:3:")

    def test_files_that_cannot_be_read_reliably_are_refused(self):
        hidden = "      # note{} |\n      - uses: actions/checkout@v4"
        cases = [
            ("invalid YAML", "jobs: [", "cannot be checked"),
            ("two documents", "on: push\n---\non: push\n", "cannot be checked"),
            *[(f"line break {char!r}", workflow(hidden.format(char)), "unusual line-break character")
              for char in ("\x85", "\u2028", "\u2029", "\r")],
        ]
        for name, content, message in cases:
            with self.subTest(name=name):
                self.assert_refused({".github/workflows/build.yml": content}, message)

    def test_no_workflows_is_a_failure(self):
        self.assert_refused({"README.md": "x"}, "No workflow files found")

    def test_every_pull_request_and_main_push_runs_the_check(self):
        build = yaml.safe_load(BUILD.read_text(encoding="utf-8"))
        # YAML 1.1 reads the key `on` as true.
        self.assertEqual(build[True], {"push": {"branches": ["main"]}, "pull_request": None})
        # No workflow-wide `env` or `defaults`, and no `if` or `continue-on-error` on the job or a step.
        self.assertEqual(set(build), {"name", True, "permissions", "jobs"})
        job = build["jobs"]["release-checks"]
        self.assertEqual(set(job), {"name", "runs-on", "steps"})
        checkout, *steps = job["steps"]
        self.assertEqual(set(checkout), {"uses"})
        self.assertRegex(checkout["uses"], "^actions/checkout@")
        for step in steps:
            self.assertEqual(set(step), {"name", "run"})
        # Every command runs in the environment that the first two lines build, and nothing installs
        # into it without a hash.
        commands = "".join(step["run"].rstrip("\n") + "\n" for step in steps)
        self.assertEqual(commands, """\
python3 -I -m venv --clear .venv-ci
.venv-ci/bin/python -I -m pip install --require-hashes --only-binary :all: -r .github/requirements.txt
.venv-ci/bin/python -I .github/check-pinned-actions.py
.venv-ci/bin/python -I -m unittest discover -s .github -p 'test_check_*.py'
""")
        self.assertIn(f"```bash\n{commands}```", README.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
