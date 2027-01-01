"""Exercise the action-pinning check on small workflow trees."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GUARD = Path(__file__).with_name("check-pinned-actions.py").resolve()
BUILD = Path(__file__).with_name("workflows") / "build.yml"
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

    def test_local_references_must_name_a_file_this_check_reads(self):
        pinned = f"runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@{SHA}\n"
        for prefix in ("./", "$/"):
            files = {
                ".github/workflows/build.yml": workflow(f"      - uses: {prefix}.github/actions/setup"),
                ".github/actions/setup/action.yml": pinned,
            }
            with self.subTest(prefix=prefix):
                self.assert_accepted(files)
                self.assert_refused({**files, ".github/actions/setup/action.yml": pinned.replace(SHA, "v4")},
                                    ".github/actions/setup/action.yml:4:")
        reusable = {
            ".github/workflows/build.yml": "jobs:\n  call:\n    uses: ./.github/workflows/test.yml\n",
            ".github/workflows/test.yml": workflow(f"      - uses: actions/checkout@{SHA}"),
        }
        self.assert_accepted(reusable)

    def test_local_references_outside_github_are_refused(self):
        action = "runs:\n  using: composite\n  steps: []\n"
        for reference in ("./tools/setup", "$/tools/setup", "./.github/actions/missing", "./",
                          "./.github/../tools/setup", "../other/action"):
            with self.subTest(reference=reference):
                self.assert_refused({
                    ".github/workflows/build.yml": workflow(f"      - uses: {reference}"),
                    "tools/setup/action.yml": action,
                }, repr(reference))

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

    def test_build_workflow_runs_the_check(self):
        self.assertRegex(BUILD.read_text(encoding="utf-8"),
                         r"(?m)^        run: python3 \.github/check-pinned-actions\.py$")


if __name__ == "__main__":
    unittest.main()
