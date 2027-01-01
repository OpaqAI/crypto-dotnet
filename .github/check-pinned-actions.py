"""Require every `uses:` under .github to name code that cannot change without a commit here.

This reads what each `uses:` says. It cannot tell whether a SHA belongs to the repository it is
written against, or whether the version comment beside it is true: check both when a pin changes.
It does not look inside a pinned action, or at container images and scripts that a job runs itself.
"""
import re
import sys
from pathlib import Path

import yaml


REMOTE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}")
DOCKER = re.compile(r"docker://[^\s@]+@sha256:[0-9a-f]{64}")
# YAML parsers disagree on whether these end a line, so one could hide a step from this check.
ODD_LINE_BREAK = re.compile("[\x85\u2028\u2029]|\r(?!\n)")


def uses_values(node, seen):
    """Yield the value of every `uses` key, at any depth and in any YAML style."""
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode) and key.value.strip().lower() == "uses":
                yield value
            yield from uses_values(key, seen)
            yield from uses_values(value, seen)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from uses_values(item, seen)


def is_pinned(reference, files):
    if REMOTE.fullmatch(reference) or DOCKER.fullmatch(reference):
        return True
    # Both prefixes mean this repository: `./` in the workspace, `$/` at the running commit.
    if not reference.startswith(("./", "$/")):
        return False
    # A local action or workflow is pinned by this commit if it is one of the files this check
    # reads. Anything else could be code that a step put in the workspace.
    target = Path(reference[2:])
    return not files.isdisjoint({target, target / "action.yml", target / "action.yaml"})


def main():
    files = {path for path in Path(".github").rglob("*") if path.suffix.lower() in {".yml", ".yaml"}}
    if not any(path.parent == Path(".github/workflows") for path in files):
        sys.exit("No workflow files found under .github/workflows")
    problems = []
    checked = 0
    for path in sorted(files):
        try:
            text = path.read_bytes().decode("utf-8")
            if ODD_LINE_BREAK.search(text):
                raise ValueError("unusual line-break character")
            root = yaml.compose(text)
        except (ValueError, yaml.YAMLError) as error:
            problems.append(f"{path}: cannot be checked: {error}")
            continue
        for value in uses_values(root, set()):
            checked += 1
            reference = value.value if isinstance(value, yaml.ScalarNode) else None
            if reference is None or not is_pinned(reference, files):
                problems.append(f"{path}:{value.start_mark.line + 1}: not pinned to a full commit SHA: "
                                f"{reference if reference is not None else value.tag!r}")
    if problems:
        sys.exit("\n".join(problems))
    print(f"All {checked} action references in {len(files)} files are pinned.")


if __name__ == "__main__":
    main()
