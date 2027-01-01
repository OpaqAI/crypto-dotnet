"""Require every `uses:` in the workflows and in the actions under .github to name fixed code.

This reads what each `uses:` says. It cannot tell whether a SHA belongs to the repository it is
written against, or whether the version comment beside it is true: check both when a pin changes.
It reads only `uses:`. It does not look inside pinned actions, or at scripts, Dockerfiles and the
images that `container:`, `services:` or a Docker action's `image:` name. It catches mistakes, not
someone who also edits this check, the job that runs it, or how git writes the files.

It needs .github/requirements.txt. README, "Building from source", has the commands.
"""
import re
import sys
from pathlib import Path

import yaml


# No segment may be "." or "..": GitHub reads `./x@<sha>` as a folder in the workspace.
SEGMENT = r"(?!\.\.?[/@])[A-Za-z0-9_.-]+"
REMOTE = re.compile(rf"{SEGMENT}/{SEGMENT}(?:/{SEGMENT})*@[0-9a-f]{{40}}")
DOCKER = re.compile(r"docker://[^\s@]+@sha256:[0-9a-f]{64}")
# YAML parsers disagree on whether these end a line, so one could hide a step from this check.
ODD_LINE_BREAK = re.compile("[\x85\u2028\u2029]|\r(?!\n)")
ADVICE = ("Use owner/repo@<40-character commit SHA>, docker://image@sha256:<digest>, or "
          "$/.github/... (not ./) for an action or workflow in this repository. "
          "A key that contains ${{ is treated as `uses`.")


def uses_values(node, seen):
    """Yield the value of every `uses` key, at any depth and in any YAML style."""
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            # GitHub reads the key `${{ 'uses' }}` as `uses`, so a key with an expression counts too.
            if isinstance(key, yaml.ScalarNode) and (key.value == "uses" or "${{" in key.value):
                yield value
            yield from uses_values(key, seen)
            yield from uses_values(value, seen)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from uses_values(item, seen)


def is_pinned(reference, files):
    if REMOTE.fullmatch(reference) or DOCKER.fullmatch(reference):
        return True
    # `$/` is this repository at the running commit, so a file this check reads is pinned with it.
    # `./` is not accepted: in a step it is the workspace, where an earlier step may have put other code.
    if not reference.startswith("$/"):
        return False
    target = Path(reference[2:])
    return not files.isdisjoint({target, target / "action.yml", target / "action.yaml"})


def main():
    # GitHub also runs a workflow whose whole name is `.yml`, which has no suffix to Path.
    files = {path for path in Path(".github/workflows").glob("*")
             if path.name.lower().endswith((".yml", ".yaml"))}
    if not files:
        sys.exit("No workflow files found under .github/workflows")
    files.update(path for path in Path(".github").rglob("*")
                 if path.name.lower() in {"action.yml", "action.yaml"})
    problems = []
    checked = 0
    for path in sorted(files):
        try:
            text = path.read_bytes().decode("utf-8")
            if ODD_LINE_BREAK.search(text):
                raise ValueError("unusual line-break character")
            root = yaml.compose(text)
        except (ValueError, yaml.YAMLError) as error:
            problems.append(f"{path.as_posix()}: cannot be checked: {error}")
            continue
        for value in uses_values(root, set()):
            checked += 1
            reference = value.value if isinstance(value, yaml.ScalarNode) else None
            if reference is None or not is_pinned(reference, files):
                problems.append(f"{path.as_posix()}:{value.start_mark.line + 1}: not pinned to a full commit SHA: "
                                f"{reference if reference is not None else value.tag!r}")
    if problems:
        sys.exit("\n".join([*problems, ADVICE]))
    print(f"All {checked} action references in {len(files)} files are pinned.")


if __name__ == "__main__":
    main()
