#!/usr/bin/env python3
"""Fails when `task gate` has a step that no job of the test workflow runs.

A target that only calls others counts as run when CI runs all of those. Only
a step that has nothing but a name, an id and a one-line `run:` counts, and a
test target counts only when run-checked-tests.py runs it. It also fails when a step or job may fail, or
when the job `gate` does not wait for every other job and require its success.
It does not check the order of the steps.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASK = r"[a-z][a-z0-9:-]*"
CHECKED = {"test", "test:route-slice", "test:tsan", "test:openvpn-runner"}
REQUIRE = """jq -e 'length > 0 and all(.[]; .result == "success")' <<<"$RESULTS" >/dev/null"""


def targets(text):
    """Each target's commands: ("task", name) or ("command", line)."""
    found, name, in_commands = {}, None, False
    for line in text[text.index("\ntasks:\n"):].splitlines():
        if start := re.fullmatch(rf"  ({TASK}):", line):
            name, in_commands = start[1], False
            found[name] = []
        elif re.match(r"    \S", line):
            in_commands = line == "    cmds:"
        elif in_commands and (step := re.match(r"      - (?:task: (\S+)|(.+))", line)):
            found[name].append(("task", step[1]) if step[1] else ("command", step[2]))
    return found


def main():
    known = targets((ROOT / "Taskfile.yml").read_text())
    workflow = (ROOT / ".github/workflows/test.yml").read_text()
    workflow = "\n".join(line for line in workflow.splitlines() if not line.lstrip().startswith("#"))
    body = workflow[workflow.index("\njobs:\n"):]
    plain_step = rf"      - name: .+\n(?:        id: .+\n)?        run: (task|Scripts/run-checked-tests\.py) ({TASK})\s*"
    steps = [re.fullmatch(plain_step, step) for step in re.split(r"(?m)^(?=      - |  \S)", body)]
    ran = [step.groups() for step in steps if step]
    run = {name for tool, name in ran if name not in CHECKED or tool != "task"}

    def covered(name):
        steps = known[name]
        return name in run or (steps != [] and all(kind == "task" and covered(value) for kind, value in steps))

    problems = [f"CI runs {name}, which is no target" for name in sorted(run - known.keys())]
    gate = [value for kind, value in known["gate"] if kind == "task"]
    taskfile = (ROOT / "Taskfile.yml").read_text()
    recipe = re.search(r"^  gate:\n((?:(?:    .*)?\n)*)", taskfile, re.M)[1]
    head, _, listed = recipe.partition("    cmds:\n")
    plain = "    deps:" not in head and re.fullmatch(rf"(?:      - task: {TASK}\n)+\n*", listed)
    if len(gate) < 2 or len(gate) != len(known["gate"]) or not plain:
        problems.append("the gate's steps cannot be read")
    # privileged:self-test is its checks with the engine driver built first.
    also = {value for name in run & known.keys() for kind, value in known[name] if kind == "task"}
    problems += [f"no CI job runs {name}" for name in gate if not covered(name) and name not in also]

    problems += [f"the workflow uses {word}" for word in ("continue-on-error", "defaults:") if word in workflow]
    jobs = set(re.findall(r"^  ([\w-]+):", body, re.M))
    needs = re.search(r"^  gate:\n(?:    .*\n)*?    needs: \[(.*)\]$", workflow, re.M)
    waited = set(re.split(r",\s*", needs[1])) if needs else set()
    problems += [f"the job gate does not wait for {name}" for name in sorted(jobs - {"gate"} - waited)]

    if f"          {REQUIRE}\n" not in body[body.index("\n  gate:\n"):] + "\n":
        problems.append("the job gate does not require every job's success")

    if problems:
        sys.exit("\n".join(problems))
    print(f"CI runs all {len(gate)} gate steps, and gate waits for {len(waited)} jobs")


if __name__ == "__main__":
    main()
