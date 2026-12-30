#!/usr/bin/env python3
"""Fails when `task gate` has a step that no job of the test workflow runs.

A target that only calls others counts as run when CI runs all of those.
It also fails when the job `gate` does not wait for every other job.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASK = r"[a-z][a-z0-9:-]*"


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
    run = set(re.findall(rf"^ +(?:run: +)?(?:task|Scripts/run-checked-tests\.py) ({TASK})$", workflow, re.M))

    def covered(name):
        steps = known[name]
        return name in run or (steps != [] and all(kind == "task" and covered(value) for kind, value in steps))

    problems = [f"CI runs {name}, which is no target" for name in sorted(run - known.keys())]
    gate = [value for kind, value in known["gate"] if kind == "task"]
    if len(gate) < 2 or len(gate) != len(known["gate"]):
        problems.append("the gate's steps cannot be read")
    # privileged:self-test is its checks with the engine driver built first.
    also = {value for name in run & known.keys() for kind, value in known[name] if kind == "task"}
    problems += [f"no CI job runs {name}" for name in gate if not covered(name) and name not in also]

    jobs = set(re.findall(r"^  ([a-z-]+):$", workflow[workflow.index("\njobs:\n"):], re.M))
    needs = re.search(r"^  gate:\n(?:    .*\n)*?    needs: \[(.*)\]$", workflow, re.M)
    waited = set(re.split(r",\s*", needs[1])) if needs else set()
    problems += [f"the job gate does not wait for {name}" for name in sorted(jobs - {"gate"} - waited)]

    if problems:
        sys.exit("\n".join(problems))
    print(f"CI runs all {len(gate)} gate steps, and gate waits for {len(waited)} jobs")


if __name__ == "__main__":
    main()
