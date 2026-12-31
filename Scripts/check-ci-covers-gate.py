#!/usr/bin/env python3
"""Fails when `task gate` has a step that no job of the test workflow runs.

A target that only calls others counts as run when CI runs all of those. Only
a step that has nothing but a name, an id and a one-line `run:` counts, and a
test target counts only when run-checked-tests.py runs it. It also fails when a step or job may fail, or
when the job `gate` does not wait for every other job and require its success,
except the long jobs on main when their files were already tested, and the job
that saves the OpenConnect stack in a pull request. The only condition that a
step may have is EVEN_AFTER_A_FAILURE; in the job TWO_HALVES every one has it.
It does not check the order of the steps.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASK = r"[a-z][a-z0-9:-]*"
CHECKED = {"test", "test:route-slice", "test:tsan", "test:openvpn-runner"}
# Without a run that has tested the same files, the job gate wants success from
# every job. With one, exactly these may be skipped, and must be.
SKIPPED = ["app-and-route-slice", "compile-checks", "openvpn-runner", "thread-sanitizer", "unit-tests"]
EVEN_AFTER_A_FAILURE = "        if: ${{ !cancelled() }}\n"
TWO_HALVES = "app-and-route-slice"
DISK_SPACE = f"""      - name: Show the free disk space
{EVEN_AFTER_A_FAILURE}        run: df -h "$GITHUB_WORKSPACE"
"""
# The jobs that test, in a pull request too. A step elsewhere covers nothing.
TESTING = [*SKIPPED, "scans"]
REQUIRE = f"""          skipped='[]'
          if [[ "$EVENT" == pull_request ]]; then
            skipped='["openconnect-stack"]'
          elif [[ "$TESTED_RUN" =~ ^[1-9][0-9]*$ ]]; then
            echo "These files were tested by run $TESTED_RUN."
            skipped='{json.dumps(SKIPPED)}'
          fi
          jq -e --argjson skipped "$skipped" 'del(.["already-tested"]) | length > 0
            and all(to_entries[]; .value.result == (if .key | IN($skipped[]) then "skipped" else "success" end))' <<<"$RESULTS" >/dev/null
"""
TESTED_RUN = ("      TESTED_RUN: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main'"
              " && needs.already-tested.result == 'success' && needs.already-tested.outputs.run || '' }}\n")
EVENT = "      EVENT: ${{ github.event_name }}\n"
RUNS_UNLESS_TESTED = ("${{ !cancelled() && (github.event_name == 'workflow_dispatch' || !github.event.repository.private)"
                      " && (github.event_name != 'push'"
                      " || github.ref != 'refs/heads/main' || needs.already-tested.result != 'success'"
                      " || needs.already-tested.outputs.run == '') }}")
RUNS_ALWAYS = "github.event_name == 'workflow_dispatch' || !github.event.repository.private"
RUNS_IN_ANY_CASE = f"always() && ({RUNS_ALWAYS})"
RUNS_OUTSIDE_PULL_REQUESTS = ("github.event_name == 'workflow_dispatch'"
                              " || (github.event_name == 'push' && !github.event.repository.private)")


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
    plain_step = (rf"      - name: .+\n(?:{re.escape(EVEN_AFTER_A_FAILURE)})?(?:        id: .+\n)?"
                  rf"        run: (task|Scripts/run-checked-tests\.py) ({TASK})\s*")
    parts = dict(re.findall(r"(?m)^  ([\w-]+):\n((?:(?:    .*)?\n)*)", body + "\n"))
    steps_of = {name: re.split(r"(?m)^(?=      - )", part)[1:] for name, part in parts.items()}
    steps = [re.fullmatch(plain_step, step) for name in TESTING for step in steps_of.get(name, [])]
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

    own = body[body.index("\n  gate:\n"):] + "\n"
    if REQUIRE not in own or TESTED_RUN not in own or EVENT not in own:
        problems.append("the job gate does not require every job's success")
    problems += [f"the job {name} is missing" for name in [*TESTING, "gate"] if name not in parts]
    for name in sorted(jobs):
        condition = re.search(rf"^  {name}:\n(?:    .*\n)*?    if: (.*)$", body, re.M)
        wanted = RUNS_UNLESS_TESTED if name in SKIPPED else RUNS_ALWAYS
        if name == "openconnect-stack":
            wanted = RUNS_OUTSIDE_PULL_REQUESTS
        if name == "gate":
            wanted = RUNS_IN_ANY_CASE
        if not condition or condition[1] != wanted:
            problems.append(f"the job {name} can be skipped for another reason")
    # After the two steps that only use an action, nothing but checks under the watch.
    commands = steps_of.get(TWO_HALVES, [])[2:]
    watched = [step for step in commands if (found := re.fullmatch(plain_step, step))
               and EVEN_AFTER_A_FAILURE in step and found[1] != "task"]
    if len(watched) < 2 or [step.rstrip() for step in commands] != [step.rstrip() for step in [*watched, DISK_SPACE]] \
            or any("run:" in step for step in steps_of.get(TWO_HALVES, [])[:2]):
        problems.append(f"a step of {TWO_HALVES} can be skipped after a failure, or freeze without an end")

    if problems:
        sys.exit("\n".join(problems))
    print(f"CI runs all {len(gate)} gate steps, and gate waits for {len(waited)} jobs")


if __name__ == "__main__":
    main()
