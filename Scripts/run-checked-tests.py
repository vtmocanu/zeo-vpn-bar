#!/usr/bin/env python3
"""Runs a test target and fails when it did not run what it should.

Usage: Scripts/run-checked-tests.py test|test:route-slice|test:tsan|test:openvpn-runner

Swift Testing reports success when a condition skips a test, when a test
cancels itself, and when a filter matches nothing. So this fails when a test is
skipped or cancelled that is not listed in Tests/allowed-skips.txt, when a run
has no test, or when a run is missing. In a workflow it passes on the number of
tests, so that two jobs can be compared. After a failure it repeats the lines of
the failed tests at the end.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS = {"test": 1, "test:route-slice": 1, "test:tsan": 2, "test:openvpn-runner": 1}


def allowed(text, target):
    """Lines `TARGET[,TARGET] NAME`; `#` starts a comment line."""
    pairs = (line.split(" ", 1) for line in text.splitlines() if line and not line.startswith("#"))
    return {name for targets, name in pairs if target in targets.split(",")}


def problems(lines, target, may_skip):
    counts, skipped = [], set()
    for line in lines:
        if found := re.search(r"\bTest run with (\d+) tests? in \d+ suites? passed\b", line):
            counts.append(int(found[1]))
        elif found := re.search(r"\] \S+ ((?:Suite|Test) .+?) (?:skipped(?:\.$|: \")|was cancelled after )", line):
            skipped.add(found[1])
    result = [f"not allowed to be skipped: {name}" for name in sorted(skipped - may_skip)]
    if len(counts) != RUNS[target]:
        result.append(f"{len(counts)} finished test runs, expected {RUNS[target]}")
    if 0 in counts:
        result.append("a test run had no tests")
    print(f"{target}: {counts} tests, {len(skipped)} of them or their suites skipped")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as handle:
            handle.write(f"tests={sum(counts)}\n")
    return result


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in RUNS:
        sys.exit(__doc__)
    target = sys.argv[1]
    may_skip = allowed((ROOT / "Tests/allowed-skips.txt").read_text(), target)
    lines = []
    with subprocess.Popen(["task", target], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        for raw in child.stdout:
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
            lines.append(raw.decode("utf-8", "replace").rstrip("\n"))
    if child.returncode:
        failed = [line for line in lines if re.search(r"\] ✘ (?:Suite|Test) ", line)]
        print("\n".join([f"{target} failed; {len(failed)} lines of failed tests:", *failed[-200:]]), flush=True)
        sys.exit(child.returncode if child.returncode > 0 else 1)
    if found := problems(lines, target, may_skip):
        sys.exit("\n".join(found))


if __name__ == "__main__":
    main()
