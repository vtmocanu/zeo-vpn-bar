#!/usr/bin/env python3
"""Runs a test target and fails when it did not run what it should.

Usage: Scripts/run-checked-tests.py TASK

Swift Testing reports success when a condition skips a test, when a test
cancels itself, and when a filter matches nothing. So this fails when a test is
skipped or cancelled that is not listed in Tests/allowed-skips.txt, when a run
has no test, or when a run is missing: SwiftPM reports one run for each test
target of the package, and test:tsan one more for each target whose suites it
runs apart. In a workflow it passes on the number of
tests, so that two jobs can be compared. After a failure it repeats the lines of
the failed tests at the end. Those checks are for test, test:tsan,
test:openvpn-runner and test:openvpn; any other task only has to succeed.

A run that prints nothing for the time in SILENCE is frozen: this prints which
functions the test processes are in, ends them and fails.
"""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The package whose test targets the target runs, and the reports that come on
# top of one for each: TSAN_FORK_SELECTOR in the Taskfile names two targets.
# test:openvpn runs only the targets that its filter names, so it has no package
# here and their number instead. The self-test holds both against the Taskfile.
RUNS = {"test": (".", 0), "test:tsan": (".", 2), "test:openvpn-runner": ("Packages/OpenVPNRunner", 0),
        "test:openvpn": (None, 10)}
# Seconds. The longest silences of good hosted runs were 42 and, with Thread
# Sanitizer, 198. The OpenVPN runner's task builds its stack first, silent for
# a whole library at a time; not yet timed on a hosted Mac, and neither is
# test:openvpn, which builds all modules anew.
SILENCE = {"test": 300, "test:tsan": 600, "test:openvpn-runner": 1200, "test:openvpn": 600}
# Seconds for the look at a frozen run, for all its processes together.
SNAPSHOT = 60
# Seconds to list the processes of a frozen run, and again to see them end.
CLEANUP = 5
# Whoever takes the first one ends the run. The second one is held while the
# run's number must stay its own: nobody collects the ended child meanwhile.
ENDING = threading.Lock()
COLLECTING = threading.Lock()


def allowed(text, target):
    """Lines `TARGET[,TARGET] NAME`; `#` starts a comment line."""
    pairs = (line.split(" ", 1) for line in text.splitlines() if line and not line.startswith("#"))
    return {name for targets, name in pairs if target in targets.split(",")}


def test_targets(description):
    """How many test targets `swift package describe --type json` names."""
    count = sum(target["type"] == "test" for target in json.loads(description)["targets"])
    if not count:
        sys.exit("the package has no test target")
    return count


def expected_runs(target):
    package, more = RUNS[target]
    if package is None:
        return more
    described = subprocess.run(["swift", "package", "describe", "--package-path", package, "--type", "json"],
                               cwd=ROOT, stdout=subprocess.PIPE, text=True, timeout=SILENCE[target], check=True)
    return test_targets(described.stdout) + more


def problems(lines, target, may_skip, expected):
    counts, skipped = [], set()
    for line in lines:
        if found := re.search(r"\bTest run with (\d+) tests? in \d+ suites? passed\b", line):
            counts.append(int(found[1]))
        elif found := re.search(r"\] \S+ ((?:Suite|Test) .+?) (?:skipped(?:\.$|: \")|was cancelled after )", line):
            skipped.add(found[1])
    result = [f"not allowed to be skipped: {name}" for name in sorted(skipped - may_skip)]
    if len(counts) != expected:
        result.append(f"{len(counts)} finished test runs, expected {expected}")
    if 0 in counts:
        result.append("a test run had no tests")
    print(f"{target}: {counts} tests, {len(skipped)} of them or their suites skipped")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as handle:
            handle.write(f"tests={sum(counts)}\n")
    return result


def listing(limit):
    """Every process: its number with its parent, its start, the name of its program and its state."""
    text = subprocess.run(["ps", "-axo", "pid=,ppid=,stat=,lstart=,comm="], env={**os.environ, "LC_ALL": "C"},
                          capture_output=True, text=True, timeout=limit, check=True).stdout
    rows = [line.split(None, 8) for line in text.splitlines()]
    return {int(row[0]): (int(row[1]), " ".join(row[3:8]), os.path.basename(row[8]), row[2]) for row in rows if len(row) == 9}


def processes(root, limit=CLEANUP):
    """`root` and every process below it."""
    every = listing(limit)
    below, found = {root}, True
    while found:
        found = {pid for pid, (parent, *_) in every.items() if parent in below} - below
        below |= found
    return {pid: every[pid] for pid in below if pid in every}


def test_processes(root):
    return [pid for pid, (_, _, name, _) in processes(root).items() if re.match(r"swiftpm-testing|xctest", name)]


def symbol(name):
    """The name, or `?` if it could be a path, an address, a host or other text.

    `sample` takes names from the programs' symbol tables, never from memory;
    this holds if that should change. A function with a dot has parentheses.
    """
    allowed = re.fullmatch(r"[\w .,:;#$&*?!<>()\[\]{}+@-]{1,300}", name, re.ASCII)
    suspicious = re.search(r"0x|\d[.:]\d|\d{5}|[\w.+-]@|::|\w\.(?:com|net|org|local)\b", name, re.IGNORECASE)
    dotted = "." in name and "(" not in name
    return name if allowed and not suspicious and not dotted else "?"


def functions(report):
    """Only thread numbers, functions and modules of a `sample` report: the log is public."""
    graph = report.partition("\nCall graph:\n")[2].partition("\nTotal number in stack")[0]
    result = []
    for line in graph.splitlines():
        # First the threads: a program sets the text after their number.
        if header := re.match(r"[ +!:|]*\d+ Thread_", line):
            if found := re.match(r"\d+(?!\w)", line[header.end():]):
                result.append(header[0] + found[0])
        elif found := re.match(r"([ +!:|]*\d+ )(.+?)  \(in ([^()]*)\)", line):
            module = found[3] if re.fullmatch(r"[A-Za-z][A-Za-z0-9_+-]{0,60}(?:\.dylib)?", found[3]) else "?"
            result.append(f"{found[1]}{symbol(found[2])}  ({module})")
    return result


def snapshot(root):
    # A hosted machine of GitHub may use sudo without a password; nothing else may.
    hosted = os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    for number, pid in enumerate(test_processes(root), 1):
        command = ["sample", str(pid), "1", "-mayDie", "-file", "/dev/stdout"]
        lines = []
        for attempt in [command] + ([["sudo", "-n", *command]] if hosted else []):
            try:
                report = subprocess.run(attempt, capture_output=True, stdin=subprocess.DEVNULL, timeout=SNAPSHOT / 3)
                lines = functions(report.stdout.decode("utf-8", "replace"))
            except (OSError, subprocess.TimeoutExpired):
                pass
            if lines:
                break
        print("\n".join([f"test process {number}:", *(lines or ["no snapshot"])]), flush=True)


def still(run, limit):
    """Those of the processes that still run: the same number, start and program, and not ended (Z)."""
    now = {pid: (start, name) for pid, (_, start, name, state) in listing(max(0.1, limit)).items() if state[0] != "Z"}
    return [pid for pid, (_, start, name, _) in run.items() if now.get(pid) == (start, name)]


def end(child):
    """Ends the run's group and also what left it: SwiftPM gives the test process a group of its own.

    Only the first call does it. A process whose parent has ended is not found.
    """
    if not ENDING.acquire(blocking=False):
        return
    known, below = False, {}
    with COLLECTING:
        if child.returncode is None:
            try:
                below = processes(child.pid)
                below.pop(child.pid, None)
                known = True
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    # One signal each, and only to a process that is still the listed one.
    until = time.monotonic() + CLEANUP
    try:
        for pid in still(below, CLEANUP):
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        while left := still(below, until - time.monotonic()):
            if time.monotonic() >= until:
                print(f"{len(left)} processes of the run are still there.", flush=True)
                break
            time.sleep(0.1)
    except (OSError, ValueError, subprocess.SubprocessError):
        known = False
    if not known:
        print("It is not known whether every process of the run has ended.", flush=True)


def collect(child):
    """Waits for the child, but never collects it while end() needs its number."""
    while True:
        with COLLECTING:
            if child.poll() is not None:
                return
        time.sleep(0.02)


def stop(child):
    try:
        end(child)
    finally:
        os._exit(1)


def fail_frozen(child, silence):
    """Ends the run and this script with status 1, whatever else happens."""
    last_resort = threading.Timer(SNAPSHOT + 4 * CLEANUP, stop, [child])
    last_resort.daemon = True
    last_resort.start()
    try:
        print(f"\nFrozen: no output for {silence} seconds.", flush=True)

        def try_snapshot():
            try:
                snapshot(child.pid)
            except Exception:
                print("no snapshot", flush=True)

        look = threading.Thread(target=try_snapshot, daemon=True)
        look.start()
        look.join(SNAPSHOT)
        end(child)
        print(f"Failed: no output for {silence} seconds.", flush=True)
    finally:
        stop(child)


def run(command, silence):
    """Runs a command, repeats its output, and returns its status and lines."""
    lines = []
    last = time.monotonic()
    state = threading.Lock()
    ended = threading.Event()
    frozen = False

    def watch():
        nonlocal frozen
        while not ended.wait(min(5, silence / 4)):
            with state:
                frozen = not ended.is_set() and time.monotonic() - last >= silence
            if frozen:
                fail_frozen(child, silence)

    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          start_new_session=True) as child:
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        try:
            for raw in child.stdout:
                last = time.monotonic()
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
                lines.append(raw.decode("utf-8", "replace").rstrip("\n"))
            collect(child)
        except BaseException:
            end(child)
            collect(child)
            raise
        finally:
            with state:
                ended.set()
            if frozen:
                # It counts as frozen even if it goes on meanwhile.
                watcher.join()
                stop(child)
    return child.returncode, lines


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r"[a-z][a-z0-9:-]*", sys.argv[1]):
        sys.exit(__doc__)
    target = sys.argv[1]
    if target not in RUNS:
        status, _ = run(["task", target], SILENCE["test"])
        sys.exit(status if status >= 0 else 1)
    may_skip = allowed((ROOT / "Tests/allowed-skips.txt").read_text(), target)
    # Before the tests, so that a package that cannot be read costs no run.
    expected = expected_runs(target)
    status, lines = run(["task", target], SILENCE[target])
    if status:
        failed = [line for line in lines if re.search(r"\] ✘ (?:Suite|Test) ", line)]
        print("\n".join([f"{target} failed; {len(failed)} lines of failed tests:", *failed[-200:]]), flush=True)
        sys.exit(status if status > 0 else 1)
    if found := problems(lines, target, may_skip, expected):
        sys.exit("\n".join(found))


if __name__ == "__main__":
    main()
