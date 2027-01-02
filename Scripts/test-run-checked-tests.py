#!/usr/bin/env python3
"""Self-test of run-checked-tests.py: the count of runs, and the end of a frozen run."""
import importlib.util
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT = Path(__file__).with_name("run-checked-tests.py")
RUN = f"""
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("checked", {str(SCRIPT)!r})
checked = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checked)
checked.SNAPSHOT = 5
def fails(root): raise OSError("unreadable")
looks = dict(real=checked.snapshot, slow=lambda root: time.sleep(3), endless=lambda root: time.sleep(50), fails=fails)
if sys.argv[2] == "blind":
    checked.listing = fails
else:
    checked.snapshot = looks[sys.argv[2]]
print("RESULT", checked.run(["sh", "-c", sys.argv[1]], 2))
"""
REPORT = """Analysis of sampling helper (pid 7) every 1 millisecond
Process:         helper [7]
Path:            /example/helper

Call graph:
    812 Thread_123   DispatchQueue_9: queue name  (concurrent)
    + 812 start_wqthread  (in libsystem_pthread.dylib) + 8  [0x18f]
    +   ! 812 Gate.wait()  (in Tests) + 44  [0x10a]  Gate.swift:12
    +   ! 3 ???  (in Tests)  load address 0x1 + 0x2  [0x3]
    + unreadable /example/file
    + 2 /example/secret file  (in Tests) + 1  [0x4]
    + 2 name at 0x7ff812  (in Tests) + 1  [0x4]
    + 2 token=abc  (in Tests) + 1  [0x4]
    + 2 user@vpn.example.com  (in Tests) + 1  [0x4]
    + 2 192.0.2.1  (in Tests) + 1  [0x4]
    + 2 gateway.example  (in Tests) + 1  [0x4]
    + 2 pthread_cond_wait  (in gateway.example) + 1  [0x4]
    + 2 closure #1 in Store.save(_:)  (in /example/Tests) + 1  [0x4]
    + 2 @MainActor closure #1 (Swift.Int) -> () in -[Some thing:]  (in lib.dylib) + 1  [0x4]
    3 Thread_somebody   DispatchQueue_1: name
    3 Thread_12ab
    3 Thread_456   DispatchQueue_2: secret name  (in Tests) + 1  [0x4]
    3 Thread_name: secret  (in Tests) + 1  [0x4]

Total number in stack (recursive counted multiple, when >=5):
        5       hidden  (in Tests) + 0  [0x1]

Binary Images:
       0x1 - 0x2 Tests (0) <ABC> /example/Tests
"""


def run(shell, look="real"):
    began = time.monotonic()
    result = subprocess.run([sys.executable, "-I", "-B", "-c", RUN, shell, look], capture_output=True, text=True, timeout=60)
    return result.returncode, result.stdout, time.monotonic() - began


def state(pid):
    """As `ps` names it: empty when there is no such process, Z when it has ended."""
    return subprocess.run(["ps", "-o", "stat=", "-p", pid], capture_output=True, text=True).stdout.strip()


def main():
    spec = importlib.util.spec_from_file_location("checked", SCRIPT)
    checked = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checked)

    assert checked.functions(REPORT) == [
        "    812 Thread_123",
        "    + 812 start_wqthread  (libsystem_pthread.dylib)",
        "    +   ! 812 Gate.wait()  (Tests)",
        "    +   ! 3 ???  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 ?  (Tests)",
        "    + 2 pthread_cond_wait  (?)",
        "    + 2 closure #1 in Store.save(_:)  (?)",
        "    + 2 @MainActor closure #1 (Swift.Int) -> () in -[Some thing:]  (lib.dylib)",
        "    3 Thread_456",
    ], checked.functions(REPORT)
    assert checked.functions("") == []
    assert set(checked.SILENCE) == set(checked.RUNS)

    taskfile = SCRIPT.parent.parent.joinpath("Taskfile.yml").read_text()
    named = re.search(r"--filter '([A-Za-z|]+Tests)'", taskfile)[1].split("|")
    assert checked.expected_runs("test:openvpn") == len(named), named
    forking = re.search(r"TSAN_FORK_SELECTOR: '\^\((.+)\)/'", taskfile)[1].split("|")
    assert checked.RUNS["test:tsan"][1] == len(forking), forking

    described = '{"targets": [{"type": "library"}, {"type": "test"}, {"type": "executable"}, {"type": "test"}]}'
    assert checked.test_targets(described) == 2
    for none in ('{"targets": [{"type": "library"}]}', '{"targets": []}'):
        try:
            checked.test_targets(none)
        except SystemExit:
            continue
        raise AssertionError(none)
    report = "[test] Test run with 3 tests in 1 suite passed after 0.1 seconds."
    assert checked.problems([report] * 2, "test", set(), 2) == []
    assert checked.problems([report], "test", set(), 2) == ["1 finished test runs, expected 2"]
    assert checked.problems([report] * 3, "test", set(), 2) == ["3 finished test runs, expected 2"]
    empty = report.replace("3 tests", "0 tests")
    assert checked.problems([report, empty], "test", set(), 2) == ["a test run had no tests"]

    status, output, _ = run("echo one; echo two; exit 3")
    assert status == 0 and "RESULT (3, ['one', 'two'])" in output, output

    # Slow, but never silent for the whole limit.
    status, output, _ = run("for i in 1 2 3 4 5 6; do echo $i; sleep 0.5; done")
    assert status == 0 and "RESULT (0, " in output and "Frozen" not in output, output

    status, output, seconds = run("echo one; sleep 40; echo late")
    assert status == 1 and "one" in output and "Frozen: no output for 2 seconds." in output, output
    assert "Failed: no output" in output and "RESULT" not in output and "late" not in output, output
    assert seconds < 30, seconds

    def frozen(shell, look):
        status, output, seconds = run(shell, look)
        assert status == 1 and "Frozen" in output and "RESULT" not in output and seconds < 20, (look, output, seconds)

    # The run ends well while the look at it goes on: it stays a failure.
    frozen("sleep 3; echo done", "slow")
    frozen("sleep 40", "endless")
    frozen("sleep 40", "fails")
    # Without the list of processes the run is still ended, and the script says what it does not know.
    status, output, seconds = run("sleep 40", "blind")
    assert status == 1 and "It is not known" in output and "RESULT" not in output and seconds < 20, (output, seconds)
    # A process that left the group keeps the output open after the run. Its
    # parent has ended, so it is not found and not ended, but nothing waits for it.
    with tempfile.TemporaryDirectory() as folder:
        note = Path(folder) / "detached"
        own = f"import os, time; os.setsid(); open({str(note)!r}, 'w').write(str(os.getpid())); time.sleep(40)"
        # The shell goes only when the process has left the group, and is not silent until then.
        frozen(f'{sys.executable} -I -c "{own}" & until [ -s {note} ]; do echo waiting; sleep 0.2; done', "real")
        # It must still run; otherwise this has tested something else. Then it is ended here.
        left = state(note.read_text())
        assert left and not left.startswith("Z"), left
        os.kill(int(note.read_text()), signal.SIGKILL)
    # The test process has a group of its own, and must not outlive the run.
    with tempfile.TemporaryDirectory() as folder:
        for look in ("real", "fails"):
            note = Path(folder) / look
            own = f"import os, time; os.setsid(); open({str(note)!r}, 'w').write(str(os.getpid())); time.sleep(40)"
            status, output, _ = run(f'{sys.executable} -I -c "{own}"; echo late', look)
            assert status == 1 and "Failed: no output" in output, output
            assert "still there" not in output and "not known" not in output and "late" not in output, output
            left = state(note.read_text())
            assert not left or left.startswith("Z"), (look, left)
    print("The end of a frozen run: all cases passed")


if __name__ == "__main__":
    main()
