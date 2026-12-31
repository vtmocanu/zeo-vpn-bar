#!/usr/bin/env python3
"""Runs a test command and fails when it leaves a folder behind.

Usage: Scripts/check-test-folders.py COMMAND [ARGUMENT...]
       Scripts/check-test-folders.py --sources

Every test process writes into one folder of its own, `zeo-tests/PID-RUN-RANDOM` in
the user's temporary folder (Tests/TestFolders), and removes it at its end.
Before the command, this refuses test code that would write elsewhere. After
it, no folder of this run may be there. One that is found is named and stays
for a look; the next test process removes it. Folders of other runs, which may
still be going on, do not count.

It returns the command's own exit code when that is not 0.
"""
import os
import re
import signal
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ELSEWHERE = re.compile(r"\btemporaryDirectory\b|\bNSTemporaryDirectory\b|\bmkdtemp\b|_CS_DARWIN_USER_TEMP_DIR|itemReplacementDirectory")
# _CS_DARWIN_USER_TEMP_DIR, which Python has no name for.
DARWIN_USER_TEMP_DIR = 65537
STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
# Unix socket paths must be short, so these make a folder in /tmp and remove it.
SHORT_PATHS = {"Tests/AppControlTests/Support/ControlTestSupport.swift", "Tests/ZeoVPNBarUITests/AppControlModelTests.swift"}
# Programs of their own, not part of a test process.
PROGRAMS = ("Tests/OpenConnectEngineTests/Fixtures/Driver/", "Tests/OpenConnectRunnerTests/FakeGateway/")


def elsewhere(root):
    """Lines in test targets that use a temporary folder other than the run's."""
    found = []
    for file in sorted((root / "Tests").glob("*Tests/**/*.swift")):
        name = file.relative_to(root).as_posix()
        if name in SHORT_PATHS or name.startswith(PROGRAMS):
            continue
        for number, line in enumerate(file.read_text().splitlines(), 1):
            if (use := ELSEWHERE.search(line)) and not (use[0] == "mkdtemp" and "mkdtemp(&template)" in line):
                found.append(f"{name}:{number}: {use[0]}: write below TestFolders.run instead")
    return found


def parent_folder():
    # TMPDIR is not asked: Foundation ignores it on macOS.
    return Path(os.confstr(DARWIN_USER_TEMP_DIR)) / "zeo-tests"


def left(run, parent):
    return sorted(parent.glob(f"*-{run}-*")) if parent.is_dir() else []


def contents(folder):
    try:
        return ", ".join(sorted(os.listdir(folder))[:5]) or "empty"
    except OSError as problem:  # closed by a test, or just removed by another test process
        return problem.strerror


def main(arguments, root=ROOT, parent=None):
    if not arguments:
        sys.exit(__doc__)
    if found := elsewhere(root):
        print("\n".join(found), file=sys.stderr)
        return 1
    if arguments == ["--sources"]:
        return 0
    parent = parent or parent_folder()
    run = uuid.uuid4().hex[:6]
    with subprocess.Popen(arguments, env=os.environ | {"ZEO_TEST_RUN": run}) as child:
        # A stop that only this process gets must reach the tests.
        before = {number: signal.signal(number, lambda got, _: child.send_signal(got)) for number in STOPS}
        code = child.wait()
    for number, handler in before.items():
        signal.signal(number, handler)
    folders = left(run, parent)
    for folder in folders:
        print(f"the test run left {folder.name} behind: {contents(folder)}", file=sys.stderr)
    if code:
        return code if code > 0 else 128 - code
    return 1 if folders else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
