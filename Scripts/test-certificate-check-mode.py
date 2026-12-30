#!/usr/bin/env python3
"""Runs the built app's executable in its certificate check mode.

Usage: Scripts/test-certificate-check-mode.py /path/to/ZeoVPNBar.app

The mode must answer and exit without starting any part of the app. The checks
before the first run catch a source or a build without the mode, but they
cannot prove what the given binary does: a broken one would start as the app.
So this is not part of the gate, whose tests use a stand-in executable; run it
only where starting the app is acceptable.
"""
import base64
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODE = "--check-client-identity"
LIMIT = 60


def fail(message):
    sys.exit(f"certificate check mode failed: {message}")


def fixture(name):
    text = (ROOT / "Tests/ProfileStoreTests/ClientIdentityFixtures.swift").read_text()
    found = re.search(r"static let " + name + r" = decode\(\[(.*?)\]\)", text, re.S)
    if not found:
        fail(f"no fixture {name}")
    return base64.b64decode("".join(re.findall(r'"([^"]*)"', found.group(1))))


def run(executable, arguments, request):
    """The exit status and the reply on descriptor 3."""
    reader, writer = os.pipe()
    # A shell-free way to place the reply pipe at descriptor 3 in the child.
    actions = lambda: os.dup2(writer, 3)
    child = subprocess.Popen([executable, *arguments], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env={}, pass_fds=(3, writer), preexec_fn=actions)
    os.close(writer)
    try:
        child.communicate(request, timeout=LIMIT)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        fail("the process did not exit")
    with os.fdopen(reader, "rb") as replies:
        return child.returncode, replies.read()


def request(contents, passphrase=b"fixture-pass"):
    return len(contents).to_bytes(4, "big") + len(passphrase).to_bytes(4, "big") + contents + passphrase


def main():
    if len(sys.argv) != 2:
        fail("usage: test-certificate-check-mode.py /path/to/ZeoVPNBar.app")
    executable = Path(sys.argv[1]) / "Contents/MacOS/ZeoVPNBar"
    if not executable.is_file():
        fail("no app executable")
    lines = (ROOT / "App/ZeoVPNBarApp/main.swift").read_text().splitlines()
    first = next((line for line in lines if line and not line.startswith(("import ", "//"))), "")
    if first != "CertificateCheckMode.runIfRequested()":
        fail("the check is not the app's first statement")
    if MODE.encode() not in executable.read_bytes():
        fail("the built app does not know the mode")

    if int(platform.mac_ver()[0].split(".")[0]) < 15:
        # Certificates cannot be checked there; the app refuses before this.
        status, reply = run(executable, [MODE], request(fixture("withIdentity")))
        if status != os.EX_SOFTWARE or reply:
            fail(f"a check without system support ended with status {status}")
        print("certificate check mode: ok (not available on this macOS)")
        return
    status, reply = run(executable, [MODE], request(fixture("withIdentity")))
    if status != 0 or json.loads(reply).get("outcome") != "valid":
        fail(f"a good file was refused (status {status})")
    status, reply = run(executable, [MODE], request(fixture("withIdentity"), b"wrong"))
    if status != 0 or json.loads(reply).get("outcome") != "wrongPassphrase":
        fail(f"a wrong passphrase was not reported (status {status})")
    status, reply = run(executable, [MODE], request(fixture("explicitCurve")))
    if status == 0 or reply:
        fail("the crafted file did not end the check without a reply")
    for arguments, sent in (([MODE], b""), ([MODE, "more"], b"")):
        status, reply = run(executable, arguments, sent)
        if status <= 0 or reply:
            fail(f"a malformed start ended with status {status}")
    print("certificate check mode: ok")


main()
