#!/usr/bin/python3 -I
"""Stub tests for Scripts/run-live-session: no sudo, no root, no live app.

A stub broker (this file, run with --stub-broker) speaks the broker's pipe
protocol; a fake host answers every external tool. Run with
`task test:live-session-runner`.

Without arguments the tests are spread over WORKERS processes, because most of
their time is waiting. Every test runs exactly once: the parent compares what
each process ran with the full list. With arguments (a test name, -v) they run
in this process, as unittest does.
"""

import faulthandler
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import select
import signal
import threading
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # nothing left beside the scripts
loader = importlib.machinery.SourceFileLoader("runner", str(HERE / "run-live-session"))
spec = importlib.util.spec_from_loader("runner", loader)
runner = importlib.util.module_from_spec(spec)
loader.exec_module(runner)

SHA = "a" * 40

# `ioreg -n Root -d1` as macOS 27.2.1 prints it (captured 2026-12-05), with
# the host-specific properties dropped and the console user reduced to the
# screen-lock keys. The property lines are indented six spaces; a nested
# dictionary prints on one line with `=` and no spaces.
IOREG_ROOT = """+-o Root  <class IORegistryEntry, id 0x100000100, retain 41>
    {{
      "OS Build Version" = "26B131"
      "IOConsoleLocked" = {state}
      "IOConsoleUsers" = ({{"kCGSSessionOnConsoleKey"=Yes,"CGSSessionScreenIsLocked"={state}}})
    }}
  
"""


def ioreg(state):
    return IOREG_ROOT.format(state=state).encode()


# MARK: Stub broker (a separate process)


def stub_broker(scenario):
    """Reads the manifest frame, answers ready, then follows `scenario`."""
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer

    emit_lock = threading.Lock()

    def emit(event):
        with emit_lock:
            stdout.write(json.dumps(event).encode() + b"\n")
            stdout.flush()

    if scenario == "silent":
        time.sleep(30)
        return
    if scenario in ("delayed-auth", "ignore-term", "never-exits"):
        # A sudo still waiting for the password: it reads nothing from its pipe.
        if scenario != "delayed-auth":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(1.0 if scenario == "delayed-auth" else 30)
        Path(os.environ["ZEOVPN_TEST_TICKET"]).write_text("ticket")  # it authenticated
        return
    header = stdin.readline()
    body = stdin.read(int(header.split()[1]))
    if scenario == "refused":
        emit({"event": "refused", "reason": "quiescence data invalid", "exit": 64})
        return
    if scenario == "hang-before-ready":
        stdin.read()  # until the runner closes input
        return
    digest = hashlib.sha256(body).hexdigest()
    try:
        decoded = json.loads(body)
        phases, dns = decoded.get("phases"), "fixtureDNS" in decoded
    except (ValueError, AttributeError):
        phases, dns = None, False
    itinerary = runner.itinerary(phases, dns)
    if scenario in ("wrong-digest", "wrong-digest-slow"):
        digest = "0" * 64
    if scenario == "wrong-itinerary":
        itinerary = itinerary[:-1]
    emit({"event": "ready", "staging": "/private/var/stub", "manifestDigest": digest, "itinerary": itinerary})
    if scenario == "wrong-digest-slow":
        time.sleep(1.5)  # slow to end, so the runner's shutdown wait is under way
        return
    if scenario == "no-end":
        stdin.read()
        return
    for line in stdin:
        command = line.decode().strip()
        if command == "abort" or command.startswith("abort keep-evidence "):
            emit({"event": "session-ended", "outcome": "safety-stop", "reason": command,
                  "safety": "restoration unknown", "bundle": "/stub/bundle", "notes": "/stub/notes"})
            return
        token = command.split(" ", 1)[1]
        emit({"event": "step-started", "step": "baseline-root" if scenario == "wrong-started" else token})
        if scenario == "wrong-token":
            token = "baseline-root"
        if scenario == "slow-lane" and token == "lane-root-cases":
            # The lane runs until the runner aborts; the broker then needs a
            # moment to restore before its final event.
            select.select([stdin], [], [], 30)
            if stdin.readline().strip() == b"abort":
                time.sleep(1)
                emit({"event": "session-ended", "outcome": "ended", "reason": "abort requested"})
            return
        finished = {"event": "step-finished", "step": token, "ok": True}
        if token == "lane-root-cases":
            emit({"event": "lane-output", "stream": "stdout", "text": "case ok\n", "truncated": False})
            if scenario == "dropped":
                emit({"event": "output-dropped", "count": 3})
            finished.update(status=0, reports=1, logComplete=True, logDropped=0)
        if token == "verify-root-cases":
            finished.update(lane="root-cases", verdict="pass")
        if dns and stub_dns_step(scenario, token, finished, emit):
            continue
        if scenario == "stop-at-final-status" and token == "wait-install":
            emit(finished)
            time.sleep(1)
            emit({"event": "session-ended", "outcome": "safety-stop", "reason": "wait deadline",
                  "safety": "restoration unknown", "bundle": "/stub/bundle", "notes": "/stub/notes"})
            return
        if scenario == "late-safety" and token == "wait-install":
            # A broker stop while the runner waits for the helper approval.
            emit(finished)
            time.sleep(1.5)
            emit({"event": "session-ended", "outcome": "safety-stop", "reason": "wait deadline",
                  "safety": "restoration unknown", "bundle": "/stub/bundle", "notes": "/stub/notes"})
            return
        if scenario == "safety-in-wait" and token == "wait-install":
            emit(finished)
            emit({"event": "session-ended", "outcome": "safety-stop", "reason": "idle deadline",
                  "safety": "restoration unknown", "bundle": "/stub/bundle", "notes": "/stub/notes"})
            return
        emit(finished)
    emit({"event": "session-ended", "outcome": "ended" if scenario == "not-completed" else "completed",
          "reason": "end of input"})


# The fixture event sequences a DNS-case stub broker sends during the wait,
# and the final count its fixture stop reports.
DNS_EVENTS = {"dns-seq-gap": ([1, 3], 3), "dns-seq-repeat": ([1, 1], 2), "dns-drop-last": ([1], 2)}


# The stub broker's fixture: its event numbering and the thread that turns
# each lookup the fake host records ("<slot> <nonce>" lines in the file named
# by ZEOVPN_TEST_QUERIES) into a dns-query receipt.
STUB_FIXTURE = {"seq": 0, "receipts": 0, "stop": None, "thread": None}


def stub_receipts(emit, stop):
    path, offset = Path(os.environ["ZEOVPN_TEST_QUERIES"]), 0
    while not stop.is_set():
        data = path.read_bytes() if path.exists() else b""
        while b"\n" in data[offset:]:
            end = data.index(b"\n", offset)
            slot, nonce = data[offset:end].decode().split()
            offset = end + 1
            if slot == "LOST":
                emit({"event": "fixture-lost", "detail": "the fixture exited (status 9)", "revoked": True,
                      "fixtureEvents": STUB_FIXTURE["seq"]})
                return
            STUB_FIXTURE["seq"] += 1
            STUB_FIXTURE["receipts"] += 1
            emit({"event": "fixture-event", "kind": "dns-query", "slot": slot, "seq": STUB_FIXTURE["seq"],
                  "nonce": nonce})
        stop.wait(0.05)


def stub_dns_step(scenario, token, finished, emit):
    """The broker's fixture steps for the scoped-DNS case. True when it
    emitted the step's whole answer itself."""
    if token == "fixture-start":
        finished.update(pins={"A": PIN_B if scenario == "dns-wrong-pin" else PIN_A, "B": PIN_B}, fixturePid=4242)
    elif token == "fixture-dns-activate":
        finished.update(runID="0000abcd-0000-4000-8000-000000000001", expiresAt=1_800_000_600)
    elif token == "wait-fixture-checks":
        # The fixture's events reach the runner while it runs the checks.
        emit(finished)
        if scenario == "dns-lost":
            emit({"event": "fixture-lost", "detail": "the fixture exited (status 9)", "revoked": True,
                  "fixtureEvents": 0})
            return True
        sequence, _ = DNS_EVENTS.get(scenario, ([1, 2], 2))
        if scenario == "dns-malformed":
            emit({"event": "fixture-event", "kind": ["tunnel-open"], "slot": "A", "seq": 1})
            emit({"event": "fixture-event", "kind": "tunnel-open", "slot": {"A": 1}, "seq": 1})
            emit({"event": "output-dropped", "count": {"n": 1}})
        for seq in sequence:
            emit({"event": "fixture-event", "kind": "tunnel-open", "slot": "A", "seq": seq})
        # The broker's own numbering continues after its count so far, a
        # dropped or repeated event included.
        STUB_FIXTURE["seq"] = DNS_EVENTS.get(scenario, ([1, 2], 2))[1]
        if scenario == "dns-malformed-receipt":
            STUB_FIXTURE["seq"] += 1
            emit({"event": "fixture-event", "kind": "dns-query", "slot": "A", "seq": STUB_FIXTURE["seq"],
                  "nonce": "N0123456789ABCDEF"})
        if scenario == "dns-dropped":
            emit({"event": "output-dropped", "count": 1})
        stop = threading.Event()
        thread = threading.Thread(target=stub_receipts, args=(emit, stop), daemon=True)
        STUB_FIXTURE.update(stop=stop, thread=thread)
        thread.start()
        return True
    elif token == "fixture-stop":
        if STUB_FIXTURE["thread"] is not None:
            STUB_FIXTURE["stop"].set()
            STUB_FIXTURE["thread"].join()
        _, count = DNS_EVENTS.get(scenario, ([1, 2], 2))
        count += STUB_FIXTURE["receipts"] + (scenario == "dns-malformed-receipt")
        finished.update(fixtureEvents=count, waitStatus=0)
    return False


# MARK: Stub fixture gateways (a separate process)

PIN_A = "pin-sha256:" + "A" * 43 + "="
PIN_B = "pin-sha256:" + "B" * 43 + "="
ID_A = "11111111-2222-4333-8444-555555555555"
ID_B = "66666666-7777-4888-9999-aaaaaaaaaaaa"
ID_R = "77777777-8888-4999-aaaa-bbbbbbbbbbbb"  # a person's own real-gateway profiles
ID_S = "88888888-9999-4aaa-bbbb-cccccccccccc"


def stub_fixture(scenario):
    """Speaks the fixture's `--serve-live --stop-on-eof` output."""
    def say(line):
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    def ready(slot, port, pin):
        say(json.dumps({"event": "ready", "pin": pin, "port": port, "slot": slot}, sort_keys=True))

    if scenario == "refuse":
        say('{"caseID":"desktop-gateway","reason":"port-unavailable","status":"fail"}')
        sys.exit(69)
    if scenario == "exit-early":
        sys.exit(70)
    if scenario == "never-ready":
        time.sleep(30)
        return
    if scenario == "long-line":
        say('{"event":"ready","pad":"' + "x" * 2000 + '"}')
    ready("A", 1 if scenario == "wrong-port" else 18443, PIN_A)
    if scenario == "duplicate-slot":
        ready("A", 18443, PIN_A)
    ready("B", 18444, PIN_B)
    if scenario == "ready-again":
        ready("A", 18443, PIN_A)
    if scenario == "unknown-event":
        say('{"event":"session-hijacked","slot":"A"}')
    if scenario == "events":
        say('{"event":"login-accepted","slot":"A"}')
        say('{"event":"tunnel-open","slot":"A"}')
    if scenario == "ignore-eof":
        signal.signal(signal.SIGTERM, lambda *_: (say('{"event":"stopped","reason":"requested"}'), sys.exit(0)))
        while True:
            time.sleep(0.1)
    sys.stdin.read()
    if scenario == "bad-exit":
        sys.exit(70)
    say('{"event":"stopped","reason":"end-of-input"}')
    if scenario == "after-stopped":
        say('{"event":"tunnel-closed","slot":"B"}')


class Unreapable:
    """A fixture process whose waits always time out, as one stuck in the
    kernel would; the real child is reaped by the test."""

    def __init__(self, process):
        self.real = process
        self.pid, self.stdin, self.stdout, self.stderr = process.pid, process.stdin, process.stdout, process.stderr
        self.returncode = None

    def wait(self, timeout=None):
        time.sleep(timeout)  # the whole bound passes, as with a stuck process
        raise subprocess.TimeoutExpired("fixture", timeout)


def profile_settings(profile_id, slot, **changes):
    port = {"A": "18443", "B": "18444"}[slot]
    settings = {"id": profile_id, "name": f"Fixture Gateway {slot}", "engineProtocol": "anyConnect",
                "username": "fixture-user", "endpoints": [{"host": runner.FIXTURE_HOST, "port": port}],
                "serverPins": [{"A": PIN_A, "B": PIN_B}[slot]]}
    settings.update(changes)
    return {key: value for key, value in settings.items() if value is not None}


def stat_mode(path):
    return os.stat(path).st_mode & 0o7777


class FakeProcess:
    """A background zeovpn the fake app drives: real pipes, a fake pid no
    process has (signals and waits on it fail harmlessly)."""
    next_pid = 1_000_000

    def __init__(self, ignore_term=False, unkillable=False):
        FakeProcess.next_pid += 1
        self.pid = FakeProcess.next_pid
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        self.stdout, self.stderr = os.fdopen(out_r, "rb"), os.fdopen(err_r, "rb")
        self.out, self.err = os.fdopen(out_w, "wb", buffering=0), os.fdopen(err_w, "wb", buffering=0)
        self.returncode = None
        self.done = threading.Event()
        self.ignore_term, self.unkillable = ignore_term, unkillable
        self.signals = []
        self.lock = threading.Lock()

    def line(self, value):
        with self.lock:
            if not self.done.is_set():
                self.out.write((value if isinstance(value, bytes) else json.dumps(value).encode()) + b"\n")

    def note(self, text):
        with self.lock:
            if not self.done.is_set():
                self.err.write(text.encode())

    def exit(self, code):
        with self.lock:
            if self.done.is_set():
                return
            self.returncode = code
            self.out.close()
            self.err.close()
            self.done.set()

    def wait(self, timeout=None):
        if not self.done.wait(timeout):
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self, number):
        self.signals.append(number)
        if self.unkillable or (number == signal.SIGTERM and self.ignore_term):
            return
        self.exit(-number)


class FakeApp:
    """The fixture profiles as the app runs them (ProfileRuntime.disconnect:
    a waiting attempt ends failed/userCancelled, exit 2; a connected one
    disconnected, exit 0; another attempt's token is staleAttempt, exit 7)."""

    def __init__(self, host):
        self.host = host
        self.profiles = {ID_A: {"name": "Fixture Gateway A", "state": "disconnected", "cleanup": None,
                                "failureCause": None},
                         ID_B: {"name": "Fixture Gateway B", "state": "disconnected", "cleanup": None,
                                "failureCause": None}}
        self.slots = {ID_A: "A", ID_B: "B"}
        self.connected = set()  # slots with a tunnel (a utun and the slot's route)
        self.current = {}  # profile id -> token of its current attempt
        self.waiting = {}  # profile id -> the tracked connect process still waiting
        self.follows = []
        self.processes = []  # every background process, for signals
        self.faults = set()
        self.pre_routed = set()
        self.count = 0

    def event(self, profile_id, attempt=None, **fields):
        profile = self.profiles[profile_id]
        state = {"id": profile_id, "name": profile["name"], "state": profile["state"], "stateText": "-",
                 "droppedFrames": 0}
        if profile["failureCause"]:
            state["failureCause"] = profile["failureCause"]
        state.update(fields)
        if attempt:
            state["attempt"] = attempt
        return state

    def set(self, profile_id, state, cause=None, cleanup=None):
        profile = self.profiles[profile_id]
        profile.update(state=state, failureCause=cause, cleanup=cleanup)
        slot = self.slots[profile_id]
        if slot not in ("A", "B"):
            pass
        elif state == "connected" and "no route" not in self.faults:
            self.connected.add(slot)
        elif state != "connected" and not (slot == "A" and "route left" in self.faults):
            self.connected.discard(slot)
        if state in ("disconnected", "failed"):
            self.current.pop(profile_id, None)

    UTUNS = {"A": "utun10", "B": "utun11"}

    def status_profiles(self):
        def connection(profile_id):
            slot = self.slots[profile_id]
            if self.profiles[profile_id]["state"] != "connected" or slot not in self.UTUNS:
                return {}
            interface = "utun12" if "app names another utun" in self.faults else self.UTUNS[slot]
            return {"connection": {"interface": interface, "reconnecting": False, "settings": [],
                                   "settingsOverflow": False}}
        return [{"id": i, "name": p["name"], "state": p["state"], "cleanup": p["cleanup"],
                 **({"failureCause": p["failureCause"]} if p["failureCause"] else {}), **connection(i)}
                for i, p in self.profiles.items()]

    def result(self, outcome, profile_id, attempt=None):
        value = {"outcome": outcome, "state": self.event(profile_id)}
        if attempt:
            value["attempt"] = attempt
        return value

    def zeovpn(self, args):
        """(status, stdout) for a fixture command, or None for another."""
        if args[:3] == ["disconnect", "--json", "--attempt"]:
            token, profile_id = args[3], args[4]
            if "stale on disconnect" in self.faults or self.current.get(profile_id) != token:
                return 7, json.dumps(self.result("staleAttempt", profile_id))
            if self.profiles[profile_id]["state"] == "connected":
                self.set(profile_id, "disconnected")
                return 0, json.dumps(self.result("reached", profile_id))
            self.cancel(profile_id)
            return 2, json.dumps(self.result("failed", profile_id))
        if args[:3] == ["quit", "--json", "--expect-attempt"]:
            token = args[3]
            if "quit unconfirmed" in self.faults:
                return 75, json.dumps({"outcome": "unconfirmed", "message": "-"})
            if "quit refused" in self.faults or token not in self.current.values():
                return 7, json.dumps({"outcome": "refused", "reason": "staleAttempt", "message": "-"})
            self.quit()
            return 0, json.dumps({"outcome": "quit"})
        return None

    def cancel(self, profile_id):
        token = self.current[profile_id]
        process = self.waiting.pop(profile_id, None)
        self.set(profile_id, "failed", "wrongCause" if "wrong cause" in self.faults else "userCancelled")
        if process is not None:
            process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
            process.line({"attempt": token, "event": "result", "result": self.result("failed", profile_id, token)})
            process.exit(2)

    def quit(self):
        self.host.app_running = False
        for profile_id, process in list(self.waiting.items()):
            process.exit(0 if "connect exit 0 after quit" in self.faults else 75)
            self.set(profile_id, "disconnected", cleanup={"owed": True} if "owes after relaunch" in self.faults
                     else None)
        self.waiting.clear()
        for follow in self.follows:
            follow.exit(76 if "follow fails" in self.faults else 0)

    def start(self, args):
        if args[:2] == ["logs", "--follow"]:
            process = FakeProcess()
            self.follows.append(process)
            self.processes.append(process)
            return process
        assert args[:2] == ["connect", "--json-lines"], args
        profile_id = args[2]
        slot = self.slots[profile_id]
        process = FakeProcess(ignore_term="tool ignores TERM" in self.faults,
                              unkillable="tool unkillable" in self.faults)
        self.processes.append(process)
        self.count += 1
        token = f"{self.count:08x}-0000-4000-8000-000000000000"
        process.line({"attempt": token, "event": "accepted"})
        self.current[profile_id] = token
        if slot == "R":
            return self.start_real(profile_id, token, process)
        if "lost after accept" in self.faults and slot == "B":
            # The stream ends before the app reports the attempt; it is left
            # connecting.
            self.set(profile_id, "connecting")
            process.exit(70)
            return process
        if "refused after accept" in self.faults and slot == "A":
            self.current.pop(profile_id)
            process.line({"attempt": token, "event": "result", "result": self.result("refused", profile_id, token)})
            process.exit(5)
            return process
        self.set(profile_id, "connecting")
        process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
        if slot == "A":
            if "connect fails" in self.faults:
                self.set(profile_id, "failed", "gatewayRefused")
                process.line({"attempt": token, "event": "result", "result": self.result("failed", profile_id, token)})
                process.exit(2)
                return process
            self.set(profile_id, "connected")
            process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
            process.line({"attempt": token, "event": "result", "result": self.result("reached", profile_id, token)})
            process.exit(0)
            return process
        if "never waits" in self.faults:
            self.waiting[profile_id] = process
            return process
        if "foreign state" in self.faults:
            # Another attempt's state: no attempt token on it.
            process.line({"event": "state", "state": self.event(profile_id, inputRequest="challenge-code",
                                                                state="waitingForChallenge")})
            self.waiting[profile_id] = process
            return process
        self.set(profile_id, "waitingForChallenge")
        process.line({"attempt": token, "event": "state",
                      "state": self.event(profile_id, token, inputRequest="challenge-code")})
        if "no notice" not in self.faults:
            process.note(f"zeovpn: {self.profiles[profile_id]['name']} needs input in the app: open Zeo VPN Bar.\n")
        self.waiting[profile_id] = process
        return process

    FOREIGN = "ffffffff-0000-4000-8000-000000000000"

    def person(self, action):
        """What the person does in the app with B's waiting attempt:
        "answers" (connected), "cancels" (failed, userCancelled), "replaces"
        (cancels, then connects B by another attempt), "foreign result" (the
        stream reports B reached by another attempt), "answers late" (after
        the deadline), "never exits" (reached, but the tool keeps running) or
        "ignores"."""
        profile_id = ID_B
        process = self.waiting.get(profile_id)
        if action == "ignores" or process is None:
            return
        token = self.current[profile_id]
        if action == "answers late":
            self.host.clock_offset += runner.SUPERVISED_WAIT + 1
            action = "answers"
        if action == "never exits":
            self.waiting.pop(profile_id)
            self.set(profile_id, "connected")
            process.line({"attempt": token, "event": "result", "result": self.result("reached", profile_id, token)})
            return
        if action == "foreign result":
            self.waiting.pop(profile_id)
            self.current[profile_id] = self.FOREIGN
            self.set(profile_id, "connected")
            process.line({"attempt": self.FOREIGN, "event": "result",
                          "result": self.result("reached", profile_id, self.FOREIGN)})
            process.exit(0)
            return
        if action == "answers":
            self.waiting.pop(profile_id)
            self.set(profile_id, "connected")
            process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
            process.line({"attempt": token, "event": "result", "result": self.result("reached", profile_id, token)})
            process.exit(0)
            return
        self.cancel(profile_id)
        if action == "replaces":
            self.current[profile_id] = self.FOREIGN
            self.set(profile_id, "connected")

    def add_real(self, profile_id=ID_R):
        self.profiles[profile_id] = {"name": "Private Gateway", "state": "disconnected", "cleanup": None,
                                     "failureCause": None}
        self.slots[profile_id] = "R"

    def start_real(self, profile_id, token, process):
        """A real gateway: the person approves a push (connected), never does
        (it waits), it is refused, or the stream is lost after accept."""
        self.real_ran = True
        if "real refused" in self.faults:
            self.current.pop(profile_id)
            if "real foreign" in self.faults:
                # Another client's attempt holds the profile.
                self.current[profile_id] = "ffffffff-0000-4000-8000-000000000000"
                self.set(profile_id, "connected")
            process.line({"attempt": token, "event": "result", "result": self.result("refused", profile_id, token)})
            process.exit(5)
            return process
        if "real wrong result" in self.faults:
            # A reached result for its token naming another profile, while
            # another client's attempt holds this one.
            process.line({"attempt": token, "event": "result",
                          "result": {"outcome": "reached", "state": self.event(ID_A, token, state="connected")}})
            process.exit(0)
            self.current[profile_id] = "ffffffff-0000-4000-8000-000000000000"
            self.set(profile_id, "connected")
            return process
        if "real odd outcome" in self.faults or "real list outcome" in self.faults:
            self.current.pop(profile_id)
            odd = ["reached"] if "real list outcome" in self.faults else "Private Gateway says no"
            process.line({"attempt": token, "event": "result",
                          "result": {"outcome": odd, "state": self.event(profile_id)}})
            process.exit(2)
            return process
        if "real lost" in self.faults:
            self.set(profile_id, "connecting")
            process.exit(70)
            return process
        self.set(profile_id, "connecting")
        process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
        if "real waits" in self.faults:
            self.waiting[profile_id] = process
            return process
        self.set(profile_id, "connected")
        process.line({"attempt": token, "event": "state", "state": self.event(profile_id, token)})
        process.line({"attempt": token, "event": "result", "result": self.result("reached", profile_id, token)})
        process.exit(0)
        return process

    def interfaces(self):
        utuns = self.UTUNS
        if "no utun" in self.faults:
            return b"lo0 en0 utun0"
        return ("lo0 en0 utun0 " + " ".join(utuns[s] for s in sorted(self.connected))).encode()

    def routes(self):
        lines = ["Routing tables", "", "Internet:", "Destination        Gateway            Flags  Netif Expire",
                 "default            203.0.113.1        UGScg  en0"]
        networks = {"A": ("192.0.2", "utun10"), "B": ("198.51.100", "utun11")}
        for slot in sorted(self.connected | self.pre_routed):
            prefix, interface = networks[slot]
            if "wrong interface" in self.faults:
                interface = "utun0"
            # The shapes a live session captured: the /24 printed without its
            # length, and the tunnel's own .10 host route.
            if "no split route" not in self.faults:
                lines.append(f"{prefix}            link#50            US1c              {interface}")
            if "no host route" not in self.faults:
                lines.append(f"{prefix}.10         {prefix}.10         UH                {interface}")
            if "host route" in self.faults:
                lines.append(f"{prefix}.7         link#30            UHS    {interface}")
            if self.host.dns and slot in self.connected:
                # A published resolver: its server's /31 guard on the
                # loopback and the server's host route on the slot's utun.
                values = runner.FIXTURE_DNS[slot]
                if "no guard" not in self.faults and not (slot == "B" and "no guard B" in self.faults):
                    lines.append(f"{values['partner']}/31      link#1             UCS    lo0")
                lines.append(f"{values['server']}         link#50            UHS    {interface}")
        return "\n".join(lines).encode()

    SCUTIL_TAIL = ["flags    : Request A records", "reach    : 0x00000002 (Reachable)"]

    def resolvers(self, name):
        """`scutil --dns` as the helper leaves it: in the DNS case each
        connected slot's supplemental resolver in the ordinary section."""
        if "dns unreadable" in self.faults and self.connected:
            return b"DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.53\n"
        published = set(self.connected) if self.host.dns else set()
        if "dns missing" in self.faults:
            published = set()
        if "dns no B" in self.faults:
            published.discard("B")
        if "dns lingers" in self.faults and self.count:
            published.add("A")
        if "dns after revoke" in self.faults and "after the withdrawal" in name:
            published.add("A")
        # macOS also adds each published domain to the first resolver's search list.
        searched = [f"search domain[{n}] : {runner.FIXTURE_DNS[slot]['domain']}" for n, slot in enumerate(sorted(published))]
        ordinary = [searched + ["nameserver[0] : 203.0.113.53", "if_index : 4 (en0)"] + self.SCUTIL_TAIL]
        scoped = [["nameserver[0] : 203.0.113.53", "if_index : 4 (en0)"] + self.SCUTIL_TAIL]
        for slot in sorted(published):
            values = runner.FIXTURE_DNS[slot]
            server = "203.0.113.9" if "dns wrong server" in self.faults else values["server"]
            block = [f"domain   : {values['domain']}", f"nameserver[0] : {server}"] + self.SCUTIL_TAIL \
                + ["order    : 100000"]
            ordinary.append(block)
            if "dns second block" in self.faults:
                ordinary.append(block)
            if "dns scoped" in self.faults:
                scoped.append(block)
        lines = []
        for title, blocks in (("DNS configuration", ordinary), ("DNS configuration (for scoped queries)", scoped)):
            lines += [title, ""]
            for number, block in enumerate(blocks, 1):
                lines += [f"resolver #{number}"] + ["  " + line for line in block] + [""]
        return ("\n".join(lines) + "\n").encode()


def install_json(outcome, state):
    return json.dumps({"outcome": outcome, "helper": {"state": state, "text": "-"}}).encode()


# MARK: Fake host


class FakeHost(runner.Host):
    def __init__(self, root, scenario="pass", tools=None):
        self.root = Path(root)
        self.applications = self.root / "Applications"
        self.applications.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.scenario = scenario
        self.calls = []
        self.tools = tools or {}
        self.clock_offset = 0  # seconds a fake wait adds to the monotonic clock
        self.renames = []
        self.rename_fault = None
        self.app_running = True
        self.helper = "ready"  # the app's last published reading: what plain `status` says
        # The helper's actual state when the app has not read it since it
        # changed (an approval given in System Settings): `status --refresh`
        # publishes it, plain `status` does not see it.
        self.unread_helper = None
        self.refresh_supported = True  # False: an app built before `status --refresh`
        self.real = {}  # call name -> argv run for real through the recorder
        self.sudo_statuses = []  # sudo -k results to return, in order; 0 after
        self.sudo_checks = []  # sudo -n true results, in order; 1 (refused) after
        self.before_status = {}  # zeovpn call name -> hook run before it answers
        self.status_answer = None  # (status, stdout) for every status read
        self.remove_noop = self.quit_noop = self.process_lingers = self.launchd_lingers = False
        self.launchd_reading = None  # a fixed launchctl exit status, when set
        self.zeovpn_calls = {}  # name -> (arguments, subprocess timeout) of the last call
        self.ticket_marker = self.root / "sudo-ticket"  # written by a stub sudo that authenticates
        self.queries = self.root / "dns-queries"  # each lookup the stub broker's fixture receipts
        self.lookup_count = 0
        self.launched = []
        self.after_launch = None
        self.signals = []
        self.signals_blocked = False
        self.resets_with_launch_alive = []
        self.watch = None
        self.fixture_scenario = "pass"
        self.fixture_argv = None
        self.fixture_ran = None
        self.before_fixture = None
        self.unreapable = None
        self.app = FakeApp(self)
        self.leases = 0
        self.dns = False  # the scoped-DNS fixture case: connected slots publish and lease
        # The wall clock: three hours before the stub activation expires.
        self.wall_now = 1_800_000_600 - 3 * 3600
        self.told = []  # supervised instructions shown to the person
        self.person_action = "answers"
        self.run_envs = {}
        self.private_names = set()
        # profile show answers by slot: (status, settings dict or raw bytes)
        self.profile_answers = {"A": (0, profile_settings(ID_A, "A")), "B": (0, profile_settings(ID_B, "B")),
                                "1": (0, {"id": ID_R}), "2": (0, {"id": ID_S})}

    def uid(self):
        return os.getuid()

    def start_background(self, argv):
        self.calls.append("background " + " ".join(argv[1:3]))
        return self.app.start(list(argv[1:]))

    def signal_group(self, pid, number):
        for process in self.app.processes:
            if process.pid == pid:
                process.kill(number)

    def start_gateway_fixture(self, argv):
        self.calls.append("gateway fixture")
        self.fixture_argv = list(argv)
        self.fixture_ran = Path(argv[0]).read_bytes()  # what the launched copy holds
        if self.before_fixture is not None:
            self.before_fixture(argv)
        process = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "--stub-fixture",
                                 self.fixture_scenario], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        if self.fixture_scenario == "unreapable":
            self.unreapable = Unreapable(process)
            return self.unreapable
        return process

    def run(self, name, argv, timeout, **kwargs):
        self.calls.append(name)
        if "env" in kwargs:
            self.run_envs[name] = kwargs["env"]
        if name in self.real:
            return runner.Host.run(self, name, self.real[name], timeout, **kwargs)
        answer = self.tools.get(name)
        if callable(answer):
            answer = answer(argv)
        if answer is not None:
            status, out = answer
            return runner.Call(name, status, out, b"", False, None)
        if name == "git rev-parse":
            return runner.Call(name, 0, SHA.encode() + b"\n", b"", False, None)
        if name == "console lock":
            return runner.Call(name, 0, ioreg("No"), b"", False, None)
        if name == "helper registration":
            if self.launchd_reading is not None:
                return runner.Call(name, self.launchd_reading, b"", b"", False, None)
            actual = self.unread_helper or self.helper
            present = actual == "ready" and self.app_running or self.launchd_lingers
            return runner.Call(name, 0 if present else 113, b"", b"", False, None)
        if name == "app process":
            return runner.Call(name, 0 if self.app_running or self.process_lingers else 1, b"", b"", False, None)
        if name.startswith("pgrep"):
            return runner.Call(name, 1, b"", b"", False, None)
        if name in ("open app", "open app (relaunch)"):
            self.app_running = True
        if name.endswith(" interfaces"):
            return runner.Call(name, 0, self.app.interfaces(), b"", False, None)
        if name.endswith(" routes"):
            return runner.Call(name, 0, self.app.routes(), b"", False, None)
        if argv and argv[0] == "/usr/sbin/scutil":
            return runner.Call(name, 0, self.app.resolvers(name), b"", False, None)
        if argv and argv[0] == "/usr/bin/dscacheutil":
            return self.lookup(name, argv[-1])
        if name == "ditto app":
            shutil.copytree(argv[1], argv[2], symlinks=True, dirs_exist_ok=True)
        return runner.Call(name, 0, b"", b"", False, None)

    def lookup(self, name, query):
        """The system resolver answering through the fixture: the answer
        text, and a receipt line for the stub broker's fixture."""
        faults = self.app.faults
        nonce, _, domain = query.partition(".")
        slot = next(s for s, v in runner.FIXTURE_DNS.items() if v["domain"] == domain)
        answer = runner.FIXTURE_DNS[slot]["answer"]

        def record(line):
            with self.queries.open("a") as handle:
                handle.write(line + "\n")

        self.lookup_count += 1
        if "lose during receipt" in faults:
            record("LOST -")
            return runner.Call(name, 0, f"name: {query}\nip_address: {answer}\n\n".encode(), b"", False, None)
        if "second lookup fails" in faults and self.lookup_count == 2:
            return runner.Call(name, 1, b"", b"", False, None)
        if "late wrong-slot receipt" in faults and self.lookup_count == 1:
            threading.Timer(0.5, record, args=(f"B {nonce}",)).start()
        if "stray receipt" in faults:
            record("A n" + "f" * 16)  # before the lookup's own, so the check sees it
        if "receipt other slot" in faults:
            record(f"B {nonce}")
        elif "no receipt" not in faults:
            record(f"{slot} {nonce}")
            if "receipt twice" in faults:
                record(f"{slot} {nonce}")
        if "late stray receipt" in faults:
            threading.Timer(0.5, record, args=("A n" + "e" * 16,)).start()
        if "lookup exit" in faults:
            return runner.Call(name, 1, b"", b"", False, None)
        text = f"name: {query}\nip_address: {answer}\n\n"
        if "lookup wrong address" in faults:
            text = text.replace(answer, "203.0.113.99")
        if "lookup ipv6" in faults:
            text = text.replace("\n\n", "\nipv6_address: 2001:db8::1\n\n")
        if "lookup wrong name" in faults:
            text = text.replace(f"name: {query}", "name: other.a.fixture.test")
        if "lookup empty" in faults:
            text = ""
        if "lookup unreadable" in faults:
            text = "garbage line\n"
        if "lookup late" in faults:
            self.clock_offset += runner.DNS_SETTLE + 1
        return runner.Call(name, 0, text.encode(), b"", False, None)

    private_calls = False

    def zeovpn(self, name, args, timeout=60, app=None):
        self.zeovpn_calls[name] = (list(args), timeout)
        if self.private_calls:
            self.private_names.add(name)
        if name in self.real:
            return self.run(name, None, timeout)
        if name == "helper install" and self.tools.get("approval"):
            self.calls.append(name)
            self.helper = "approvalRequired"
            return self.install_answer(name, "first", 4)
        if name == "helper install wait" and "approval wait" in self.tools:
            self.calls.append(name)
            status, waited, *after = self.tools["approval wait"]
            self.clock_offset += waited
            self.helper = after[0] if after else {0: "ready", 4: "approvalRequired"}.get(status, "notInstalled")
            return self.install_answer(name, "wait", status)
        if name == "helper install" and self.tools.get("paused install"):
            # After a removal (issue #31): registered, paused, install refused.
            self.calls.append(name)
            self.helper = "paused"
            return self.install_answer(name, "first", 5)
        if name == "helper install" and "install status" in self.tools:
            self.calls.append(name)
            status, *after = self.tools["install status"] if isinstance(self.tools["install status"], tuple) \
                else (self.tools["install status"],)
            if after:
                self.helper = after[0]
            return self.install_answer(name, "first", status)
        self.calls.append(name)
        if args[:1] in (["connect"], ["disconnect"], ["quit"]) and self.app_running:
            answer = self.app.zeovpn(args)
            if answer is not None:
                return runner.Call(name, answer[0], answer[1].encode(), b"", False, None)
        if args[:2] == ["profile", "show"]:
            status, answer = self.profile_answers[name.split()[-1]]
            if callable(answer):
                answer = answer()
            out = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
            return runner.Call(name, status, out if status == 0 else b"", b"", False, None)
        if name in self.before_status:
            self.before_status[name]()
        if args[:2] == ["helper", "resume"]:
            status, *after = self.tools["resume status"] if isinstance(self.tools.get("resume status"), tuple) \
                else (self.tools.get("resume status", 0),)
            self.helper = after[0] if after else ("ready" if status == 0 else "paused")
            return self.install_answer(name, "resume", status)
        if args[:1] == ["status"] and self.status_answer is not None:
            status, out = self.status_answer
            return runner.Call(name, status, out, b"", False, None if status is not None else "timed out")
        if args[:1] == ["status"]:
            if not self.app_running:
                return runner.Call(name, 69, b"", b"", False, None)
            fresh = "--refresh" in args and self.refresh_supported
            if fresh and self.unread_helper is not None:
                self.helper, self.unread_helper = self.unread_helper, None
            app = {"store": "ok", "helperText": "-", "helper": self.helper}
            if fresh:
                app["helperFresh"] = True
                if self.helper == "ready":
                    app["helperLeases"] = self.leases + (1 if "lease left" in self.app.faults and self.app.count else 0) \
                        + (1 if "real lease" in self.app.faults and getattr(self.app, "real_ran", False) else 0) \
                        + (len(self.app.connected) if self.dns else 0) \
                        + (1 if "lease extra" in self.app.faults and self.app.connected else 0)
            other = "connected" if "foreign active later" in self.app.faults and self.app.count else "disconnected"
            status = {"app": app,
                      "profiles": [{"id": "1", "name": "Profile A", "state": other, "cleanup": None}]
                      + self.app.status_profiles()}
            return runner.Call(name, 0, json.dumps(status).encode(), b"", False, None)
        if args[:2] == ["helper", "remove"]:
            # As the app answers when there is nothing to remove, or a profile is in use.
            if getattr(self, "refuse_remove", False) or self.helper == "notInstalled":
                return runner.Call(name, 5, b"{}", b"", False, None)
            if not self.remove_noop:
                self.helper = "notInstalled"
        elif args[:1] == ["quit"]:
            if not self.quit_noop:
                self.app_running = False
        elif args[:2] == ["helper", "install"]:
            self.helper = "ready"
            return self.install_answer(name, "wait" if name == "helper install wait" else "first", 0)
        return runner.Call(name, 0, b"{}", b"", False, None)

    INSTALL_OUTCOMES = {"first": {0: "ready", 4: "approvalRequired", 2: "failed", 5: "refused"},
                        "wait": {0: "ready", 4: "timedOut", 2: "failed", 5: "refused"},
                        "resume": {0: "resumed", 2: "failed", 5: "refused"}}

    def install_answer(self, name, phase, status):
        """The documented `helper install --json` answer, unless a test
        replaces it with tools["<name> json"]."""
        override = self.tools.get(f"{name} json")
        if override is not None:
            out = override
        else:
            outcome = self.INSTALL_OUTCOMES[phase].get(status, "failed")
            out = json.dumps({"outcome": outcome, "helper": {"state": self.helper, "text": "-"},
                              "message": "-"}).encode()
        return runner.Call(name, status, out if status is not None else b"", b"", False,
                           None if status is not None else "timed out")

    def euid(self):
        return 501

    def sudo_reset(self):
        self.calls.append("sudo -k")
        self.resets_with_launch_alive.append(any(p.poll() is None for p in self.launched))
        self.ticket_marker.unlink(missing_ok=True)  # sudo -k clears a ticket
        return self.sudo_statuses.pop(0) if self.sudo_statuses else 0

    def sudo_check(self):
        self.calls.append("sudo -n true")
        if self.sudo_checks:
            return self.sudo_checks.pop(0)
        return 0 if self.ticket_marker.exists() else 1

    def open_tty(self):
        pass

    def start_caffeinate(self):
        return None

    def free_bytes(self, path):
        return 1 << 40

    def launch_broker(self, broker_path):
        process = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "--stub-broker", self.scenario],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                                   env=dict(os.environ, ZEOVPN_TEST_TICKET=str(self.ticket_marker),
                                            ZEOVPN_TEST_QUERIES=str(self.queries)))
        self.launched.append(process)
        if self.after_launch is not None:
            self.after_launch(process)
        return process

    def signal_process(self, pid, number):
        self.signals.append(number)
        if not self.signals_blocked:
            runner.Host.signal_process(self, pid, number)

    def rename(self, source, destination):
        self.renames.append((Path(source).name, Path(destination).name))
        if self.rename_fault and self.rename_fault(len(self.renames)):
            raise OSError("injected rename failure")
        os.rename(source, destination)

    def sleep(self, seconds):
        pass

    def monotonic(self):
        return time.monotonic() + self.clock_offset

    def wall(self):
        return self.wall_now + self.clock_offset

    def tell_person(self, message):
        self.told.append(message)
        self.app.person(self.person_action)


def make_app(path, executable=b"app-binary"):
    (path / "Contents/MacOS").mkdir(parents=True)
    (path / "Contents/Helpers").mkdir(parents=True)
    (path / runner.APP_EXECUTABLE).write_bytes(executable)
    (path / "Contents/Helpers" / runner.RUNNER_IDENTIFIER).write_bytes(b"runner")
    (path / runner.ZEOVPN_IN_APP).write_bytes(b"cli")


class Fixture:
    """A temp repo with built products, a live app, an installed app and a run directory."""

    def __init__(self, scenario="pass", phases="root,helper", dns=False, supervised=False):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.repo = root / "repo"
        self.lane_bin = self.repo / ".build/privileged-lane/debug"
        self.lane_bin.mkdir(parents=True)
        for name in ("ZeoVPNSessionBroker", "ZeoVPNPrivilegedLane", "ZeoVPNPrivilegedGatewayFixture"):
            (self.lane_bin / name).write_bytes(name.encode())
        self.live_app = self.repo / ".build/live-app" / SHA / "app1/DerivedData/Build/Products/Integration" / runner.APP_NAME
        make_app(self.live_app, b"reviewed-build")
        (self.live_app / "Contents/Helpers" / runner.RUNNER_IDENTIFIER).write_bytes(b"team-signed runner")
        make_app(self.repo / runner.DEVELOPMENT_APP, b"development-build")
        self.host = FakeHost(root, scenario, tools={"lane bin path": (0, str(self.lane_bin).encode() + b"\n")})
        make_app(self.host.applications / runner.APP_NAME, b"old-build")
        self.run_dir = root / "run"
        self.run_dir.mkdir(mode=0o700)
        self.host.recorder = runner.Recorder(self.run_dir)
        self.state_dir = self.host.home / runner.FIXTURE_STATE_DIRECTORY
        self.state_dir.mkdir(parents=True)
        self.state_dir.chmod(0o700)
        self.write_state({"profileA": ID_A, "profileB": ID_B})
        self.host.dns = dns
        args = SimpleNamespace(sha=SHA, app_run="app1", run="r1", phases=phases, real_gateways=False, dns_fixture=dns,
                               dns_supervised=supervised)
        self.runner = runner.Runner(args, self.host, self.run_dir, repo=self.repo)

    def execute(self):
        with redirect_stdout(io.StringIO()) as out:
            code = self.runner.execute()
        self.output = out.getvalue()
        return code

    def write_state(self, value, mode=0o600):
        path = self.state_dir / runner.FIXTURE_STATE_FILE
        path.unlink(missing_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(mode)
        return path

    def items(self):
        summary = json.loads((self.run_dir / "summary.json").read_text())
        return {i["name"]: (i["grade"], i["detail"]) for i in summary["items"]}

    def installed(self):
        return (self.host.applications / runner.APP_NAME / runner.APP_EXECUTABLE).read_bytes()

    def close(self):
        self.temp.cleanup()


class FixtureCase(unittest.TestCase):
    def fixture(self, scenario="pass", phases="root,helper", dns=False, supervised=False):
        fixture = Fixture(scenario, phases, dns, supervised)
        self.addCleanup(fixture.close)
        return fixture


# MARK: Arguments


class ArgumentTests(unittest.TestCase):
    def parse(self, *argv, environ=None):
        return runner.parse_arguments(list(argv), environ or {})

    def refused(self, *argv):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
            import contextlib
            with contextlib.redirect_stderr(io.StringIO()):
                self.parse(*argv)
        self.assertEqual(raised.exception.code, 2)

    def test_accepts_root_helper(self):
        args = self.parse("--sha", SHA, "--app-run", "app1", "--run", "r1")
        self.assertEqual(args.phases, "root,helper")

    def test_environment_supplies_the_task_inputs(self):
        args = self.parse(environ={"ZEOVPN_LIVE_SHA": SHA, "ZEOVPN_LIVE_RUN": "app1", "ZEOVPN_SESSION_RUN": "r1"})
        self.assertEqual((args.sha, args.app_run, args.run), (SHA, "app1", "r1"))

    def test_accepts_all_phases_and_real_gateways_only_with_them(self):
        self.assertEqual(self.parse("--sha", SHA, "--app-run", "a", "--run", "r", "--phases", "all").phases, "all")
        self.assertTrue(self.parse("--sha", SHA, "--app-run", "a", "--run", "r", "--phases", "all",
                                   "--real-gateways").real_gateways)
        self.refused("--sha", SHA, "--app-run", "a", "--run", "r", "--real-gateways")

    def test_the_fixture_state_override_comes_from_the_environment_and_must_be_absolute(self):
        base = {"ZEOVPN_LIVE_SHA": SHA, "ZEOVPN_LIVE_RUN": "app1", "ZEOVPN_SESSION_RUN": "r1"}
        self.assertIsNone(self.parse(environ=base).fixture_state)
        self.assertEqual(self.parse(environ=dict(base, ZEOVPN_FIXTURE_STATE_DIR="/x/y")).fixture_state, "/x/y")
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            import contextlib
            with contextlib.redirect_stderr(io.StringIO()):
                self.parse(environ=dict(base, ZEOVPN_FIXTURE_STATE_DIR="relative"))

    def test_refuses_bad_values(self):
        self.refused("--sha", "abc", "--app-run", "a", "--run", "r")
        self.refused("--sha", SHA, "--app-run", "../x", "--run", "r")
        self.refused("--sha", SHA, "--app-run", "a", "--run", "")
        self.refused("--sha", SHA, "--app-run", "a", "--run", "r", "--phases", "root")


# MARK: Private quiescence data


class QuiescenceFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name)
        self.path = self.home / runner.PRIVATE_QUIESCENCE
        self.path.parent.mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, value, mode=0o600):
        self.path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        os.chmod(self.path, mode)

    def refused(self, fragment):
        with self.assertRaises(runner.Stop) as raised:
            runner.read_private_quiescence(self.home)
        self.assertEqual(raised.exception.code, runner.EXIT_STOP)
        self.assertIn(fragment, raised.exception.reason)

    def test_status_answers_are_saved_without_other_profiles_details(self):
        answer = json.dumps({"app": {"store": "ok"}, "profiles": [
            {"id": "1", "name": "Private Gateway", "backend": "openConnect", "state": "connected",
             "stateText": "Connected to vpn.private.test", "cleanup": {"reason": "private"},
             "connection": {"interface": "utun4", "settings": [{"values": ["203.0.113.99"]}]}},
            {"id": ID_A, "name": "Fixture Gateway A", "backend": "openConnect", "state": "disconnected",
             "stateText": "Disconnected", "cleanup": None}]}).encode()
        saved = runner.scrub_status(answer, frozenset({ID_A}))
        for secret in (b"Private Gateway", b"vpn.private.test", b"203.0.113.99", b"utun4", b"private\""):
            self.assertNotIn(secret, saved)
        value = json.loads(saved)
        self.assertEqual(value["profiles"][0], {"id": "1", "name": "(withheld)", "backend": "openConnect",
                                                "state": "connected", "cleanup": "(withheld)"})
        self.assertEqual(value["profiles"][1]["name"], "Fixture Gateway A")
        self.assertEqual(runner.scrub_status(b"Private Gateway {"), b"(status answer withheld: it did not parse)\n")
        # A real profile may carry a fixture's name: only verified IDs are kept.
        same_name = json.dumps({"app": {}, "profiles": [
            {"id": "2", "name": "Fixture Gateway A", "state": "connected", "stateText": "via vpn.private.test",
             "connection": {"interface": "utun9"}}]}).encode()
        for keep in (frozenset(), frozenset({ID_A})):
            saved = runner.scrub_status(same_name, keep)
            self.assertNotIn(b"vpn.private.test", saved)
            self.assertNotIn(b"utun9", saved)
        # Before the fixture IDs are verified, every profile is withheld.
        self.assertNotIn(b"Fixture Gateway A", runner.scrub_status(answer))

    def test_the_host_scrubs_status_answers_only(self):
        seen = {}

        class Capturing(runner.Host):
            def __init__(self):
                pass

            def zeovpn_tool(self, app=None):
                return "zeovpn"

            def run(self, name, argv, timeout, **kwargs):
                seen[name] = kwargs
        host = Capturing()
        host.zeovpn("status", ["status", "--json"])
        host.zeovpn("connect", ["connect", "--json", ID_A])
        self.assertIsNone(seen["connect"]["scrub"])
        answer = json.dumps({"app": {}, "profiles": [{"id": ID_A, "name": "Fixture Gateway A"}]}).encode()
        self.assertNotIn(b"Fixture Gateway A", seen["status"]["scrub"](answer))
        host.verified_fixture_ids = (ID_A,)
        host.zeovpn("status", ["status", "--json"])
        self.assertIn(b"Fixture Gateway A", seen["status"]["scrub"](answer))

    def test_json_null_is_refused_not_absent(self):
        self.write(b"null")
        self.refused('needs exactly the keys "filters" and "agents"')

    def test_a_private_recorder_call_keeps_no_arguments_or_output(self):
        recorder = runner.Recorder(self.home / "run-dir") if (self.home / "run-dir").mkdir() is None else None
        call = recorder.run("private echo", ["/bin/echo", "sentinel-secret"], 10, private=True)
        self.assertEqual((call.status, call.stdout), (0, b"sentinel-secret\n"))
        for path in (self.home / "run-dir").rglob("*"):
            if path.is_file():
                self.assertNotIn(b"sentinel-secret", path.read_bytes(), path)
        self.assertEqual(recorder.calls[0]["argv"], ["/bin/echo", "(private)"])
        scrubbed = recorder.run("scrubbed echo", ["/bin/echo", "raw-answer"], 10, scrub=lambda data: b"scrubbed\n")
        self.assertEqual(scrubbed.stdout, b"raw-answer\n")  # the caller gets it whole
        saved = b"".join(f.read_bytes() for f in (self.home / "run-dir/calls").iterdir())
        self.assertNotIn(b"raw-answer", saved)
        self.assertIn(b"scrubbed", saved)
        recorder.run("public echo", ["/bin/echo", "visible"], 10)
        self.assertIn(b"visible", b"".join(f.read_bytes() for f in (self.home / "run-dir/calls").iterdir()))

    def test_absent_is_none(self):
        self.assertIsNone(runner.read_private_quiescence(self.home))

    def test_valid_file_is_returned_as_manifest_data(self):
        value = {"filters": [{"bundle": "com.example.filter", "team": "ABCDE12345"}], "agents": ["example-agent"]}
        self.write(value, 0o644)
        self.assertEqual(runner.read_private_quiescence(self.home), value)

    def test_refuses_a_symlink(self):
        target = self.home / "real.json"
        target.write_text('{"filters":[],"agents":[]}')
        os.chmod(target, 0o600)
        self.path.symlink_to(target)
        self.refused("symlink")

    def test_refuses_a_wide_mode(self):
        self.write({"filters": [], "agents": []}, 0o664)
        self.refused("mode")

    def test_refuses_oversize(self):
        self.write(b" " * (runner.MAX_PRIVATE_FILE + 1))
        self.refused("over")

    def test_refuses_duplicate_keys_and_bad_entries(self):
        cases = [
            (b'{"filters":[],"filters":[],"agents":[]}', "invalid JSON"),
            ({"filters": [], "agents": [], "extra": 1}, "exactly the keys"),
            ({"filters": [{"bundle": "a..b", "team": "ABCDE12345"}], "agents": []}, "bundle"),
            ({"filters": [{"bundle": "com.example", "team": "abc"}], "agents": []}, "team"),
            ({"filters": [{"bundle": "com.example", "team": "ABCDE12345", "x": 1}], "agents": []}, "exactly string"),
            ({"filters": [], "agents": ["a/b"]}, "agent"),
            ({"filters": [], "agents": ["x\u0001"]}, "agent"),
            ({"filters": [], "agents": ["dup", "dup"]}, "duplicate"),
            ({"filters": [], "agents": ["a"] * (runner.MAX_AGENTS + 1)}, "at most"),
        ]
        for value, fragment in cases:
            with self.subTest(fragment=fragment, value=value):
                self.write(value)
                self.refused(fragment)


# MARK: Manifest


class ManifestTests(unittest.TestCase):
    def test_manifest_matches_the_broker_schema_and_its_digest_is_shown(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        artifacts = runner.Artifacts(SHA, "app1", fixture.lane_bin, repo=fixture.repo)
        quiescence = {"filters": [], "agents": ["example-agent"]}
        data = runner.build_manifest(SHA, "root,helper", artifacts, quiescence)
        manifest = json.loads(data)
        self.assertEqual(set(manifest), {"version", "sha", "phases", "lanes", "files", "quiescence"})
        self.assertEqual(set(manifest["files"]), {"ZeoVPNSessionBroker", "ZeoVPNPrivilegedLane",
                                                  "ZeoVPNPrivilegedGatewayFixture", runner.RUNNER_IDENTIFIER})
        broker = manifest["files"]["ZeoVPNSessionBroker"]
        self.assertEqual(broker["sha256"], hashlib.sha256(b"ZeoVPNSessionBroker").hexdigest())
        self.assertTrue(broker["path"].startswith("/"))
        # The lane refuses the live app's team-signed runner.
        lane_runner = manifest["files"][runner.RUNNER_IDENTIFIER]
        self.assertEqual(lane_runner["sha256"], hashlib.sha256(b"runner").hexdigest())
        self.assertIn("/DerivedData/Build/Products/Development/", lane_runner["path"])
        text = runner.describe_manifest(SHA, data)
        self.assertIn(hashlib.sha256(data).hexdigest(), text)
        self.assertIn("example-agent", text)
        self.assertNotIn("quiescence", json.loads(runner.build_manifest(SHA, "root,helper", artifacts, None)))

    def test_a_failed_development_build_stops_before_the_password(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        fixture.host.tools["task app:build"] = (1, b"")
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("whose runner the lane uses", fixture.output)
        self.assertNotIn("sudo will ask for your password", fixture.output)

    def test_a_symlinked_product_is_refused(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        lane = fixture.lane_bin / "ZeoVPNPrivilegedLane"
        lane.unlink()
        lane.symlink_to(fixture.lane_bin / "ZeoVPNSessionBroker")
        artifacts = runner.Artifacts(SHA, "app1", fixture.lane_bin, repo=fixture.repo)
        with self.assertRaises(OSError):
            runner.build_manifest(SHA, "root,helper", artifacts, None)


# MARK: Console lock


class ConsoleLockTests(unittest.TestCase):
    def test_reads_the_real_text_shape(self):
        self.assertIs(runner.console_locked(ioreg("No")), False)
        self.assertIs(runner.console_locked(ioreg("Yes")), True)

    def test_anything_else_is_unreadable(self):
        for text in (b"", b"ioreg: can't open file\n", ioreg("Maybe"),
                     ioreg("No").replace(b"+-o Root ", b"+-o Other"),
                     ioreg("No") + b'      "IOConsoleLocked" = Yes\n',
                     b'<?xml version="1.0"?><plist><dict><key>IOConsoleLocked</key><false/></dict></plist>'):
            with self.subTest(text=text[:40]):
                self.assertIsNone(runner.console_locked(text))

    def test_a_nested_key_does_not_count(self):
        text = ioreg("No").replace(b'      "IOConsoleLocked" = No\n', b"")
        self.assertIn(b'"CGSSessionScreenIsLocked"=No', text)
        self.assertIsNone(runner.console_locked(text))


# MARK: App status reads


class AppProbeTests(FixtureCase):
    def test_exit_69_timeout_and_malformed_output_are_told_apart(self):
        fixture = self.fixture()
        host = fixture.host
        for answer, kind in (((69, b""), "not-running"), ((None, b""), "unreadable"), ((1, b""), "unreadable"),
                             ((0, b"not json"), "unreadable"), ((0, b"{}"), "unreadable"),
                             ((0, json.dumps({"app": {"helper": "ready"}, "profiles": []}).encode()), "answering")):
            with self.subTest(answer=answer):
                host.status_answer = answer
                self.assertEqual(runner.app_probe(host, "status")[0], kind)

    def test_a_fresh_probe_asks_for_a_refresh_and_needs_an_answer_marked_fresh(self):
        fixture = self.fixture()
        host = fixture.host
        stale = {"app": {"helper": "ready"}, "profiles": []}
        for app, kind in (({"helper": "ready"}, "unreadable"), ({"helper": "ready", "helperFresh": False}, "unreadable"),
                          ({"helper": "ready", "helperFresh": "true"}, "unreadable"),
                          ({"helper": "ready", "helperFresh": True}, "answering")):
            with self.subTest(app=app):
                host.status_answer = (0, json.dumps(dict(stale, app=app)).encode())
                self.assertEqual(runner.app_probe(host, "fresh", fresh=True)[0], kind)
                self.assertEqual(host.zeovpn_calls["fresh"][0], ["status", "--refresh", "--json"])
        # Plain status never asks for a refresh and needs no mark.
        host.status_answer = (0, json.dumps(stale).encode())
        self.assertEqual(runner.app_probe(host, "plain")[0], "answering")
        self.assertEqual(host.zeovpn_calls["plain"][0], ["status", "--json"])


# MARK: Grading and exits


class GradingTests(unittest.TestCase):
    def grade(self, status, verdict, dropped=0, log_complete=True):
        fake = SimpleNamespace(session=SimpleNamespace(dropped=dropped, overflowed=False))
        lane = {"status": status, "logComplete": log_complete}
        if not log_complete:
            lane["logError"] = "1 lines dropped"
        return runner.Runner.grade_lane(fake, lane, {"verdict": verdict})

    def test_the_exit_table(self):
        self.assertEqual(self.grade(0, "pass")[0], "pass")
        self.assertEqual(self.grade(70, "fail")[0], "fail")
        self.assertEqual(self.grade(130, "partial")[0], "partial")
        self.assertEqual(self.grade(77, "fail")[0], "fail")
        self.assertEqual(self.grade(5, "fail")[0], "fail")

    def test_disagreement_with_the_broker_fails(self):
        grade, detail = self.grade(0, "fail")
        self.assertEqual(grade, "fail")
        self.assertIn("disagree", detail)

    def test_incomplete_evidence_is_never_pass(self):
        self.assertEqual(self.grade(0, "pass", dropped=2)[0], "partial")
        grade, detail = self.grade(0, "pass", log_complete=False)
        self.assertEqual(grade, "partial")
        self.assertIn("incomplete evidence", detail)

    def test_overall_exit_statuses(self):
        stop = runner.Stop
        self.assertEqual(runner.overall([("a", "pass", "")], None), runner.EXIT_PASS)
        self.assertEqual(runner.overall([("a", "fail", "")], None), runner.EXIT_FAIL)
        self.assertEqual(runner.overall([("a", "partial", "")], None), runner.EXIT_PARTIAL)
        self.assertEqual(runner.overall([("a", "pass", "")], stop(runner.EXIT_STOP, "x")), runner.EXIT_STOP)
        self.assertEqual(runner.overall([("a", "fail", "")], stop(runner.EXIT_STOP, "x")), runner.EXIT_STOP)
        self.assertEqual(runner.overall([], stop(runner.EXIT_FAIL, "x")), runner.EXIT_FAIL)


# MARK: App replacement


class AppReplacementTests(FixtureCase):
    def replacement(self, fixture):
        return runner.AppReplacement(fixture.host, fixture.run_dir, "r1")

    def reviewed_sha(self):
        return hashlib.sha256(b"reviewed-build").hexdigest()

    def test_install_replaces_the_app_and_records_each_state(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        replacement.install(fixture.live_app, self.reviewed_sha())
        self.assertEqual(fixture.installed(), b"reviewed-build")
        self.assertEqual(replacement.state["phase"], "installed")
        self.assertEqual([p for p in os.listdir(fixture.host.applications) if p.startswith(".")],
                         [replacement.previous.name])
        replacement.discard_previous()
        self.assertEqual(replacement.leftovers(), [])

    def test_a_failure_at_each_rename_rolls_back_to_the_original(self):
        for failing in (1, 2):
            with self.subTest(rename=failing):
                fixture = self.fixture()
                fixture.host.rename_fault = lambda n, failing=failing: n == failing
                replacement = self.replacement(fixture)
                with self.assertRaises(runner.Stop):
                    replacement.install(fixture.live_app, self.reviewed_sha())
                self.assertEqual(fixture.installed(), b"old-build")
                self.assertEqual(replacement.state["phase"], "rolled-back")
                self.assertEqual(replacement.leftovers(), [])

    def test_an_interruption_after_each_rename_is_rolled_back(self):
        for after in ("staged", "original-moved"):
            with self.subTest(after=after):
                fixture = self.fixture()
                replacement = self.replacement(fixture)
                original_record = replacement.record

                def record(after=after, **fields):
                    original_record(**fields)
                    if fields.get("phase") == after:
                        raise KeyboardInterrupt

                replacement.record = record
                with self.assertRaises(KeyboardInterrupt):
                    replacement.install(fixture.live_app, self.reviewed_sha())
                replacement.record = original_record
                replacement.rollback("interrupted")
                self.assertEqual(fixture.installed(), b"old-build")
                self.assertEqual(replacement.state["phase"], "rolled-back")
                self.assertEqual(replacement.leftovers(), [])

    def test_a_staged_copy_that_differs_is_refused_before_any_rename(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        with self.assertRaises(runner.Stop):
            replacement.install(fixture.live_app, "0" * 64)
        self.assertEqual(fixture.host.renames, [])
        self.assertEqual(fixture.installed(), b"old-build")
        self.assertEqual(replacement.leftovers(), [])

    def test_an_original_replaced_by_someone_else_is_never_moved(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        target = fixture.host.applications / runner.APP_NAME
        calls = []

        def checkpoint():
            calls.append(1)
            if len(calls) == 2:  # after staging: another app takes the place
                target.rename(fixture.host.applications / "Moved.app")
                make_app(target, b"someone-else")

        with self.assertRaises(runner.Stop) as raised:
            replacement.install(fixture.live_app, self.reviewed_sha(), checkpoint)
        self.assertEqual(raised.exception.code, runner.EXIT_STOP)
        self.assertEqual(fixture.installed(), b"someone-else")
        self.assertEqual(fixture.host.renames, [])
        self.assertEqual(replacement.state["phase"], "rollback-incomplete")
        self.assertEqual(replacement.state["preserved"], [str(target)])
        self.assertFalse(replacement.incoming.exists())  # ours, identity matched: removed

    def test_an_unexpected_entry_is_preserved_by_the_rollback(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        original_record = replacement.record

        def record(**fields):
            original_record(**fields)
            if fields.get("phase") == "original-moved":
                raise KeyboardInterrupt

        replacement.record = record
        with self.assertRaises(KeyboardInterrupt):
            replacement.install(fixture.live_app, self.reviewed_sha())
        replacement.record = original_record
        # The moved original is swapped for a foreign directory before the rollback.
        shutil.rmtree(replacement.previous)
        make_app(replacement.previous, b"foreign")
        replacement.rollback("interrupted")
        self.assertTrue(replacement.incomplete)
        self.assertIn(str(replacement.previous), replacement.state["preserved"])
        self.assertEqual((replacement.previous / runner.APP_EXECUTABLE).read_bytes(), b"foreign")
        self.assertFalse((fixture.host.applications / runner.APP_NAME).exists())

    def test_a_foreign_previous_app_is_not_discarded(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        replacement.install(fixture.live_app, self.reviewed_sha())
        shutil.rmtree(replacement.previous)
        make_app(replacement.previous, b"foreign")
        with self.assertRaises(runner.Stop) as raised:
            replacement.discard_previous()
        self.assertEqual(raised.exception.code, runner.EXIT_STOP)
        self.assertEqual((replacement.previous / runner.APP_EXECUTABLE).read_bytes(), b"foreign")

    def test_a_foreign_staging_directory_is_not_deleted(self):
        fixture = self.fixture()
        replacement = self.replacement(fixture)
        original_record = replacement.record

        def record(**fields):
            original_record(**fields)
            if fields.get("phase") == "staged":
                raise KeyboardInterrupt

        replacement.record = record
        with self.assertRaises(KeyboardInterrupt):
            replacement.install(fixture.live_app, self.reviewed_sha())
        replacement.record = original_record
        shutil.rmtree(replacement.incoming)
        make_app(replacement.incoming, b"foreign")
        replacement.rollback("interrupted")
        self.assertTrue(replacement.incomplete)
        self.assertEqual((replacement.incoming / runner.APP_EXECUTABLE).read_bytes(), b"foreign")
        self.assertEqual(fixture.installed(), b"old-build")

    def test_leftovers_from_an_earlier_run_are_refused(self):
        fixture = self.fixture()
        (fixture.host.applications / ".ZeoVPNBar.app.incoming-r1").mkdir()
        with self.assertRaises(runner.Stop):
            self.replacement(fixture).install(fixture.live_app, self.reviewed_sha())
        self.assertEqual(fixture.installed(), b"old-build")


# MARK: Broker protocol


class BrokerProtocolTests(FixtureCase):
    def session(self, fixture, manifest=b'{"stub":1}'):
        session = runner.BrokerSession(fixture.host, fixture.lane_bin / "ZeoVPNSessionBroker", fixture.run_dir,
                                       manifest)
        session.start()
        self.addCleanup(lambda: (session.close_input(), session.process.kill(), session.process.wait()))
        return session

    def test_ready_must_name_the_exact_manifest_digest(self):
        fixture = self.fixture("wrong-digest")
        with self.assertRaisesRegex(runner.Protocol, "digest"):
            self.session(fixture).wait_ready()

    def test_ready_must_name_the_expected_itinerary(self):
        fixture = self.fixture("wrong-itinerary")
        with self.assertRaisesRegex(runner.Protocol, "itinerary"):
            self.session(fixture).wait_ready()

    def test_a_step_finished_for_another_token_is_a_protocol_error(self):
        fixture = self.fixture("wrong-token")
        session = self.session(fixture)
        session.wait_ready()
        with self.assertRaisesRegex(runner.Protocol, "step-finished for baseline-root"):
            session.step("quiescence-root")

    def test_a_step_started_for_another_token_is_a_protocol_error(self):
        fixture = self.fixture("wrong-started")
        session = self.session(fixture)
        session.wait_ready()
        with self.assertRaisesRegex(runner.Protocol, "step-started for baseline-root"):
            session.step("quiescence-root")

    def test_the_startup_deadline_closes_input_and_stops(self):
        fixture = self.fixture("silent")
        original = runner.STARTUP_DEADLINE
        runner.STARTUP_DEADLINE = 1
        self.addCleanup(setattr, runner, "STARTUP_DEADLINE", original)
        session = self.session(fixture, manifest=b"x" * 600_000)  # more than a pipe holds
        started = time.monotonic()
        with self.assertRaises(runner.Stop) as raised:
            session.wait_ready()
        self.assertEqual(raised.exception.code, runner.EXIT_STOP)
        # The deadline plus the writer's poll interval, not its 5 s join.
        self.assertLess(time.monotonic() - started, 3)
        self.assertFalse(session.input_open)
        self.assertFalse(session.writer.is_alive())

    def test_cleanup_is_verified_only_by_a_terminal_session_ended(self):
        fixture = self.fixture("no-end")
        original = runner.STEP_DEADLINES["cleanup"], runner.END_MARGIN
        runner.STEP_DEADLINES["cleanup"], runner.END_MARGIN = 1, 1
        self.addCleanup(lambda: (runner.STEP_DEADLINES.__setitem__("cleanup", original[0]),
                                 setattr(runner, "END_MARGIN", original[1])))
        session = self.session(fixture)
        session.wait_ready()
        self.assertIsNone(session.finish(abort=False))

    def test_the_manifest_bytes_sent_are_the_bytes_digested(self):
        fixture = self.fixture()
        manifest = b'{"exact":"bytes"}'
        session = self.session(fixture, manifest)
        ready = session.wait_ready()
        self.assertEqual(ready["manifestDigest"], hashlib.sha256(manifest).hexdigest())


# MARK: Whole runs


class WholeRunTests(FixtureCase):
    def test_a_helper_already_gone_is_not_removed_again(self):
        fixture = self.fixture()
        fixture.host.helper = "notInstalled"
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        self.assertNotIn("helper remove", fixture.host.calls)
        self.assertIn("quit", fixture.host.calls)

    def test_a_refused_helper_removal_stops_the_session(self):
        fixture = self.fixture()
        fixture.host.refuse_remove = True
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the app refused to remove its helper", fixture.output)
        self.assertEqual(fixture.installed(), b"old-build")

    def test_a_passing_session(self):
        fixture = self.fixture()
        code = fixture.execute()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(fixture.installed(), b"reviewed-build")
        self.assertEqual(fixture.runner.replacement.leftovers(), [])
        calls = fixture.host.calls
        # The artifacts are verified before the helper is removed.
        self.assertLess(calls.index("codesign live app"), calls.index("helper remove"))
        resets = [i for i, name in enumerate(calls) if name == "sudo -k"]
        self.assertEqual(len(resets), 2)
        self.assertLess(calls.index("quit"), resets[0])
        self.assertLess(resets[1], calls.index("helper install"))
        self.assertLess(calls.index("helper install"), calls.index("status before F"))
        manifest = (fixture.run_dir / "manifest.json").read_bytes()
        self.assertEqual((fixture.run_dir / "manifest.sha256").read_text().split()[0],
                         hashlib.sha256(manifest).hexdigest())
        summary = json.loads((fixture.run_dir / "summary.json").read_text())
        self.assertEqual([(i["name"], i["grade"]) for i in summary["items"]],
                         [("lane root-cases", "pass"), ("app install", "pass"), ("helper approval", "pass"),
                          ("helper install", "pass"), ("restoration and cleanup", "pass")])
        details = {i["name"]: i["detail"] for i in summary["items"]}
        self.assertEqual(details["helper approval"], "approval asked: no")
        self.assertIn(fixture.runner.app_executable_sha, details["app install"])
        self.assertTrue((fixture.run_dir / "summary-share.txt").exists())
        self.assertIn("EXIT 0", fixture.output)

    # The re-approval measurement and the install items

    def approval_items(self, fixture):
        summary = json.loads((fixture.run_dir / "summary.json").read_text())
        return {i["name"]: (i["grade"], i["detail"]) for i in summary["items"]}

    def test_an_approval_granted_during_the_wait_is_recorded_with_its_wait(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (0, 42)
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["helper approval"], ("pass", "approval asked: yes, granted after 42 s"))
        self.assertEqual(items["helper install"], ("pass", "installed"))
        self.assertEqual(fixture.output.count("Approve Zeo VPN Bar in System Settings"), 1)

    def assert_verified_ending(self, fixture, items):
        # The session ran on to F, the final snapshot and cleanup.
        self.assertEqual(items["restoration and cleanup"], ("pass", "verified by the broker"))
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        for token in ("baseline-app", "quiescence-final", "snapshot-app", "cleanup"):
            self.assertIn(f'"step": "{token}"', events)
        self.assertNotIn("abort", " ".join(fixture.host.calls))
        self.assertEqual(fixture.runner.session.ended["outcome"], "completed")

    def test_the_approval_wait_outlasts_the_commands_own_timeout(self):
        # The command's own bound must answer first; the subprocess bound is
        # only for a command that does not.
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (0, 5)
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        args, timeout = fixture.host.zeovpn_calls["helper install wait"]
        cli_timeout = int(args[args.index("--timeout") + 1])
        self.assertGreaterEqual(timeout - cli_timeout, runner.HELPER_WAIT_MARGIN)
        self.assertGreaterEqual(runner.HELPER_WAIT_MARGIN, 60)

    def test_an_approval_that_times_out_is_partial_with_verified_restoration(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        self.assertEqual(fixture.execute(), runner.EXIT_PARTIAL, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["helper approval"], ("partial", "approval asked: yes, timed out after 15 minutes"))
        self.assertNotIn("helper install", items)
        self.assert_verified_ending(fixture, items)
        self.assertIn("stopped: the helper approval was not given", fixture.output)
        self.assertIn("note: at F: helper approvalRequired, launchd job absent", fixture.output)
        # The original app's backup is kept after an app-side failure.
        self.assertIn("the original app's backup is kept", fixture.output)
        self.assertNotEqual(fixture.runner.replacement.leftovers(), [])

    def test_a_failed_wait_after_the_approval_prompt_fails_the_install(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (5, 3)
        self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["helper approval"], ("fail", "approval asked: yes, then the wait exited 5"))
        self.assertEqual(items["helper install"], ("fail", "exit 5 (helper notInstalled, launchd job absent)"))
        self.assert_verified_ending(fixture, items)

    # After a removal the helper comes back paused (issue #31): resume it

    def paused(self):
        fixture = self.fixture()
        fixture.host.tools["paused install"] = True
        return fixture

    def test_a_paused_refusal_is_resumed_and_then_passes_on_a_fresh_ready(self):
        fixture = self.paused()
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["helper install"], ("pass", "refused as expected: the removal left the helper paused"))
        self.assertEqual(items["helper resume"], ("pass", "resumed (helper ready, launchd job present)"))
        self.assertEqual(items["helper approval"], ("pass", "approval asked: no"))
        self.assertEqual(fixture.host.zeovpn_calls["helper resume"][0], ["helper", "resume", "--json"])
        calls = fixture.host.calls
        self.assertLess(calls.index("helper resume"), calls.index("status (confirm ready)"))
        self.assertNotIn("helper install wait", calls)
        self.assertEqual(fixture.host.zeovpn_calls["status (confirm ready)"][0], ["status", "--refresh", "--json"])
        self.assert_verified_ending(fixture, items)

    def test_a_resume_answer_that_is_not_documented_is_unconfirmed(self):
        for status, json_override, text in (
                (75, None, "(exit 75; not a documented exit for this call)"),
                (None, None, "(timed out; not a documented exit for this call)"),
                (0, b"not json", "(exit 0; --json answer unreadable"),
                (0, json.dumps({"outcome": "ready", "helper": {"state": "ready", "text": "-"}}).encode(),
                 "--json answer: outcome 'ready', expected 'resumed'"),
                (0, json.dumps({"outcome": "resumed", "helper": {"state": "paused", "text": "-"}}).encode(),
                 "--json answer: helper state 'paused' with outcome 'resumed'"),
                (0, json.dumps({"outcome": "resumed", "helper": {"state": "ready", "text": "-"}, "x": 1}).encode(),
                 "--json answer: not an install result object"),
                (5, json.dumps({"outcome": "failed", "helper": {"state": "paused", "text": "-"}}).encode(),
                 "--json answer: outcome 'failed', expected 'refused'")):
            with self.subTest(status=status, answer=json_override):
                fixture = self.paused()
                fixture.host.tools["resume status"] = status
                if json_override is not None:
                    fixture.host.tools["helper resume json"] = json_override
                self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
                self.assertIn(text, fixture.output)
                self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence app-side-unconfirmed")

    def test_a_resume_the_fresh_read_does_not_confirm_is_unconfirmed(self):
        fixture = self.paused()
        fixture.host.before_status["status (confirm ready)"] = (
            lambda: setattr(fixture.host, "unread_helper", "paused"))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the helper resume outcome is unconfirmed (exit 0; helper paused, launchd job absent)",
                      fixture.output)

    def test_a_resume_answer_the_fresh_read_does_not_repeat_is_unconfirmed(self):
        # A settled refusal whose answer names another settled state.
        fixture = self.paused()
        fixture.host.tools["resume status"] = (5, "paused")
        fixture.host.tools["helper resume json"] = json.dumps(
            {"outcome": "refused", "helper": {"state": "removalNeedsAttention", "text": "-"}}).encode()
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("helper paused, launchd job absent, but the answer said removalNeedsAttention", fixture.output)

    def test_a_refused_or_failed_resume_on_a_settled_state_fails_with_verified_restoration(self):
        for status in (5, 2):
            with self.subTest(status=status):
                fixture = self.paused()
                fixture.host.tools["resume status"] = (status, "paused")
                self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
                items = self.approval_items(fixture)
                self.assertEqual(items["helper resume"], ("fail", f"exit {status} (helper paused, launchd job absent)"))
                self.assert_verified_ending(fixture, items)
                self.assertIn("note: at F: helper paused, launchd job absent", fixture.output)
                # An app-side failure: the original app's backup is kept.
                self.assertIn("stopped: helper resume failed", fixture.output)
                self.assertIn("the original app's backup is kept", fixture.output)

    def test_a_paused_helper_that_changes_after_a_failed_resume_stops(self):
        fixture = self.paused()
        fixture.host.tools["resume status"] = (5, "paused")
        fixture.host.before_status["status (helper at F)"] = (
            lambda: setattr(fixture.host, "unread_helper", "ready"))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the helper state changed between its grading and F", fixture.output)

    def test_a_paused_refusal_after_the_approval_wait_is_resumed_and_keeps_the_measurement(self):
        # Issue #31: the approval comes, then the helper restores the paused
        # mode the removal left, so the wait itself ends refused and paused.
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (5, 42, "paused")
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["helper approval"], ("pass", "approval asked: yes, granted after 42 s"))
        self.assertEqual(items["helper install"],
                         ("pass", "refused as expected after the approval: the removal left the helper paused"))
        self.assertEqual(items["helper resume"], ("pass", "resumed (helper ready, launchd job present)"))
        self.assertEqual(fixture.output.count("Approve Zeo VPN Bar in System Settings"), 1)
        calls = fixture.host.calls
        self.assertEqual(calls.count("helper install"), 1)
        self.assertEqual(calls.count("helper install wait"), 1)
        self.assertEqual(calls.count("helper resume"), 1)
        self.assertLess(calls.index("helper install wait"), calls.index("helper resume"))
        self.assertLess(calls.index("helper resume"), calls.index("status (confirm ready)"))
        self.assert_verified_ending(fixture, items)

    def test_only_a_paused_refusal_leads_to_resume(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5  # refused, notInstalled after the removal
        self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
        self.assertNotIn("helper resume", fixture.host.calls)

    def test_a_refusal_for_a_helper_not_responding_is_unconfirmed_not_a_failure(self):
        # Documented (exit 5, refused, notResponding), but not settled.
        fixture = self.fixture()
        fixture.host.tools["install status"] = (5, "notResponding")
        self.assertIsNone(runner.install_answer_problem(
            {"outcome": "refused", "helper": {"state": "notResponding", "text": "-"}, "message": "-"},
            "refused", None))
        self.assert_unconfirmed(fixture, "(exit 5; helper notResponding, launchd job absent)")

    def test_not_responding_after_an_approval_timeout_is_never_partial(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.before_status["status (confirm pending)"] = (
            lambda: setattr(fixture.host, "unread_helper", "notResponding"))
        self.assert_unconfirmed(fixture, "helper notResponding, launchd job absent")

    def test_not_responding_at_f_after_a_ready_grade_stops(self):
        fixture = self.fixture()
        fixture.host.before_status["status (helper at F)"] = (
            lambda: setattr(fixture.host, "unread_helper", "notResponding"))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("helper ready, launchd job present -> helper notResponding", fixture.output)
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence helper-state-changed")

    def test_a_failed_install_without_a_prompt_records_no_approval(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
        items = self.approval_items(fixture)
        self.assertNotIn("helper approval", items)
        self.assertEqual(items["helper install"], ("fail", "exit 5 (helper notInstalled, launchd job absent)"))
        self.assertEqual(items["app install"][0], "pass")
        self.assert_verified_ending(fixture, items)

    def test_an_app_that_exited_without_answering_fails_the_app_install(self):
        fixture = self.fixture()
        fixture.host.before_status["status after launch"] = lambda: setattr(fixture.host, "app_running", False)

        def sleep(seconds):
            fixture.host.clock_offset += seconds  # the 60 s answer wait passes at once

        fixture.host.sleep = sleep
        self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
        items = self.approval_items(fixture)
        self.assertEqual(items["app install"], ("fail", "installed, but the app exited without answering"))
        self.assertNotIn("helper install", fixture.host.calls)
        self.assert_verified_ending(fixture, items)
        self.assertIn("note: at F: app not running, process gone, launchd job absent", fixture.output)

    def exited_app(self):
        fixture = self.fixture()
        fixture.host.before_status["status after launch"] = lambda: setattr(fixture.host, "app_running", False)
        fixture.host.sleep = lambda seconds: setattr(fixture.host, "clock_offset", fixture.host.clock_offset + seconds)
        return fixture

    def test_an_exited_app_that_comes_back_before_f_stops(self):
        # Graded as exited with no process; a return is a change, never the
        # new baseline, whether it answers or only runs.
        def answers(host):
            host.app_running = True

        def runs(host):
            host.process_lingers = True

        for comes_back, now in ((answers, "helper notInstalled, launchd job absent"),
                                (runs, "app not running, process running, launchd job absent")):
            with self.subTest(now=now):
                fixture = self.exited_app()
                fixture.host.before_status["status before F"] = lambda: comes_back(fixture.host)
                self.assert_changed(fixture, "the helper state changed after it was graded: "
                                             f"app not running, process gone, launchd job absent -> {now}")
                events = (fixture.run_dir / "broker-events.jsonl").read_text()
                self.assertNotIn('"step": "baseline-app"', events)

    def test_an_exited_app_that_comes_back_at_f_is_not_a_new_baseline(self):
        fixture = self.exited_app()
        fixture.host.before_status["status (helper at F)"] = lambda: setattr(fixture.host, "app_running", True)
        self.assert_changed(fixture, "the helper state changed between its grading and F: "
                                     "app not running, process gone, launchd job absent -> helper notInstalled, launchd job absent")
        self.assertNotIn("note: at F:", fixture.output)

    def test_an_exited_app_that_comes_back_silently_is_never_verified_cleanup(self):
        # Only a process returns: no answer (exit 69), launchd unchanged.
        for when, text in (
                ("status (helper at F)", "the helper state changed between its grading and F: "
                 "app not running, process gone, launchd job absent -> "
                 "app not running, process running, launchd job absent"),
                ("status (helper at the final snapshot)", "the helper state changed between F and the final "
                 "snapshot: app not running, process gone, launchd job absent -> "
                 "app not running, process running, launchd job absent")):
            with self.subTest(when=when):
                fixture = self.exited_app()
                fixture.host.before_status[when] = lambda: setattr(fixture.host, "process_lingers", True)
                self.assert_changed(fixture, text)
                self.assertNotIn("restoration and cleanup", self.approval_items(fixture))

    def test_an_exited_app_with_an_unreadable_launchd_job_is_unconfirmed(self):
        fixture = self.exited_app()
        fixture.host.before_status["status (app not answering)"] = (
            lambda: setattr(fixture.host, "launchd_reading", 1))
        self.assert_unconfirmed(fixture, "the installed app exited, but its launchd job is unreadable")

    def test_an_unreadable_process_is_never_accepted_as_a_baseline(self):
        for when, text in (("status before F", "the app state before F is unreadable: "
                                                "launchd job absent, process unreadable"),
                           ("status (helper at F)", "the helper state at F is unreadable"),
                           ("status (helper at the final snapshot)", "the helper state changed between F and "
                            "the final snapshot: app not running, process gone, launchd job absent -> unreadable")):
            with self.subTest(when=when):
                fixture = self.exited_app()
                real = fixture.host.run
                reached = []
                fixture.host.before_status[when] = lambda: reached.append(True)

                def run(name, argv, timeout, **kwargs):
                    if name == "app process" and reached:
                        fixture.host.calls.append(name)
                        return runner.Call(name, 2, b"", b"", False, None)  # neither running nor none
                    return real(name, argv, timeout, **kwargs)

                fixture.host.run = run
                self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
                self.assertIn(text, fixture.output)
                self.assertNotIn("restoration and cleanup", self.approval_items(fixture))

    def test_a_launchd_job_that_disappears_between_grading_and_f_stops(self):
        # The helper token is unchanged; only launchd's job is gone.
        fixture = self.fixture()
        fixture.host.before_status["status before F"] = lambda: setattr(fixture.host, "launchd_reading", 113)
        self.assert_changed(fixture, "the helper state changed after it was graded: "
                                     "helper ready, launchd job present -> helper ready, launchd job absent")
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        self.assertNotIn('"step": "baseline-app"', events)

    def test_a_late_approval_after_f_is_a_restoration_difference(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.before_status["status (helper at the final snapshot)"] = (
            lambda: setattr(fixture.host, "helper", "ready"))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the helper state changed between F and the final snapshot: "
                      "helper approvalRequired, launchd job absent -> helper ready, launchd job present", fixture.output)
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        self.assertNotIn('"step": "cleanup"', events)  # aborted instead of a clean end
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence helper-state-changed")

    def test_approval_required_to_ready_with_the_launchd_job_present_keeps_the_evidence(self):
        # launchd shows the job both before and after, so only the runner sees the change.
        fixture = self.fixture()
        # From the app launch on (the removal before the lane must still verify).
        fixture.host.before_status["status after launch"] = lambda: setattr(fixture.host, "launchd_lingers", True)
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.before_status["status (helper at the final snapshot)"] = (
            lambda: setattr(fixture.host, "helper", "ready"))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("helper approvalRequired, launchd job present -> helper ready, launchd job present", fixture.output)
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence helper-state-changed")
        self.assertIn("recovery: bundle /stub/bundle", fixture.output)

    # Fresh helper reads: an approval the app has not read yet

    def assert_changed(self, fixture, text):
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn(text, fixture.output)
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence helper-state-changed")

    def late_approval(self, before):
        """An approval wait that times out, then an approval the app has not
        read when `before` runs: plain status still says approvalRequired."""
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.before_status[before] = lambda: setattr(fixture.host, "unread_helper", "ready")
        return fixture

    def test_an_unread_approval_is_seen_when_the_outcome_is_graded(self):
        # The stale-approval race: plain status would grade this PARTIAL.
        fixture = self.late_approval("status (confirm pending)")
        self.assert_unconfirmed(fixture, "unconfirmed (exit 4; helper ready, launchd job present)")
        self.assertNotIn("helper approval", {k: v for k, v in self.approval_items(fixture).items() if v[0] == "partial"})

    def test_an_unread_approval_between_grading_and_f_stops(self):
        fixture = self.late_approval("status before F")
        self.assert_changed(fixture, "the helper state changed after it was graded: "
                                     "helper approvalRequired, launchd job absent -> helper ready")
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        self.assertNotIn('"step": "baseline-app"', events)

    def test_an_unread_approval_at_f_is_not_a_new_baseline(self):
        fixture = self.late_approval("status (helper at F)")
        self.assert_changed(fixture, "the helper state changed between its grading and F: "
                                     "helper approvalRequired, launchd job absent -> helper ready, launchd job present")
        self.assertNotIn("note: at F:", fixture.output)

    def test_an_unread_approval_at_the_final_snapshot_stops(self):
        fixture = self.late_approval("status (helper at the final snapshot)")
        self.assert_changed(fixture, "the helper state changed between F and the final snapshot: "
                                     "helper approvalRequired, launchd job absent -> helper ready, launchd job present")

    def test_partial_needs_the_documented_timeout_and_a_fresh_approval_required(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        self.assertEqual(fixture.execute(), runner.EXIT_PARTIAL, fixture.output)
        self.assertEqual(fixture.host.zeovpn_calls["status (confirm pending)"][0], ["status", "--refresh", "--json"])

    def test_grading_before_f_at_f_and_the_final_snapshot_read_the_helper_afresh(self):
        fixture = self.fixture()
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        calls = fixture.host.zeovpn_calls
        for name in ("status (confirm ready)", "status before F", "status (helper at F)",
                     "status (helper at the final snapshot)"):
            self.assertEqual(calls[name][0], ["status", "--refresh", "--json"], name)
            # The tool waits 30 s for a fresh answer; the call must outlast it.
            self.assertGreater(calls[name][1], 30, name)
        self.assertEqual(calls["status before"][0], ["status", "--json"])

    def test_an_app_without_fresh_reads_leaves_the_outcome_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.refresh_supported = False
        self.assert_unconfirmed(fixture, "app unreadable")

    def test_a_fresh_read_that_times_out_leaves_the_outcome_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.before_status["status (confirm ready)"] = (
            lambda: setattr(fixture.host, "status_answer", (75, b"")))
        self.assert_unconfirmed(fixture, "(exit 0; app unreadable")

    def test_a_fresh_read_failure_state_is_graded_as_read(self):
        # The read reported the helper unreachable: not ready, so not a pass.
        fixture = self.fixture()
        fixture.host.before_status["status (confirm ready)"] = (
            lambda: setattr(fixture.host, "unread_helper", "unreachableOrUntrusted"))
        self.assert_unconfirmed(fixture, "helper unreachableOrUntrusted")

    # Unconfirmed app-side outcomes are exit 9 and keep the evidence

    def assert_unconfirmed(self, fixture, text):
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn(text, fixture.output)
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence app-side-unconfirmed")
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        self.assertNotIn('"step": "baseline-app"', events)  # no F after an unknown outcome

    def test_an_app_alive_but_silent_is_unconfirmed(self):
        fixture = self.fixture()

        def silent():
            fixture.host.app_running = False
            fixture.host.process_lingers = True

        fixture.host.before_status["status after launch"] = silent
        fixture.host.sleep = lambda seconds: setattr(fixture.host, "clock_offset", fixture.host.clock_offset + seconds)
        self.assert_unconfirmed(fixture, "did not answer within 60 s and its state is unconfirmed (process running)")

    def test_a_cli_timeout_during_the_approval_wait_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (None, 960)
        self.assert_unconfirmed(fixture, "the helper install outcome is unconfirmed (timed out; "
                                         "not a documented exit for this call)")
        self.assertIn("approval asked: yes, outcome unconfirmed", fixture.output)

    def test_a_cli_timeout_on_the_first_install_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = None
        self.assert_unconfirmed(fixture, "the helper install outcome is unconfirmed (timed out; "
                                         "not a documented exit for this call)")

    def test_an_exit_without_a_documented_install_meaning_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 75
        self.assert_unconfirmed(fixture, "the helper install outcome is unconfirmed (exit 75; not a documented exit for this call)")

    def test_exit_0_with_a_helper_that_is_not_ready_is_unconfirmed(self):
        fixture = self.fixture()
        # The answer says ready; the status read that should confirm it does not.
        fixture.host.tools["install status"] = (0, "notInstalled")
        fixture.host.tools["helper install json"] = install_json("ready", "ready")
        self.assert_unconfirmed(fixture, "(exit 0; helper notInstalled, launchd job absent)")

    def test_a_refusal_with_a_state_that_can_still_change_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = (5, "removing")
        self.assert_unconfirmed(fixture, "(exit 5; helper removing, launchd job absent)")

    def test_a_refusal_whose_launchd_job_disagrees_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.before_status["status after launch"] = lambda: setattr(fixture.host, "launchd_lingers", True)
        fixture.host.tools["install status"] = 5
        self.assert_unconfirmed(fixture, "(exit 5; helper notInstalled, launchd job present)")

    def test_a_timeout_whose_state_is_not_pending_approval_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900, "notInstalled")
        fixture.host.tools["helper install wait json"] = install_json("timedOut", "approvalRequired")
        self.assert_unconfirmed(fixture, "(exit 4; helper notInstalled, launchd job absent)")

    # The --json answer must be the documented one for the exit and the call

    def assert_answer_unconfirmed(self, fixture, text, waited):
        self.assert_unconfirmed(fixture, text)
        self.assertEqual("helper install wait" in fixture.host.calls, waited)

    def test_a_first_answer_that_is_not_json_never_leads_to_the_wait(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["helper install json"] = b"approval needed\n"
        self.assert_answer_unconfirmed(fixture, "(exit 4; --json answer unreadable", waited=False)

    def test_a_first_exit_4_with_another_outcome_never_leads_to_the_wait(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["helper install json"] = install_json("ready", "approvalRequired")
        self.assert_answer_unconfirmed(fixture, "(exit 4; --json answer: outcome 'ready', expected 'approvalRequired')",
                                       waited=False)

    def test_a_first_exit_4_with_another_state_never_leads_to_the_wait(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["helper install json"] = install_json("approvalRequired", "notInstalled")
        self.assert_answer_unconfirmed(
            fixture, "(exit 4; --json answer: helper state 'notInstalled' with outcome 'approvalRequired')", waited=False)

    def test_a_wait_exit_4_must_be_a_timeout(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.tools["helper install wait json"] = install_json("approvalRequired", "approvalRequired")
        self.assert_answer_unconfirmed(fixture, "(exit 4; --json answer: outcome 'approvalRequired', expected 'timedOut')",
                                       waited=True)

    def test_a_timeout_without_a_helper_state_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.tools["helper install wait json"] = b'{"outcome": "timedOut", "helper": null}'
        self.assert_answer_unconfirmed(fixture, "(exit 4; --json answer: no helper state)", waited=True)

    def test_exit_0_must_answer_ready_with_a_ready_helper(self):
        fixture = self.fixture()
        fixture.host.tools["helper install json"] = install_json("ready", "unreachableOrUntrusted")
        self.assert_answer_unconfirmed(
            fixture, "(exit 0; --json answer: helper state 'unreachableOrUntrusted' with outcome 'ready')", waited=False)

    def test_exit_5_must_answer_refused(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        fixture.host.tools["helper install json"] = install_json("failed", "notInstalled")
        self.assert_answer_unconfirmed(fixture, "(exit 5; --json answer: outcome 'failed', expected 'refused')",
                                       waited=False)

    def test_an_unknown_helper_state_token_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 2
        fixture.host.tools["helper install json"] = install_json("failed", "gone")
        self.assert_answer_unconfirmed(fixture, "(exit 2; --json answer: helper state 'gone' is not a known state)",
                                       waited=False)

    def test_an_answer_with_extra_or_duplicate_keys_is_unconfirmed(self):
        for answer, text in (
                (b'{"outcome": "ready", "helper": {"state": "ready", "text": "-"}, "extra": 1}',
                 "--json answer: not an install result object"),
                (b'{"outcome": "ready", "outcome": "ready", "helper": {"state": "ready", "text": "-"}}',
                 "--json answer unreadable (duplicate key 'outcome')"),
                (b'{"outcome": "ready", "helper": {"state": "ready", "text": "-", "x": 1}}',
                 "--json answer: no helper state"),
                (b"", "--json answer unreadable")):
            with self.subTest(answer=answer):
                fixture = self.fixture()
                fixture.host.tools["helper install json"] = answer
                self.assert_answer_unconfirmed(fixture, text, waited=False)

    def test_an_answer_state_the_status_read_does_not_repeat_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = (5, "notInstalled")
        # Not paused: a paused answer leads to the resume instead.
        fixture.host.tools["helper install json"] = install_json("refused", "incompatible")
        self.assert_answer_unconfirmed(
            fixture, "(exit 5; helper notInstalled, launchd job absent, but the answer said incompatible)", waited=False)

    def test_exit_0_without_the_launchd_job_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.before_status["status (confirm ready)"] = lambda: setattr(fixture.host, "launchd_reading", 113)
        self.assert_unconfirmed(fixture, "(exit 0; helper ready, launchd job absent)")

    def test_an_unreadable_launchd_job_after_a_documented_exit_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        fixture.host.before_status["status (confirm settled)"] = lambda: setattr(fixture.host, "launchd_reading", 1)
        self.assert_unconfirmed(fixture, "(exit 5; app answering, launchd job unreadable)")

    def test_a_later_cleanup_failure_keeps_the_reason_to_keep_the_evidence(self):
        fixture = self.fixture()
        fixture.host.tools["approval"] = True
        fixture.host.tools["approval wait"] = (4, 900)
        fixture.host.before_status["status (helper at the final snapshot)"] = (
            lambda: setattr(fixture.host, "helper", "ready"))

        def broken():
            raise RuntimeError("reap failed")

        fixture.host.recorder.reap_all = broken
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("cleanup step 'reap children' failed", fixture.output)
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence helper-state-changed")

    def test_an_unreadable_state_after_a_documented_exit_is_unconfirmed(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 2
        fixture.host.before_status["status (confirm settled)"] = (
            lambda: setattr(fixture.host, "status_answer", (None, b"")))
        self.assert_unconfirmed(fixture, "(exit 2; app unreadable")

    def test_an_unreadable_helper_state_at_f_stops(self):
        fixture = self.fixture()
        fixture.host.before_status["status (helper at F)"] = (
            lambda: setattr(fixture.host, "status_answer", (None, b"")))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the helper state at F is unreadable", fixture.output)

    def test_a_profile_owing_cleanup_after_an_app_side_failure_fails_before_f(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        fixture.host.before_status["status before F"] = lambda: setattr(fixture.host, "status_answer", (0, json.dumps(
            {"app": {"store": "ok", "helperText": "-", "helper": "notInstalled", "helperFresh": True},
             "profiles": [{"id": "1", "name": "Profile A", "state": "disconnected", "cleanup": "owed"}]}).encode()))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)  # aborted before F
        self.assertIn("a profile has an attempt or owes cleanup", fixture.output)

    def test_an_unreadable_app_before_f_after_an_app_side_failure_stops(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        fixture.host.before_status["status before F"] = (
            lambda: setattr(fixture.host, "status_answer", (None, b"")))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the app state before F is unreadable", fixture.output)

    def test_an_unreadable_launchd_job_at_f_stops(self):
        fixture = self.fixture()
        real = fixture.host.run
        at_f = []
        fixture.host.before_status["status (helper at F)"] = lambda: at_f.append(True)

        def run(name, argv, timeout, **kwargs):
            if name == "helper registration" and at_f:
                fixture.host.calls.append(name)
                return runner.Call(name, 1, b"", b"", False, None)  # neither loaded nor 113
            return real(name, argv, timeout, **kwargs)

        fixture.host.run = run
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("the helper state at F is unreadable", fixture.output)
        # Any exit-9 stop while the broker runs keeps its evidence.
        self.assertEqual(fixture.runner.session.ended["reason"], "abort keep-evidence runner-safety-stop")

    def test_no_lane_runs_after_an_app_side_failure(self):
        fixture = self.fixture()
        fixture.host.tools["install status"] = 5
        real_ready = runner.BrokerSession.wait_ready

        def ready_then_extend(session):
            real_ready(session)  # the broker's ready names the real itinerary
            session.itinerary.insert(session.itinerary.index("baseline-app"), "lane-extra")

        runner.BrokerSession.wait_ready = ready_then_extend
        self.addCleanup(setattr, runner.BrokerSession, "wait_ready", real_ready)
        code = fixture.execute()
        runner.BrokerSession.wait_ready = real_ready
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("lane-extra would run after an app-side failure", fixture.output)
        self.assertNotIn('"step": "lane-extra"', (fixture.run_dir / "broker-events.jsonl").read_text())

    def test_the_m1_itinerary_has_no_lane_after_the_install_wait(self):
        after = runner.M1_ITINERARY[runner.M1_ITINERARY.index("wait-install"):]
        self.assertEqual([t for t in after if t.startswith("lane-")], [])

    def test_a_session_that_ends_without_completing_is_not_verified(self):
        fixture = self.fixture("not-completed")
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("did not end with verified cleanup", fixture.output)

    def test_dropped_output_makes_the_lane_partial(self):
        fixture = self.fixture("dropped")
        self.assertEqual(fixture.execute(), runner.EXIT_PARTIAL, fixture.output)

    def test_a_broker_safety_stop_during_the_install_halts_mutations(self):
        fixture = self.fixture("safety-in-wait")
        fixture.host.tools["ditto app"] = lambda argv: (time.sleep(0.5), None)[1]
        code = fixture.execute()
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertEqual(fixture.installed(), b"old-build")
        self.assertEqual(fixture.host.renames, [])
        self.assertNotIn("open app", fixture.host.calls)
        self.assertNotIn("helper install", fixture.host.calls)
        summary = (fixture.run_dir / "summary.txt").read_text()
        self.assertIn("/stub/bundle", summary)

    def test_a_protocol_error_aborts_and_the_safety_stop_is_reported(self):
        fixture = self.fixture("wrong-token")
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)

    def test_sigint_becomes_an_abort_and_the_runner_waits_for_session_ended(self):
        fixture = self.fixture("slow-lane")
        # A shell may start this suite with SIGINT ignored; the runner must
        # restore whatever it found, so start from the interpreter's default.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        sent = []

        def interrupt():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                events = fixture.run_dir / "broker-events.jsonl"
                # The step-started event, not the itinerary in ready.
                if events.exists() and b'"step": "lane-root-cases"' in events.read_bytes():
                    break
                time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGINT)
            sent.append(time.monotonic())
            time.sleep(0.3)
            os.kill(os.getpid(), signal.SIGINT)  # a second one while ending is only reported

        thread = threading.Thread(target=interrupt)
        thread.start()
        code = fixture.execute()
        thread.join()
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("interrupted by SIGINT", fixture.output)
        self.assertIn("SIGINT ignored: the session is ending", fixture.output)
        self.assertGreaterEqual(time.monotonic() - sent[0], 0.9)  # waited for the final event
        self.assertEqual(fixture.runner.session.ended["outcome"], "ended")
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def interrupt_when(self, condition):
        """Sends SIGINT to this process once `condition()` holds (default
        handler installed for the run, restored afterwards)."""
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))

        def wait():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not condition():
                time.sleep(0.02)
            os.kill(os.getpid(), signal.SIGINT)

        thread = threading.Thread(target=wait)
        thread.start()
        self.addCleanup(thread.join)

    def test_an_interrupted_copy_is_reaped_before_the_rollback(self):
        for plant_foreign in (False, True):
            with self.subTest(plant_foreign=plant_foreign):
                fixture = self.fixture()
                fixture.host.real["ditto app"] = ["/bin/sleep", "30"]
                recorder = fixture.host.recorder
                seen = []
                self.interrupt_when(lambda: bool(recorder.active) and not seen.append(next(iter(recorder.active))))
                replacement = fixture.runner.replacement
                rollback = replacement.rollback
                alive_at_rollback = []

                def checked_rollback(reason):
                    try:
                        os.kill(seen[0], 0)
                        alive_at_rollback.append(True)
                    except ProcessLookupError:
                        alive_at_rollback.append(False)
                    if plant_foreign:
                        make_app(replacement.previous, b"foreign")
                    rollback(reason)

                replacement.rollback = checked_rollback
                started = time.monotonic()
                code = fixture.execute()
                self.assertLess(time.monotonic() - started, 15, fixture.output)
                self.assertEqual(alive_at_rollback, [False])
                self.assertIn("ditto app", recorder.interrupted)
                self.assertEqual(fixture.installed(), b"old-build")
                self.assertEqual(code, runner.EXIT_STOP)  # the broker cannot verify restoration mid-install
                if plant_foreign:
                    self.assertTrue(replacement.incomplete)
                    self.assertIn("could not be rolled back", fixture.output)
                    self.assertTrue(replacement.previous.exists())
                else:
                    self.assertEqual(replacement.state["phase"], "rolled-back")
                    self.assertEqual(replacement.leftovers(), [])

    def test_a_stop_seen_only_after_the_child_exits_still_ends_the_call(self):
        fixture = self.fixture()
        recorder = fixture.host.recorder
        polls = []

        def watch():
            polls.append(1)
            if len(polls) > 1:  # the first poll is before the child starts
                raise runner.Protocol("stop queued while the child ran")

        with self.assertRaises(runner.Protocol):
            recorder.run("quick", ["/usr/bin/true"], 30, watch=watch)
        self.assertEqual(recorder.interrupted, ["quick"])

    def test_the_broker_starts_without_the_callers_environment(self):
        real_popen, calls = subprocess.Popen, []
        runner.subprocess.Popen = lambda *args, **kwargs: calls.append((args, kwargs))
        try:
            runner.Host.launch_broker(None, Path("/x/broker"))
        finally:
            runner.subprocess.Popen = real_popen
        (args, kwargs), = calls
        self.assertEqual(args, (["/usr/bin/sudo", "--", "/x/broker"],))
        self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
        self.assertTrue(kwargs["close_fds"])

    def test_a_signal_while_a_child_starts_waits_until_it_can_be_reaped(self):
        fixture = self.fixture()
        recorder = fixture.host.recorder
        real_popen = subprocess.Popen
        started = []

        def popen_then_signal(*args, **kwargs):
            # The signal lands after the child exists but before it is registered.
            process = real_popen(*args, **kwargs)
            started.append(process.pid)
            self.assertTrue(recorder.spawning)
            fixture.runner.on_signal(signal.SIGINT, None)
            return process

        runner.subprocess.Popen = popen_then_signal
        self.addCleanup(setattr, runner.subprocess, "Popen", real_popen)
        with self.assertRaises(runner.Interrupted):
            recorder.run("slow", ["/bin/sleep", "30"], 60)
        runner.subprocess.Popen = real_popen
        with self.assertRaises(ProcessLookupError):
            os.kill(started[0], 0)  # killed and reaped, not left as a zombie
        self.assertEqual(recorder.active, {})
        self.assertEqual(recorder.interrupted, ["slow"])
        self.assertFalse(recorder.spawning)
        self.assertIsNone(recorder.pending)

    def test_a_broker_stop_ends_the_helper_approval_wait(self):
        fixture = self.fixture("late-safety")
        fixture.host.tools["approval"] = True
        fixture.host.real["helper install wait"] = ["/bin/sleep", "30"]
        started = time.monotonic()
        code = fixture.execute()
        self.assertLess(time.monotonic() - started, 15, fixture.output)
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("helper install wait", fixture.host.recorder.interrupted)
        self.assertEqual(fixture.host.recorder.active, {})
        # The app-side install may have gone on: its state is read, not assumed.
        self.assertIn("note: after interrupting helper install wait: helper", fixture.output)

    def test_a_broker_stop_during_the_resume_records_the_helper_state(self):
        fixture = self.fixture("late-safety")
        fixture.host.tools["paused install"] = True
        fixture.host.real["helper resume"] = ["/bin/sleep", "30"]
        started = time.monotonic()
        code = fixture.execute()
        self.assertLess(time.monotonic() - started, 15, fixture.output)
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("helper resume", fixture.host.recorder.interrupted)
        self.assertIn("note: after interrupting helper resume: helper", fixture.output)

    def test_a_failed_sudo_reset_stops_the_run(self):
        fixture = self.fixture()
        fixture.host.sudo_statuses = [1]
        self.assertEqual(fixture.execute(), runner.EXIT_STOP)
        self.assertIn("the sudo ticket before the launch is unknown", fixture.output)
        self.assertIsNone(fixture.runner.session)

    def test_a_failed_sudo_reset_after_ready_aborts_the_broker(self):
        fixture = self.fixture()
        fixture.host.sudo_statuses = [0, 1]
        self.assertEqual(fixture.execute(), runner.EXIT_STOP)
        self.assertIn("the sudo ticket after ready is unknown", fixture.output)
        session = fixture.runner.session
        self.assertIsNotNone(session.process.poll())  # input closed, the broker ended and was reaped
        self.assertEqual(fixture.host.calls.count("sudo -n true"), 3)  # before, after ready, after the cleanup
        # No step was sent after the failed reset.
        self.assertNotIn('"step": "quiescence-root"', (fixture.run_dir / "broker-events.jsonl").read_text())

    # Sudo ticket after a failed start

    def assert_ticket_cleared_after_failure(self, fixture):
        calls = fixture.host.calls
        self.assertEqual(calls.count("sudo -k"), 2, calls)  # before the launch, after the failed start
        self.assertEqual(calls.count("sudo -n true"), 2, calls)
        self.assertIn("note: sudo ticket: cleared", fixture.output)
        names = [c["name"] for c in fixture.host.recorder.calls]
        self.assertIn("sudo -n true (after a failed start)", names)

    def test_a_broker_refusal_clears_and_checks_the_ticket(self):
        fixture = self.fixture("refused")
        self.assertEqual(fixture.execute(), runner.EXIT_STOP)
        self.assert_ticket_cleared_after_failure(fixture)

    def test_a_digest_mismatch_clears_and_checks_the_ticket(self):
        fixture = self.fixture("wrong-digest")
        # Closing its input ends the stub cleanly, so the protocol error is a verified FAIL.
        self.assertEqual(fixture.execute(), runner.EXIT_FAIL, fixture.output)
        self.assertIn("ready names a different manifest digest", fixture.output)
        self.assert_ticket_cleared_after_failure(fixture)

    def test_sigint_during_the_handshake_clears_and_checks_the_ticket(self):
        fixture = self.fixture("hang-before-ready")
        self.interrupt_when(lambda: fixture.runner.session is not None)
        self.assertEqual(fixture.execute(), runner.EXIT_STOP)
        self.assertIn("interrupted by SIGINT", fixture.output)
        self.assert_ticket_cleared_after_failure(fixture)

    def test_a_ticket_still_valid_after_the_cleanup_is_exit_9(self):
        fixture = self.fixture("refused")
        fixture.host.sudo_checks = [1, 0]  # refused before the launch, accepted after the failed start
        self.assertEqual(fixture.execute(), runner.EXIT_STOP)
        self.assertIn("note: sudo ticket: unknown", fixture.output)
        self.assertIn("the sudo ticket after a failed start is unknown", fixture.output)

    # A broker stop queued during the last status read

    def test_a_stop_queued_during_the_final_status_read_keeps_the_original_app(self):
        fixture = self.fixture("stop-at-final-status")

        def wait_for_the_stop():
            deadline = time.monotonic() + 10
            while fixture.runner.session.ended is None and time.monotonic() < deadline:
                time.sleep(0.02)

        fixture.host.before_status["status before F"] = wait_for_the_stop
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        replacement = fixture.runner.replacement
        self.assertEqual((replacement.previous / runner.APP_EXECUTABLE).read_bytes(), b"old-build")
        self.assertNotIn("previousRemoved", replacement.state)

    # Pre-broker app-side operations, confirmed by their end state

    def test_a_removal_that_does_not_take_effect_is_unverified(self):
        for setting, fragment in (("remove_noop", "app: ready"), ("launchd_lingers", "launchd job: present")):
            with self.subTest(setting=setting):
                fixture = self.fixture()
                setattr(fixture.host, setting, True)
                self.assertEqual(fixture.execute(), runner.EXIT_STOP)
                self.assertIn("helper removal unverified", fixture.output)
                self.assertIn(fragment, fixture.output)
                self.assertNotIn("quit", fixture.host.calls)
                self.assertIsNone(fixture.runner.session)
                self.assertEqual(fixture.host.calls.count("status (removal check)"), runner.STATE_ATTEMPTS)

    def test_a_quit_that_does_not_take_effect_is_unverified(self):
        for setting, fragment in (("quit_noop", "app: answering"), ("process_lingers", "process: running")):
            with self.subTest(setting=setting):
                fixture = self.fixture()
                setattr(fixture.host, setting, True)
                self.assertEqual(fixture.execute(), runner.EXIT_STOP)
                self.assertIn("app quit unverified", fixture.output)
                self.assertIn(fragment, fixture.output)
                self.assertIsNone(fixture.runner.session)

    def test_an_interrupted_removal_is_verified_by_its_end_state(self):
        for app_finishes, expected in ((False, runner.EXIT_STOP), (True, runner.EXIT_FAIL)):
            with self.subTest(app_finishes=app_finishes):
                fixture = self.fixture()
                fixture.host.real["helper remove"] = ["/bin/sleep", "30"]
                recorder = fixture.host.recorder

                def removal_running():
                    if not recorder.active:
                        return False
                    if app_finishes:  # the app completes the removal its CLI no longer waits for
                        fixture.host.helper = "notInstalled"
                    return True

                self.interrupt_when(removal_running)
                self.assertEqual(fixture.execute(), expected, fixture.output)
                if app_finishes:
                    self.assertIn("note: after interrupting helper remove: helper notInstalled, no launchd job",
                                  fixture.output)
                else:
                    self.assertIn("(unverified)", fixture.output)
                    self.assertIn("helper remove interrupted and its end state is unverified", fixture.output)

    # The launched sudo is shut down before the ticket is cleared and checked

    def short_launch_waits(self):
        saved = runner.LAUNCH_EXIT_WAIT, runner.LAUNCH_TERM_WAIT, runner.LAUNCH_KILL_WAIT
        runner.LAUNCH_EXIT_WAIT, runner.LAUNCH_TERM_WAIT, runner.LAUNCH_KILL_WAIT = 1.5, 0.5, 0.5
        self.addCleanup(lambda: setattr(runner, "LAUNCH_EXIT_WAIT", saved[0]) or
                        setattr(runner, "LAUNCH_TERM_WAIT", saved[1]) or setattr(runner, "LAUNCH_KILL_WAIT", saved[2]))

    def kill_launched(self, fixture):
        def kill():
            for process in fixture.host.launched:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                for stream in (process.stdin, process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
        self.addCleanup(kill)

    def test_a_signal_while_sudo_is_launched_still_reaches_it(self):
        fixture = self.fixture("hang-before-ready")
        fixture.host.after_launch = lambda process: fixture.runner.on_signal(signal.SIGINT, None)
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("interrupted by SIGINT", fixture.output)
        self.assertIsNotNone(fixture.host.launched[0].poll())  # shut down and reaped
        self.assertEqual(fixture.host.resets_with_launch_alive, [False, False])
        self.assertIn("note: sudo ticket: cleared", fixture.output)

    def test_a_sudo_that_authenticates_late_is_cleared_after_it_exits(self):
        fixture = self.fixture("delayed-auth")
        self.short_launch_waits()
        self.kill_launched(fixture)
        self.interrupt_when(lambda: bool(fixture.host.launched))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        # The reset ran only after the stub sudo exited, so its ticket is gone.
        self.assertEqual(fixture.host.resets_with_launch_alive, [False, False])
        self.assertFalse(fixture.host.ticket_marker.exists())
        self.assertIn("note: sudo ticket: cleared", fixture.output)

    def test_a_sudo_that_ignores_sigterm_is_killed_before_the_probe(self):
        fixture = self.fixture("ignore-term")
        self.short_launch_waits()
        self.kill_launched(fixture)
        self.interrupt_when(lambda: bool(fixture.host.launched))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertEqual(fixture.host.signals, [signal.SIGTERM, signal.SIGKILL])
        self.assertEqual(fixture.host.launched[0].returncode, -signal.SIGKILL)
        self.assertEqual(fixture.host.resets_with_launch_alive, [False, False])
        self.assertIn("note: sudo ticket: cleared", fixture.output)

    def test_a_sudo_that_never_exits_leaves_the_ticket_unknown(self):
        fixture = self.fixture("never-exits")
        self.short_launch_waits()
        self.kill_launched(fixture)
        fixture.host.signals_blocked = True
        self.interrupt_when(lambda: bool(fixture.host.launched))
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertEqual(fixture.host.signals, [signal.SIGTERM, signal.SIGKILL])
        self.assertIn("note: sudo ticket: unknown", fixture.output)
        self.assertIn("did not exit after SIGKILL", fixture.output)

    # The failed-start cleanup always completes

    def test_a_signal_during_the_shutdown_does_not_cut_the_cleanup_short(self):
        fixture = self.fixture("wrong-digest-slow")
        self.interrupt_when(lambda: fixture.runner.session is not None and fixture.runner.session.stopping.is_set())
        code = fixture.execute()
        self.assertIn(code, (runner.EXIT_STOP, runner.EXIT_FAIL), fixture.output)
        self.assertIn("SIGINT ignored: the session is ending", fixture.output)
        self.assertIn("ready names a different manifest digest", fixture.output)
        self.assertEqual(fixture.host.resets_with_launch_alive, [False, False])
        self.assertEqual(fixture.host.calls.count("sudo -n true"), 2)
        self.assertIn("note: sudo ticket: cleared", fixture.output)

    def test_a_setup_failure_after_the_launch_still_shuts_down_and_probes(self):
        fixture = self.fixture("hang-before-ready")
        real = runner.os.set_blocking

        def failing(fd, blocking):
            raise OSError("set_blocking refused")

        runner.os.set_blocking = failing
        self.addCleanup(setattr, runner.os, "set_blocking", real)
        code = fixture.execute()
        runner.os.set_blocking = real
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("internal error: OSError('set_blocking refused')", fixture.output)
        self.assertNotIn("cleanup step", fixture.output)  # every step handled the partial session
        self.assertIsNotNone(fixture.host.launched[0].poll())  # shut down and reaped
        self.assertEqual(fixture.host.resets_with_launch_alive, [False, False])
        self.assertEqual(fixture.host.calls.count("sudo -n true"), 2)
        self.assertIn("note: sudo ticket: cleared", fixture.output)

    def test_a_failing_cleanup_step_still_runs_the_rest_and_leaves_the_ticket_unknown(self):
        fixture = self.fixture("refused")
        real = runner.BrokerSession.shutdown_launch

        def failing(session):
            real(session)
            raise RuntimeError("shutdown bookkeeping failed")

        runner.BrokerSession.shutdown_launch = failing
        self.addCleanup(setattr, runner.BrokerSession, "shutdown_launch", real)
        code = fixture.execute()
        runner.BrokerSession.shutdown_launch = real
        self.assertEqual(code, runner.EXIT_STOP)
        self.assertIn("shutting down the launched sudo failed", fixture.output)
        self.assertEqual(fixture.host.calls.count("sudo -n true"), 2)  # the probe still ran
        self.assertIn("note: sudo ticket: unknown", fixture.output)

    def test_a_cleanup_that_never_runs_leaves_the_ticket_unknown(self):
        fixture = self.fixture("refused")

        def broken(runner_self):
            raise RuntimeError("cleanup crashed before any step")

        real = runner.Runner.clean_up_failed_start
        runner.Runner.clean_up_failed_start = broken
        self.addCleanup(setattr, runner.Runner, "clean_up_failed_start", real)
        code = fixture.execute()
        runner.Runner.clean_up_failed_start = real
        self.assertEqual(code, runner.EXIT_STOP)
        # The pre-launch reset said cleared; once sudo may launch it is unknown.
        self.assertIn("note: sudo ticket: unknown", fixture.output)

    def test_a_failing_finalizer_step_does_not_skip_the_others(self):
        fixture = self.fixture("safety-in-wait")
        fixture.host.tools["ditto app"] = lambda argv: (time.sleep(0.5), None)[1]

        def failing(reason):
            raise RuntimeError("rollback crashed")

        fixture.runner.replacement.rollback = failing
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("cleanup step 'roll back the app' failed", fixture.output)
        self.assertIsNotNone(fixture.runner.session.process.poll())  # the session was still closed
        self.assertTrue((fixture.run_dir / "summary.txt").exists())

    def test_preflight_refusals_stop_before_any_change(self):
        for setup, fragment in (
            (lambda h: setattr(h, "euid", lambda: 0), "not root"),
            (lambda h: setattr(h, "open_tty", lambda: (_ for _ in ()).throw(OSError())), "terminal"),
            (lambda h: h.tools.__setitem__("git rev-parse", (0, b"b" * 40 + b"\n")), "reviewed SHA"),
            (lambda h: h.tools.__setitem__("git status", (0, b" M x\n")), "not clean"),
            (lambda h: h.tools.__setitem__("pgrep openconnect", (0, b"1\n")), "openconnect"),
            (lambda h: h.tools.__setitem__("console lock", (0, ioreg("Yes"))), "unlocked"),
            (lambda h: h.tools.__setitem__("console lock", (1, b"")), "unlocked"),
            (lambda h: h.tools.__setitem__("console lock", (0, b"ioreg: can't open file\n")), "unlocked"),
        ):
            with self.subTest(fragment=fragment):
                fixture = self.fixture()
                setup(fixture.host)
                self.assertEqual(fixture.execute(), runner.EXIT_STOP)
                self.assertIn(fragment, fixture.output)
                self.assertNotIn("helper remove", fixture.host.calls)
                self.assertEqual(fixture.installed(), b"old-build")

    def test_secret_like_lines_are_reported_and_redacted_only_in_the_share_copy(self):
        fixture = self.fixture()
        fixture.execute()
        (fixture.run_dir / "calls" / "999-note.out").write_bytes(b"password=hunter2\n")
        text = runner.write_summary(fixture.run_dir, fixture.runner.args, [("x", "pass", "token: abc123")], None, 0, None)
        self.assertIn("token: abc123", text)
        self.assertIn("999-note.out", text)
        share = (fixture.run_dir / "summary-share.txt").read_text()
        self.assertNotIn("abc123", share)
        self.assertEqual((fixture.run_dir / "calls" / "999-note.out").read_bytes(), b"password=hunter2\n")


# MARK: Fixture phase (PRD #19's gateways)


class FixtureStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "state"
        self.directory.mkdir(mode=0o700)
        self.directory.chmod(0o700)
        self.path = self.directory / runner.FIXTURE_STATE_FILE

    def write(self, data, mode=0o600):
        self.path.unlink(missing_ok=True)
        self.path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        self.path.chmod(mode)

    def refused(self, fragment, directory=None):
        with self.assertRaises(runner.FixtureFailed) as raised:
            runner.read_fixture_state(directory or self.directory, os.getuid())
        self.assertIn(fragment, str(raised.exception))

    def test_reads_both_ids(self):
        self.write({"profileA": ID_A, "profileB": ID_B})
        self.assertEqual(runner.read_fixture_state(self.directory, os.getuid()), {"A": ID_A, "B": ID_B})

    def test_a_missing_directory_or_file_names_the_setup(self):
        self.refused("Scripts/setup-live-fixtures", self.directory / "absent")
        self.refused("run Scripts/setup-live-fixtures")

    def test_refuses_a_directory_that_is_not_private_or_is_a_link(self):
        self.write({"profileA": ID_A, "profileB": ID_B})
        self.directory.chmod(0o755)
        self.refused("mode 0700")
        self.directory.chmod(0o700)
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.directory)
        self.refused("could not be opened", link)

    def test_refuses_a_file_that_is_not_private_regular_and_small(self):
        self.write({"profileA": ID_A, "profileB": ID_B}, mode=0o644)
        self.refused("private regular file")
        self.write({"profileA": ID_A, "profileB": ID_B})
        os.link(self.path, self.directory / "second")
        self.refused("private regular file")
        (self.directory / "second").unlink()
        self.write(b"{" + b" " * 4096 + b"}")
        self.refused("private regular file")
        target = self.directory / "target"
        target.write_text("{}")
        self.path.unlink()
        self.path.symlink_to(target)
        self.refused("could not be opened")

    def test_refuses_anything_but_exactly_two_distinct_ids(self):
        for value, fragment in [
            (b'{"profileA":"%s","profileA":"%s"}' % (ID_A.encode(), ID_B.encode()), "not one JSON object"),
            (b"[]", "exactly profileA and profileB"),
            (b"\xff", "not one JSON object"),
            ({"profileA": ID_A}, "exactly profileA and profileB"),
            ({"profileA": ID_A, "profileB": ID_B, "extra": ID_A}, "exactly profileA and profileB"),
            ({"profileA": ID_A, "profileB": "--json"}, "profileB is not a profile ID"),
            ({"profileA": 1, "profileB": ID_B}, "profileA is not a profile ID"),
            ({"profileA": ID_A, "profileB": ID_A.upper()}, "one profile for both slots"),
        ]:
            with self.subTest(value=value):
                self.write(value)
                self.refused(fragment)


class FixturePhaseTests(FixtureCase):
    def run_all(self, scenario="pass", setup=None):
        fixture = self.fixture(phases="all")
        fixture.host.fixture_scenario = scenario
        if setup is not None:
            setup(fixture)
        code = fixture.execute()
        return fixture, code

    def assert_restored(self, fixture):
        items = fixture.items()
        self.assertEqual(items["restoration and cleanup"], ("pass", "verified by the broker"))
        events = (fixture.run_dir / "broker-events.jsonl").read_text()
        for token in ("wait-fixture-checks", "quiescence-final", "snapshot-app", "cleanup"):
            self.assertIn(f'"step": "{token}"', events)

    def assert_no_connect(self, fixture):
        self.assertFalse([name for name in fixture.host.calls if name.startswith(("connect", "disconnect"))])

    def test_the_itinerary_adds_the_fixture_wait_only_for_all(self):
        self.assertNotIn("wait-fixture-checks", runner.itinerary("root,helper"))
        steps = runner.itinerary("all")
        self.assertEqual(steps[steps.index("baseline-app") + 1], "wait-fixture-checks")
        self.assertEqual(len(steps), len(runner.M1_ITINERARY) + 1)

    def test_a_passing_fixture_phase(self):
        fixture, code = self.run_all()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        items = fixture.items()
        self.assertEqual(items["fixture profiles"][0], "pass")
        self.assertIn(ID_A, items["fixture profiles"][1])
        self.assertEqual(items["fixture stop"], ("pass", "stopped on end of input"))
        self.assert_restored(fixture)
        calls = fixture.host.calls
        # Started after F, revalidated, stopped before the final snapshot.
        self.assertLess(calls.index("status (helper at F)"), calls.index("gateway fixture"))
        self.assertLess(calls.index("gateway fixture"), calls.index("profile show A"))
        self.assertLess(calls.index("profile show B"), calls.index("status (helper at the final snapshot)"))
        self.assertEqual(fixture.host.zeovpn_calls["profile show A"][0], ["profile", "show", "--json", ID_A])
        self.assertEqual(fixture.host.zeovpn_calls["profile show B"][0], ["profile", "show", "--json", ID_B])
        copy = fixture.run_dir / "fixture-bin" / "ZeoVPNPrivilegedGatewayFixture"
        self.assertEqual(fixture.host.fixture_argv, [str(copy), "--serve-live", str(fixture.state_dir),
                                                     "--stop-on-eof"])
        self.assertEqual(fixture.host.fixture_ran, b"ZeoVPNPrivilegedGatewayFixture")
        # The copy is not evidence: it is gone once the fixture has stopped.
        self.assertFalse((fixture.run_dir / "fixture-bin").exists())
        log = (fixture.run_dir / "gateway-fixture.jsonl").read_text().splitlines()
        self.assertEqual(len(log), 3)
        record = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "gateway fixture"]
        self.assertEqual((record[0]["status"], record[0]["stopped"], record[0]["forced"]), (0, "end-of-input", None))
        self.assertEqual(fixture.host.recorder.active, {})

    def test_root_helper_runs_no_fixture_phase(self):
        fixture = self.fixture()
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assertNotIn("fixture profiles", fixture.items())

    def test_a_missing_state_file_fails_the_phase_without_starting_the_fixture(self):
        fixture, code = self.run_all(setup=lambda f: (f.state_dir / runner.FIXTURE_STATE_FILE).unlink())
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        grade, detail = fixture.items()["fixture phase"]
        self.assertEqual(grade, "fail")
        self.assertIn("run Scripts/setup-live-fixtures", detail)
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assertNotIn("profile show A", fixture.host.calls)
        self.assert_restored(fixture)

    def test_a_fixture_executable_that_differs_from_the_manifest_is_never_started(self):
        def change(fixture):
            original = fixture.runner.artifacts_ready

            def tampered():
                original()
                fixture.runner.artifacts.fixture.write_bytes(b"changed")
            fixture.runner.artifacts_ready = tampered
        fixture, code = self.run_all(setup=change)
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertEqual(fixture.items()["fixture phase"], ("fail", "the fixture executable differs from the manifest"))
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assert_restored(fixture)

    def mismatch(self, slot, status=0, fragment=None, **changes):
        def setup(fixture):
            profile_id = {"A": ID_A, "B": ID_B}[slot]
            fixture.host.profile_answers[slot] = (status, profile_settings(profile_id, slot, **changes))
        fixture, code = self.run_all(setup=setup)
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        grade, detail = fixture.items()["fixture phase"]
        self.assertEqual(grade, "fail")
        self.assertIn(fragment, detail)
        # Revalidation fails with no connect, and the fixture is still stopped.
        self.assert_no_connect(fixture)
        self.assertEqual(fixture.items()["fixture stop"][0], "pass")
        self.assert_restored(fixture)
        return detail

    def test_each_profile_difference_is_named_and_nothing_connects(self):
        cases = [
            ("A", {"endpoints": [{"host": runner.FIXTURE_HOST, "port": "18444"}]}, "slot A: endpoint differ"),
            ("A", {"endpoints": [{"host": "localhost", "port": "18443"}]}, "slot A: endpoint differ"),
            ("B", {"username": "someone"}, "slot B: username differ"),
            ("B", {"serverPins": [PIN_A]}, "slot B: pin differ"),
            ("B", {"serverPins": [PIN_B, PIN_A]}, "slot B: pin differ"),
            ("A", {"name": "Fixture Gateway B"}, "slot A: name differ"),
            ("A", {"engineProtocol": "globalProtect"}, "slot A: protocol differ"),
            ("A", {"authGroup": "staff"}, "slot A: group differ"),
            ("A", {"gpEntry": "gateway"}, "slot A: gp-entry differ"),
            ("A", {"id": ID_B}, "slot A: id differ"),
        ]
        for slot, changes, fragment in cases:
            with self.subTest(changes=changes):
                self.mismatch(slot, fragment=fragment, **changes)

    def test_a_missing_profile_or_a_failed_show_is_named(self):
        self.mismatch("B", status=65, fragment=f"slot B: no profile {ID_B}")
        self.mismatch("A", status=76, fragment="slot A: profile show exit 76")

    def test_an_answer_with_an_unknown_key_or_bad_json_fails(self):
        def unknown(fixture):
            fixture.host.profile_answers["A"] = (0, dict(profile_settings(ID_A, "A"), password="x"))
        fixture, code = self.run_all(setup=unknown)
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("slot A: profile show answered an unexpected shape", fixture.items()["fixture phase"][1])

        def duplicate(fixture):
            fixture.host.profile_answers["B"] = (0, b'{"id":"x","id":"y"}')
        fixture, code = self.run_all(setup=duplicate)
        self.assertIn("slot B: profile show answered an unexpected shape", fixture.items()["fixture phase"][1])
        self.assert_no_connect(fixture)

    def fixture_failure(self, scenario, fragment):
        fixture, code = self.run_all(scenario)
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        grade, detail = fixture.items()["fixture phase"]
        self.assertEqual(grade, "fail")
        self.assertIn(fragment, detail)
        self.assertNotIn("profile show A", fixture.host.calls)
        self.assertEqual(fixture.host.recorder.active, {})
        self.assert_restored(fixture)
        return fixture

    def test_a_fixture_that_refuses_or_ends_before_ready_fails(self):
        fixture = self.fixture_failure("refuse", "the fixture refused to start (port-unavailable)")
        self.assertIn("exit 69", fixture.items()["fixture stop"][1])
        self.fixture_failure("exit-early", "the fixture ended before it was ready")

    def test_unexpected_readiness_lines_fail(self):
        self.fixture_failure("wrong-port", "an unexpected fixture readiness line")
        self.fixture_failure("duplicate-slot", "an unexpected fixture readiness line")
        self.fixture_failure("long-line", "over 1 KiB")

    def test_a_fixture_that_is_never_ready_is_stopped(self):
        previous = runner.FIXTURE_READY_DEADLINE
        runner.FIXTURE_READY_DEADLINE = 1
        self.addCleanup(setattr, runner, "FIXTURE_READY_DEADLINE", previous)
        fixture = self.fixture_failure("never-ready", "not ready within 1 s")
        self.assertIn("stopped line missing", fixture.items()["fixture stop"][1])

    def test_a_fixture_that_ignores_end_of_input_needs_sigterm_and_fails_its_stop(self):
        previous = runner.FIXTURE_STOP_WAIT
        runner.FIXTURE_STOP_WAIT = 1
        self.addCleanup(setattr, runner, "FIXTURE_STOP_WAIT", previous)
        fixture, code = self.run_all("ignore-eof")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertEqual(fixture.items()["fixture profiles"][0], "pass")
        grade, detail = fixture.items()["fixture stop"]
        self.assertEqual(grade, "fail")
        self.assertIn("it needed SIGTERM to stop", detail)
        self.assertIn("stopped line requested", detail)
        self.assert_restored(fixture)

    def test_a_fixture_that_exits_non_zero_fails_its_stop(self):
        fixture, code = self.run_all("bad-exit")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("exit 70", fixture.items()["fixture stop"][1])

    def test_the_private_copy_runs_whatever_happens_to_the_source(self):
        def replace_source(fixture):
            def swap(argv):
                source = fixture.lane_bin / "ZeoVPNPrivilegedGatewayFixture"
                source.unlink()
                source.write_bytes(b"replaced after the copy")
            fixture.host.before_fixture = swap
        fixture, code = self.run_all(setup=replace_source)
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertTrue(fixture.host.fixture_argv[0].startswith(str(fixture.run_dir) + "/"))
        self.assertEqual(fixture.host.fixture_ran, b"ZeoVPNPrivilegedGatewayFixture")

    def test_the_copy_is_what_is_verified(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        source = root / "fixture"
        source.write_bytes(b"bad")
        expected = hashlib.sha256(b"good").hexdigest()
        real = runner.digest_file

        def digest(path):
            # The source turns good after the copy: only the copy may count.
            source.write_bytes(b"good")
            return real(path)
        runner.digest_file = digest
        self.addCleanup(setattr, runner, "digest_file", real)
        with self.assertRaises(runner.FixtureFailed):
            runner.private_copy(source, root / "copy", expected)
        runner.digest_file = real
        source.write_bytes(b"good")
        copy = runner.private_copy(source, root / "copy2", expected)
        self.assertEqual(copy.read_bytes(), b"good")
        self.assertEqual(stat_mode(copy.parent), 0o700)
        self.assertEqual(stat_mode(copy), 0o500)

    def test_a_symlinked_source_is_never_copied(self):
        def link(fixture):
            original = fixture.runner.artifacts_ready

            def linked():
                original()
                source = fixture.runner.artifacts.fixture
                target = source.with_name("elsewhere")
                source.rename(target)
                source.symlink_to(target)
            fixture.runner.artifacts_ready = linked
        fixture, code = self.run_all(setup=link)
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("could not be opened", fixture.items()["fixture phase"][1])
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assertFalse((fixture.run_dir / "fixture-bin").exists())

    def test_an_interrupt_during_the_phase_stops_the_fixture_with_bounded_waits(self):
        def interrupt(fixture):
            def raising(ids, pins):
                raise runner.Interrupted("SIGINT")
            fixture.runner.revalidate_profiles = raising
        fixture, code = self.run_all(setup=interrupt)
        # The broker is aborted (the stub answers with a safety stop).
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("(after: interrupted by SIGINT)", fixture.output)
        record = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "gateway fixture"]
        self.assertEqual((record[0]["status"], record[0]["stopped"]), (0, "end-of-input"))
        self.assertEqual(fixture.host.recorder.active, {})
        self.assertFalse((fixture.run_dir / "fixture-bin").exists())

    def test_a_fixture_that_cannot_be_reaped_is_exit_9_and_never_waited_on_without_a_bound(self):
        previous = runner.FIXTURE_STOP_WAIT
        runner.FIXTURE_STOP_WAIT = 0.2
        self.addCleanup(setattr, runner, "FIXTURE_STOP_WAIT", previous)
        fixture = self.fixture(phases="all")
        fixture.host.fixture_scenario = "unreapable"
        self.addCleanup(lambda: fixture.host.unreapable and fixture.host.unreapable.real.wait())
        seen = []
        reap_all = fixture.host.recorder.reap_all

        def recording():
            seen.append(dict(fixture.host.recorder.active))
            reap_all()
        fixture.host.recorder.reap_all = recording
        code = fixture.execute()
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("the fixture gateways could not be stopped", fixture.output)
        # Released by the bounded stop, so reap_all never waits on it.
        self.assertEqual(len(seen), 1)
        self.assertNotIn(fixture.host.unreapable.pid, seen[0])
        record = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "gateway fixture"]
        self.assertEqual((record[0]["status"], record[0]["forced"]), (None, "SIGKILL"))

    def test_an_interrupt_with_an_unreapable_fixture_is_exit_9(self):
        previous = runner.FIXTURE_STOP_WAIT
        runner.FIXTURE_STOP_WAIT = 0.2
        self.addCleanup(setattr, runner, "FIXTURE_STOP_WAIT", previous)
        fixture = self.fixture(phases="all")
        fixture.host.fixture_scenario = "unreapable"
        self.addCleanup(lambda: fixture.host.unreapable and fixture.host.unreapable.real.wait())

        def raising(ids, pins):
            raise runner.Interrupted("SIGTERM")
        fixture.runner.revalidate_profiles = raising
        code = fixture.execute()
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("could not be stopped (after: SIGTERM)", fixture.output)
        self.assertNotIn(fixture.host.unreapable.pid, fixture.host.recorder.active)

    def signal_during_stop(self, scenario, number=signal.SIGINT):
        """Sends `number` to this process 0.3 s into the fixture's stop, so it
        lands in the end-of-input wait of a fixture that ignores end of input."""
        previous = runner.FIXTURE_STOP_WAIT
        runner.FIXTURE_STOP_WAIT = 1
        self.addCleanup(setattr, runner, "FIXTURE_STOP_WAIT", previous)
        real_stop = runner.GatewayFixture.stop
        self.addCleanup(setattr, runner.GatewayFixture, "stop", real_stop)
        sent = []

        def stop(fixture_self):
            timer = threading.Timer(0.3, lambda: (sent.append(number), os.kill(os.getpid(), number)))
            timer.start()
            try:
                return real_stop(fixture_self)
            finally:
                timer.join()
        runner.GatewayFixture.stop = stop
        fixture = self.fixture(phases="all")
        fixture.host.fixture_scenario = scenario
        if scenario == "unreapable":
            self.addCleanup(lambda: fixture.host.unreapable and fixture.host.unreapable.real.wait())
        code = fixture.execute()
        self.assertEqual(sent, [number])
        return fixture, code

    def test_a_signal_in_the_end_of_input_wait_still_completes_the_bounded_stop(self):
        fixture, code = self.signal_during_stop("ignore-eof")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("(after: interrupted by SIGINT)", fixture.output)
        record = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "gateway fixture"]
        # SIGTERM was still sent after the interrupted end-of-input wait, and it ended the fixture.
        self.assertEqual((record[0]["status"], record[0]["forced"], record[0]["stopped"]), (0, "SIGTERM", "requested"))
        self.assertEqual(fixture.items()["fixture stop"][0], "fail")
        self.assertEqual(fixture.host.recorder.active, {})
        self.assertIsNone(fixture.host.recorder.pending)
        self.assertFalse(fixture.host.recorder.deferring)

    def test_a_signal_during_the_stop_of_an_unreapable_fixture_is_exit_9(self):
        fixture, code = self.signal_during_stop("unreapable", signal.SIGTERM)
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("could not be stopped (after: interrupted by SIGTERM)", fixture.output)
        record = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "gateway fixture"]
        self.assertEqual((record[0]["status"], record[0]["forced"]), (None, "SIGKILL"))

    def test_output_after_readiness_is_validated(self):
        for scenario, fragment in [("ready-again", "an unexpected fixture readiness line"),
                                   ("unknown-event", "an unexpected fixture event line"),
                                   ("after-stopped", "a fixture output line after its stopped line")]:
            with self.subTest(scenario=scenario):
                fixture, code = self.run_all(scenario)
                self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
                details = " ".join(detail for _, detail in fixture.items().values())
                self.assertIn(fragment, details)
                self.assert_restored(fixture)

    def test_fixed_slot_events_after_readiness_pass(self):
        fixture, code = self.run_all("events")
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(fixture.items()["fixture stop"], ("pass", "stopped on end of input"))

    def test_the_validator_orders_lines(self):
        fixture = runner.GatewayFixture(None, Path("/x"), Path("/y"), Path("/z"))
        ready_a = {"event": "ready", "pin": PIN_A, "port": 18443, "slot": "A"}
        ready_b = {"event": "ready", "pin": PIN_B, "port": 18444, "slot": "B"}
        self.assertFalse(fixture.validate({"event": "login-accepted", "slot": "A"}))  # before ready
        fixture = runner.GatewayFixture(None, Path("/x"), Path("/y"), Path("/z"))
        self.assertTrue(fixture.validate(ready_a))
        self.assertFalse(fixture.validate({"caseID": "desktop-gateway", "reason": "late", "status": "fail"}))
        fixture = runner.GatewayFixture(None, Path("/x"), Path("/y"), Path("/z"))
        for line in (ready_a, ready_b, {"event": "tunnel-open", "slot": "B"}):
            self.assertTrue(fixture.validate(line))
        self.assertFalse(fixture.validate({"event": "tunnel-open", "slot": "C"}))
        self.assertFalse(fixture.validate({"event": "stopped", "reason": "bored"}))
        self.assertTrue(fixture.validate({"event": "stopped", "reason": "requested"}))
        self.assertFalse(fixture.validate({"event": "stopped", "reason": "requested"}))
        self.assertEqual(fixture.problem, "an unexpected fixture event line")  # the first problem is kept

    def test_an_app_side_failure_skips_the_phase(self):
        def approval_timeout(fixture):
            fixture.host.tools["approval"] = True
            fixture.host.tools["approval wait"] = (4, 900)
        fixture, code = self.run_all(setup=approval_timeout)
        self.assertEqual(code, runner.EXIT_PARTIAL, fixture.output)
        self.assertEqual(fixture.items()["fixture phase"], ("skipped", "after an app-side failure"))
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assert_restored(fixture)

    def test_the_state_directory_override_is_used(self):
        def override(fixture):
            other = fixture.host.home / "other"
            other.mkdir(mode=0o700)
            other.chmod(0o700)
            (fixture.state_dir / runner.FIXTURE_STATE_FILE).rename(other / runner.FIXTURE_STATE_FILE)
            fixture.runner.args.fixture_state = str(other)
        fixture, code = self.run_all(setup=override)
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(fixture.host.fixture_argv[2], str(fixture.host.home / "other"))


class CheckTests(FixtureCase):
    CHECKS = ["check A: connects with no input", "check B: needs input, cancelled", "check two at once",
              "check quit while waiting"]

    def setUp(self):
        for name, value in (("NETWORK_SETTLE", 2), ("CHECK_NOTICE_WAIT", 0.5), ("CHECK_INPUT_WAIT", 2),
                            ("CHECK_TOOL_EXIT", 2), ("TOOL_STOP_WAIT", 0.3), ("APP_RELAUNCH", 2),
                            ("CHECK_CONNECT", 2)):
            self.addCleanup(setattr, runner, name, getattr(runner, name))
            setattr(runner, name, value)

    def run_checks(self, *faults, setup=None):
        fixture = self.fixture(phases="all")
        fixture.host.app.faults.update(faults)
        if setup is not None:
            setup(fixture)
        code = fixture.execute()
        return fixture, code, fixture.items()

    def records(self, fixture, name):
        return [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == name]

    def assert_after(self, items, failed, fragment):
        """The failed check names `fragment`; later checks are skipped; the
        teardown, leases, fixture stop and restoration still ran."""
        self.assertEqual(items[failed][0], "fail", items)
        self.assertIn(fragment, items[failed][1])
        for name in self.CHECKS[self.CHECKS.index(failed) + 1:]:
            self.assertEqual(items[name][0], "skipped")
        for name in ("fixture teardown", "check leases", "fixture stop", "restoration and cleanup"):
            self.assertIn(name, items)

    def assert_stopped(self, fixture, code, fragment):
        """Exit 9 with the reason; the fixture and every tool were still stopped."""
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn(fragment, fixture.output)
        self.assertEqual([c["status"] for c in self.records(fixture, "gateway fixture")], [0])
        self.assertEqual(fixture.host.recorder.active, {})

    def test_every_check_passes_in_order(self):
        fixture, code, items = self.run_checks()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        for name in self.CHECKS + ["fixture teardown", "check leases", "fixture stop"]:
            self.assertEqual(items[name][0], "pass", (name, items[name]))
        names = list(items)
        self.assertLess(names.index("fixture profiles"), names.index(self.CHECKS[0]))
        self.assertLess(names.index("check leases"), names.index("fixture stop"))
        calls = fixture.host.calls
        # Every connect is tracked and every disconnect names its attempt.
        self.assertFalse([n for n in fixture.host.zeovpn_calls if n.startswith(("connect ", "disconnect "))
                          and not n.startswith("disconnect --attempt")])
        quit_args = fixture.host.zeovpn_calls["quit --expect-attempt"][0]
        self.assertEqual(quit_args[:3], ["quit", "--json", "--expect-attempt"])
        self.assertLess(calls.index("quit --expect-attempt"), calls.index("open app (relaunch)"))
        # Each connect was preceded by a profile check of its slot.
        self.assertEqual(calls.count("profile show A"), 1 + 2)
        self.assertEqual(calls.count("profile show B"), 1 + 3)
        self.assertEqual(sum(1 for c in json.loads((fixture.run_dir / "calls.json").read_text())
                             if c.get("background")), 6)  # A, B, A and B, then B and the follow
        self.assertEqual(fixture.host.recorder.active, {})
        self.assertEqual(fixture.runner.owned, {})
        self.assertEqual(json.loads((fixture.run_dir / "summary.json").read_text())["secretHits"], [])
        # The follow's lines can name any profile: only its exit is kept.
        follow = [c for c in json.loads((fixture.run_dir / "calls.json").read_text()) if c["name"] == "logs --follow"]
        self.assertEqual((follow[0]["argv"][1:], follow[0]["status"]), (["(private)"], 0))
        self.assertFalse(list((fixture.run_dir / "calls").glob("*logs_--follow*")))

    def test_a_lease_before_the_fixture_runs_no_fixture(self):
        fixture, code, items = self.run_checks(setup=lambda f: setattr(f.host, "leases", 1))
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("helper ready and no lease", items["fixture phase"][1])
        self.assertIn("leases 1", items["fixture phase"][1])
        self.assertNotIn("gateway fixture", fixture.host.calls)

    def test_a_lease_left_after_the_checks_is_exit_9(self):
        fixture, code, items = self.run_checks("lease left")
        self.assert_stopped(fixture, code, "the helper's leases are not verified zero: helper ready, leases 1")
        self.assertNotIn("check leases", items)

    def test_a_fixture_route_before_the_checks_runs_none(self):
        fixture, code, items = self.run_checks(setup=lambda f: f.host.app.pre_routed.add("B"))
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertEqual(items["unattended checks"], ("fail", "a fixture network already has a route (B)"))
        self.assertFalse(any(name in items for name in self.CHECKS))
        self.assertNotIn("background connect --json-lines", fixture.host.calls)

    def test_a_connect_with_no_route_fails_a_and_the_teardown_ends_its_own_attempt(self):
        fixture, code, items = self.run_checks("no route")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assert_after(items, self.CHECKS[0], "network with A connected: fixture routes none, new utuns none")
        self.assertEqual(items["fixture teardown"], ("fail", "A was still active"))
        self.assertIn("disconnect --attempt A", fixture.host.calls)

    def test_a_route_on_another_interface_fails_a(self):
        fixture, code, items = self.run_checks("wrong interface")
        self.assert_after(items, self.CHECKS[0], "A's routes are [('192.0.2', 'utun0'), ('192.0.2.10', 'utun0')], expected "
                                                 "the host route of 192.0.2.10 and 192.0.2/24 on utun10")

    def test_a_host_route_inside_the_fixture_network_fails_a(self):
        fixture, code, items = self.run_checks("host route")
        self.assert_after(items, self.CHECKS[0], "A's routes are [('192.0.2', 'utun10'), ('192.0.2.10', 'utun10'), "
                                                 "('192.0.2.7', 'utun10')]")

    def test_the_pushed_route_is_named_in_the_result(self):
        fixture, code, items = self.run_checks()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertIn("with its host route and the pushed /24", items[self.CHECKS[0]][1])

    def test_a_tunnel_without_the_pushed_route_fails_a(self):
        fixture, code, items = self.run_checks("no split route")
        self.assert_after(items, self.CHECKS[0], "A's routes are [('192.0.2.10', 'utun10')], expected the host route "
                                                 "of 192.0.2.10 and 192.0.2/24 on utun10")

    def test_a_tunnel_without_its_host_route_fails_a(self):
        fixture, code, items = self.run_checks("no host route")
        self.assert_after(items, self.CHECKS[0], "A's routes are [('192.0.2', 'utun10')], expected the host route")

    def test_a_route_on_a_utun_the_app_does_not_report_fails_a(self):
        fixture, code, items = self.run_checks("app names another utun")
        self.assert_after(items, self.CHECKS[0], "A: the app reports interface 'utun12', not a new utun of its own")

    def test_a_stream_lost_before_the_attempt_is_reported_sends_no_cancel(self):
        fixture, code, items = self.run_checks("lost after accept")
        self.assertIn("connect B ended before challenge", items[self.CHECKS[1]][1])
        self.assert_stopped(fixture, code, "fixture profile B is 'connecting' with no attempt of this run")
        self.assertNotIn("disconnect --attempt B", fixture.host.calls)

    def test_a_connect_refused_after_accept_is_not_owned(self):
        fixture, code, items = self.run_checks("refused after accept")
        self.assert_after(items, self.CHECKS[0], "connect A: outcome 'refused', expected 'reached'")
        self.assertEqual(items["fixture teardown"][0], "pass")
        self.assertNotIn("disconnect --attempt A", fixture.host.calls)

    def test_a_route_without_its_own_utun_fails_a(self):
        fixture, code, items = self.run_checks("no utun")
        self.assert_after(items, self.CHECKS[0], "network with A connected: fixture routes ['A'], new utuns none")

    def test_a_failed_connect_fails_a(self):
        fixture, code, items = self.run_checks("connect fails")
        self.assert_after(items, self.CHECKS[0], "connect A: outcome 'failed', expected 'reached'")
        self.assertEqual(items["fixture teardown"][0], "pass")

    def test_a_route_left_after_disconnect_is_an_unverified_teardown(self):
        fixture, code, items = self.run_checks("route left")
        self.assertEqual(items[self.CHECKS[0]][0], "fail")
        self.assertIn("network after A disconnected: fixture routes ['A']", items[self.CHECKS[0]][1])
        self.assert_stopped(fixture, code, "the fixture teardown could not be verified")

    def test_b_without_the_notice_fails_and_the_teardown_cancels_it_by_its_token(self):
        fixture, code, items = self.run_checks("no notice")
        self.assert_after(items, self.CHECKS[1], "waited without the needs-input notice")
        self.assertEqual(items["fixture teardown"], ("fail", "B was still active"))
        self.assertEqual(fixture.host.zeovpn_calls["disconnect --attempt B"][0][2], "--attempt")

    def test_b_that_never_waits_is_stopped_with_bounded_waits(self):
        fixture, code, items = self.run_checks("never waits")
        self.assert_after(items, self.CHECKS[1], "connect B did not reach challenge in time")
        self.assertEqual(self.records(fixture, "connect --json-lines B")[0]["forced"], "SIGTERM")

    def test_a_waiting_state_of_another_attempt_is_not_its_own(self):
        fixture, code, items = self.run_checks("foreign state")
        self.assert_after(items, self.CHECKS[1], "connect B did not reach challenge in time")

    def test_a_cancel_with_another_cause_fails(self):
        fixture, code, items = self.run_checks("wrong cause")
        self.assert_after(items, self.CHECKS[1], "failure cause 'wrongCause', expected 'userCancelled'")

    def test_an_attempt_that_is_no_longer_ours_is_exit_9(self):
        fixture, code, items = self.run_checks("stale on disconnect")
        self.assert_stopped(fixture, code, "the current attempt on fixture profile A is not this run's")

    def test_an_active_profile_with_no_attempt_of_this_run_is_never_touched(self):
        def foreign(fixture):
            def check_a(ids):
                app = fixture.host.app
                app.current[ID_A] = "ffffffff-0000-4000-8000-000000000000"
                app.set(ID_A, "connected")
                raise runner.CheckFailed("simulated")
            fixture.runner.check_a = check_a
        fixture, code, items = self.run_checks(setup=foreign)
        self.assert_stopped(fixture, code, "fixture profile A is 'connected' with no attempt of this run")
        self.assertNotIn("disconnect --attempt A", fixture.host.calls)

    def test_an_ended_attempt_is_no_longer_owned(self):
        # A passed, so its attempt ended; a later attempt on A is not this run's
        # and is never sent a disconnect, not even with A's old token.
        def foreign_later(fixture):
            def check_b(ids):
                app = fixture.host.app
                app.current[ID_A] = "ffffffff-0000-4000-8000-000000000000"
                app.set(ID_A, "connected")
                raise runner.CheckFailed("simulated")
            fixture.runner.check_b = check_b
        fixture, code, items = self.run_checks(setup=foreign_later)
        self.assertEqual(items[self.CHECKS[0]][0], "pass")
        self.assert_stopped(fixture, code, "fixture profile A is 'connected' with no attempt of this run")
        self.assertEqual(fixture.host.calls.count("disconnect --attempt A"), 1)  # check A's own

    def test_a_profile_that_changes_before_a_connect_is_never_connected(self):
        def changing(fixture):
            answers = iter([profile_settings(ID_B, "B"), profile_settings(ID_B, "B", serverPins=[PIN_A])])
            fixture.host.profile_answers["B"] = (0, lambda: next(answers, profile_settings(ID_B, "B")))
        fixture, code, items = self.run_checks(setup=changing)
        self.assert_after(items, self.CHECKS[1], "before connecting B: fixture profiles do not match: slot B: pin")
        self.assertNotIn("background connect --json-lines B", fixture.host.calls)

    def test_a_refused_guarded_quit_is_exit_9_with_no_further_app_action(self):
        fixture, code, items = self.run_checks("quit refused")
        self.assert_stopped(fixture, code, "the fixture profiles were not verified idle (no app action after the "
                                           "guarded quit)")
        self.assertIn("the guarded quit was refused: exit 7, outcome 'refused'", fixture.output)
        self.assertNotIn("open app (relaunch)", fixture.host.calls)
        calls = fixture.host.calls
        self.assertFalse([c for c in calls[calls.index("quit --expect-attempt"):] if c.startswith("disconnect")])

    def test_an_unconfirmed_guarded_quit_is_exit_9_with_no_further_app_action(self):
        fixture, code, items = self.run_checks("quit unconfirmed")
        self.assert_stopped(fixture, code, "(no app action after the guarded quit)")
        self.assertIn("the guarded quit is unconfirmed (exit 75)", fixture.output)
        calls = fixture.host.calls
        self.assertFalse([c for c in calls[calls.index("quit --expect-attempt"):] if c.startswith("disconnect")])

    def test_a_connect_that_does_not_exit_75_after_the_quit_fails(self):
        fixture, code, items = self.run_checks("connect exit 0 after quit")
        self.assert_after(items, self.CHECKS[3], "connect B exit 0, expected 75")

    def test_a_follow_that_fails_after_the_quit_relaunches_the_app_in_the_teardown(self):
        fixture, code, items = self.run_checks("follow fails")
        self.assert_after(items, self.CHECKS[3], "logs --follow exit 76 after the quit")
        self.assertEqual(items["fixture teardown"], ("fail", "the app had to be relaunched"))
        self.assertEqual(items["restoration and cleanup"][0], "pass")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)

    def test_cleanup_owed_after_the_relaunch_is_exit_9(self):
        fixture, code, items = self.run_checks("owes after relaunch")
        self.assertIn("cleanup owed", items[self.CHECKS[3]][1])
        self.assert_stopped(fixture, code, "teardown: fixture profile B owes cleanup")

    def test_an_interrupt_whose_cleanup_cannot_be_verified_says_so(self):
        def interrupt(fixture):
            real = fixture.runner.expect_states

            def raising(expected, name):
                if name == "status with B waiting":
                    fixture.host.app.faults.add("stale on disconnect")
                    raise runner.Interrupted("SIGINT")
                return real(expected, name)
            fixture.runner.expect_states = raising
        fixture, code, items = self.run_checks(setup=interrupt)
        self.assert_stopped(fixture, code, "checks stopped (SIGINT); the fixture profiles were not verified idle")

    def test_an_interrupt_with_no_owned_attempt_still_verifies_the_profiles(self):
        def interrupt(fixture):
            def check_a(ids):
                app = fixture.host.app
                app.current[ID_A] = "ffffffff-0000-4000-8000-000000000000"
                app.set(ID_A, "connected")
                raise runner.Interrupted("SIGINT")
            fixture.runner.check_a = check_a
        fixture, code, items = self.run_checks(setup=interrupt)
        self.assert_stopped(fixture, code, "the fixture profiles were not verified idle")
        self.assertFalse([c for c in fixture.host.calls if c.startswith("disconnect")])

    def test_a_tool_that_ignores_sigterm_is_killed(self):
        fixture, code, items = self.run_checks("never waits", "tool ignores TERM")
        record = self.records(fixture, "connect --json-lines B")
        self.assertEqual((record[0]["forced"], record[0]["status"]), ("SIGKILL", -signal.SIGKILL))
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)

    def test_a_tool_that_cannot_be_stopped_is_exit_9(self):
        fixture, code, items = self.run_checks("never waits", "tool unkillable")
        self.assert_stopped(fixture, code, "connect --json-lines B could not be stopped")

    def test_an_interrupt_during_a_check_stops_the_tools_and_the_fixture(self):
        def interrupt(fixture):
            real = fixture.runner.expect_states

            def raising(expected, name):
                if name == "status with B waiting":
                    raise runner.Interrupted("SIGINT")
                return real(expected, name)
            fixture.runner.expect_states = raising
        fixture, code, items = self.run_checks(setup=interrupt)
        self.assert_stopped(fixture, code, "(after: interrupted by SIGINT)")
        self.assertEqual(self.records(fixture, "connect --json-lines B")[0]["forced"], "SIGTERM")
        # B was waiting with this run's attempt: it is ended by its token.
        self.assertIn("disconnect --attempt B on stop", fixture.host.calls)
        self.assertIn("the fixture profiles were verified idle with no helper lease (ended by token: B exit 2)", fixture.output)

    def test_the_fixture_network_reading(self):
        host = SimpleNamespace(run=lambda name, argv, timeout: runner.Call(
            name, 0, b"lo0 utun3 en0 utun4" if "ifconfig" in argv[0] else
            b"Destination Gateway Flags Netif Expire\n192.0.2 link#5 UCS utun4\n198.51.100.7 link#6 UHS utun3 12\n"
            b"203.0.113 link#1 UCS en0\n", b"", False, None))
        self.assertEqual(runner.fixture_network(host, "n"),
                         (frozenset({"utun3", "utun4"}), {"A": frozenset({("192.0.2", "utun4")}),
                                                          "B": frozenset({("198.51.100.7", "utun3")})}))
        failing = SimpleNamespace(run=lambda name, argv, timeout: runner.Call(name, 1, b"", b"", False, None))
        self.assertIsNone(runner.fixture_network(failing, "n"))

    def test_the_captured_route_shape_of_a_build_without_routes_fails(self):
        checker = runner.Runner.__new__(runner.Runner)
        checker.base_utuns = frozenset({"utun0"})
        host = SimpleNamespace(run=lambda name, argv, timeout: runner.Call(
            name, 0, b"lo0 utun0 utun256" if "ifconfig" in argv[0] else
            b"Destination        Gateway            Flags               Netif Expire\n"
            b"192.0.2.10         192.0.2.10         UH                utun256       \n", b"", False, None))
        reading = runner.fixture_network(host, "n")
        self.assertEqual(checker.network_problem(reading, {"A"}, {"A": "utun256"}),
                         "A's routes are [('192.0.2.10', 'utun256')], expected the host route of 192.0.2.10 and "
                         "192.0.2/24 on utun256, and nothing else")

    def test_the_captured_live_route_shapes_pass(self):
        checker = runner.Runner.__new__(runner.Runner)
        checker.base_utuns = frozenset({"utun0"})
        host = SimpleNamespace(run=lambda name, argv, timeout: runner.Call(
            name, 0, b"lo0 utun0 utun256 utun257" if "ifconfig" in argv[0] else
            b"Destination        Gateway            Flags               Netif Expire\n"
            b"192.0.2            link#50            US1c              utun256       \n"
            b"192.0.2.10         192.0.2.10         UH                utun256       \n"
            b"198.51.100         link#51            US1c              utun257       \n"
            b"198.51.100.10      198.51.100.10      UH                utun257       \n", b"", False, None))
        reading = runner.fixture_network(host, "n")
        self.assertIsNone(checker.network_problem(reading, {"A", "B"}, {"A": "utun256", "B": "utun257"}))
        self.assertIn("expected the host route", checker.network_problem(reading, {"A", "B"},
                                                                         {"A": "utun257", "B": "utun256"}))

    def test_routes_must_use_distinct_new_utuns(self):
        checker = runner.Runner.__new__(runner.Runner)
        checker.base_utuns = frozenset({"utun0"})
        problem = checker.network_problem
        a5, b5, b6 = ("192.0.2.10", "utun5"), ("198.51.100.10", "utun5"), ("198.51.100.10", "utun6")
        net5, net6 = ("192.0.2/24", "utun5"), ("198.51.100", "utun6")
        both = frozenset({"utun0", "utun5", "utun6"})
        self.assertIsNone(problem((frozenset({"utun0", "utun5"}), {"A": frozenset({a5, net5})}), {"A"},
                                  {"A": "utun5"}))
        self.assertIn("192.0.2/24 on utun5", problem((frozenset({"utun0", "utun5"}), {"A": frozenset({a5})}), {"A"},
                                                     {"A": "utun5"}))
        self.assertIn("expected the host route", problem((frozenset({"utun0", "utun5"}),
                                                          {"A": frozenset({a5, net5, ("192.0.2", "en0")})}), {"A"},
                                                         {"A": "utun5"}))
        self.assertIsNone(problem((both, {"A": frozenset({a5, net5}), "B": frozenset({b6, net6})}), {"A", "B"},
                                  {"A": "utun5", "B": "utun6"}))
        self.assertIn("not a new utun of its own", problem((both, {"A": frozenset({a5, net5}), "B": frozenset({b5})}),
                                                           {"A", "B"}, {"A": "utun5", "B": "utun5"}))
        self.assertIn("expected the host route", problem((both, {"A": frozenset({a5}), "B": frozenset({b5})}),
                                                         {"A", "B"}, {"A": "utun5", "B": "utun6"}))
        self.assertIn("expected the host route", problem((frozenset({"utun0", "utun5"}),
                                                          {"A": frozenset({a5, ("192.0.2/24", "en0")})}), {"A"},
                                                         {"A": "utun5"}))
        self.assertIn("not a new utun of its own", problem((frozenset({"utun0", "utun5"}), {"A": frozenset({a5})}),
                                                           {"A"}, {"A": None}))
        self.assertIn("missing utuns", problem((frozenset({"utun5"}), {"A": frozenset({a5})}), {"A"},
                                               {"A": "utun5"}))

    def test_every_background_tool_gets_its_bounded_stop(self):
        stopped = []

        def tool(name, reaped):
            return SimpleNamespace(name=name, released=False, interrupted_by=None,
                                   stop=lambda: stopped.append(name) or reaped)
        checker = runner.Runner.__new__(runner.Runner)
        checker.background = [tool("first", True), tool("second", False), tool("third", True)]
        with self.assertRaises(runner.Stop) as raised:
            checker.stop_background()
        self.assertEqual(sorted(stopped), ["first", "second", "third"])
        self.assertIn("second could not be stopped", raised.exception.reason)

    def test_a_lease_left_after_an_interrupt_is_exit_9(self):
        def interrupt(fixture):
            real = fixture.runner.expect_states

            def raising(expected, name):
                if name == "status with B waiting":
                    fixture.host.leases = 1
                    raise runner.Interrupted("SIGINT")
                return real(expected, name)
            fixture.runner.expect_states = raising
        fixture, code, items = self.run_checks(setup=interrupt)
        self.assert_stopped(fixture, code, "the helper's leases are not verified zero (answering, helper ready, leases 1)")


class RealGatewayFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.path = self.home / runner.PRIVATE_REAL_GATEWAYS
        self.path.parent.mkdir(parents=True)

    def write(self, value, mode=0o600):
        self.path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        os.chmod(self.path, mode)

    def refused(self, fragment):
        with self.assertRaises(runner.Stop) as raised:
            runner.read_private_real_gateways(self.home)
        self.assertEqual(raised.exception.code, runner.EXIT_STOP)
        self.assertIn(fragment, raised.exception.reason)

    def test_absent_is_refused(self):
        self.refused("--real-gateways needs")

    def test_a_valid_list_is_returned(self):
        self.write({"profiles": [ID_R, ID_A]})
        self.assertEqual(runner.read_private_real_gateways(self.home), [ID_R, ID_A])

    def test_invalid_lists_are_refused(self):
        for value in ({"profiles": []}, {"profiles": [ID_R, ID_R]}, {"profiles": [ID_R, ID_R.upper()]},
                      {"profiles": ["not-an-id"]}, None,
                      {"profiles": [ID_R], "extra": 1}, {"profiles": [ID_R] * 9}, [ID_R],
                      {"profiles": ["%08d-0000-4000-8000-000000000000" % n for n in range(9)]}):
            self.write(value)
            self.refused('needs exactly the key "profiles"')

    def test_the_private_file_rules_apply(self):
        self.write({"profiles": [ID_R]}, 0o644)
        self.refused("must have mode 0600")
        self.write(json.dumps({"profiles": [ID_R], "pad": "x" * 4096}).encode())
        self.refused("is over 4096 bytes")
        self.path.unlink()
        target = self.home / "elsewhere.json"
        target.write_text(json.dumps({"profiles": [ID_R]}))
        os.chmod(target, 0o600)
        self.path.symlink_to(target)
        self.refused("is a symlink")


class RealGatewayTests(CheckTests):
    """`--real-gateways` after the checks. The inherited check tests are not
    run again here."""
    CHECKS = CheckTests.CHECKS

    def run_real(self, *faults, setup=None, write=True):
        fixture = self.fixture(phases="all")
        fixture.runner.args.real_gateways = True
        fixture.host.app.add_real()
        fixture.host.app.faults.update(faults)
        if write:
            path = fixture.host.home / runner.PRIVATE_REAL_GATEWAYS
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"profiles": [ID_R]}))
            path.chmod(0o600)
        if setup is not None:
            setup(fixture)
        code = fixture.execute()
        return fixture, code, fixture.items()

    def test_an_approved_push_is_recorded_and_ended_by_its_token(self):
        fixture, code, items = self.run_real()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(items["real gateway 1"], ("info", "connect exit 0, reached; disconnect exit 0"))
        self.assertEqual(items["real gateway 1: leases"][0], "pass")
        self.assertIn("approve the push on your phone", fixture.output)
        names = list(items)
        self.assertLess(names.index("fixture stop"), names.index("real gateway 1"))
        self.assertLess(names.index("real gateway 1"), names.index("restoration and cleanup"))
        self.assertIn(["disconnect", "--json", "--attempt"],
                      [a[:3] for n, (a, _) in fixture.host.zeovpn_calls.items() if n == "disconnect --attempt real 1"])
        # The shareable summary names the gateway by index only; no file in
        # the evidence holds its name or state text, and every call of the
        # step was private. The minimal record has its ID, exits and verdict.
        self.assertNotIn(ID_R, (fixture.run_dir / "summary-share.txt").read_text())
        for path in fixture.run_dir.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"Private Gateway", path.read_bytes(), path)
        step = [name for name in fixture.host.zeovpn_calls if "real" in name]
        self.assertTrue(step)
        self.assertLessEqual(set(step), fixture.host.private_names)
        self.assertNotIn("status before the teardown", fixture.host.private_names)  # the checks stay recorded
        self.assertFalse(fixture.host.private_calls)  # and so does everything after the step
        tool = [c for c in json.loads((fixture.run_dir / "calls.json").read_text())
                if c["name"] == "connect --json-lines real 1"][0]
        self.assertEqual(tool["argv"][1:], ["(private)"])
        self.assertEqual(json.loads((fixture.run_dir / "real-gateways.json").read_text()),
                         [{"index": 1, "profile": ID_R, "connectExit": 0, "disconnectExit": 0, "owned": True,
                           "detail": "connect exit 0, reached; disconnect exit 0"}])

    def test_a_push_never_approved_is_cancelled_and_does_not_change_the_exit(self):
        self.addCleanup(setattr, runner, "REAL_CONNECT", runner.REAL_CONNECT)
        runner.REAL_CONNECT = 0.5
        fixture, code, items = self.run_real("real waits")
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(items["real gateway 1"],
                         ("info", "connect exit 2 (no result within 0.5 s); disconnect exit 2"))

    def test_a_refused_connect_is_only_recorded(self):
        fixture, code, items = self.run_real("real refused")
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(items["real gateway 1"], ("info", "connect exit 5, refused"))
        self.assertNotIn("disconnect --attempt real 1", fixture.host.calls)

    def test_a_refused_connect_is_never_cancelled_even_if_another_attempt_holds_the_profile(self):
        fixture, code, items = self.run_real("real refused", "real foreign")
        self.assert_stopped(fixture, code, "real gateway 1 is 'connected' with no attempt of this run")
        self.assertNotIn("disconnect --attempt real 1", fixture.host.calls)

    def test_a_reached_result_for_another_profile_does_not_claim_ownership(self):
        fixture, code, items = self.run_real("real wrong result")
        self.assert_stopped(fixture, code, "real gateway 1 is 'connected' with no attempt of this run")
        self.assertNotIn("disconnect --attempt real 1", fixture.host.calls)

    def test_the_fixture_ids_are_verified_for_the_scrubber(self):
        fixture, code, items = self.run_real()
        self.assertEqual(set(fixture.host.verified_fixture_ids), {ID_A, ID_B})

    def test_an_unknown_state_is_named_unknown(self):
        def odd(fixture):
            real = fixture.runner.run_real_gateway

            def first(index, profile_id, record):
                fixture.host.app.profiles[ID_R]["state"] = "Private Gateway state"
                return real(index, profile_id, record)
            fixture.runner.run_real_gateway = first
        fixture, code, items = self.run_real(setup=odd)
        self.assertEqual(items["real gateway 1"], ("info", "not run: the profile is 'unknown'"))
        for path in fixture.run_dir.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"Private Gateway state", path.read_bytes(), path)

    def test_an_outcome_that_is_not_a_string_is_other(self):
        fixture, code, items = self.run_real("real list outcome")
        self.assertEqual(items["real gateway 1"], ("info", "connect exit 2, other"))

    def test_an_unknown_outcome_is_recorded_as_other(self):
        fixture, code, items = self.run_real("real odd outcome")
        self.assertEqual(items["real gateway 1"], ("info", "connect exit 2, other"))
        for path in fixture.run_dir.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"says no", path.read_bytes(), path)

    def test_profile_show_for_another_profile_is_not_run(self):
        fixture, code, items = self.run_real(setup=lambda f: f.host.profile_answers.update({"1": (0, {"id": ID_S})}))
        self.assertEqual(items["real gateway 1"], ("info", "not run: profile show answered another profile"))
        self.assertNotIn("background connect --json-lines real 1", fixture.host.calls)

    def test_a_stream_lost_before_the_attempt_is_reported_is_exit_9_with_no_cancel(self):
        fixture, code, items = self.run_real("real lost")
        self.assert_stopped(fixture, code, "real gateway 1 is 'connecting' with no attempt of this run")
        self.assertNotIn("disconnect --attempt real 1", fixture.host.calls)

    def test_a_lease_left_after_the_real_gateways_is_exit_9(self):
        fixture, code, items = self.run_real("real lease")
        self.assert_stopped(fixture, code, "the helper's leases are not verified zero")

    def test_a_second_gateway_is_untouched_when_the_first_cannot_be_settled(self):
        def two(fixture):
            path = fixture.host.home / runner.PRIVATE_REAL_GATEWAYS
            path.write_text(json.dumps({"profiles": [ID_R, ID_S]}))
            fixture.host.app.add_real(ID_S)
        fixture, code, items = self.run_real("real lease", setup=two)
        self.assert_stopped(fixture, code, "the helper's leases are not verified zero")
        self.assertIn("real gateway 1", items)
        self.assertNotIn("real gateway 2", items)
        self.assertFalse([n for n in fixture.host.calls if n.endswith("real 2")])

    def test_a_fixture_profile_in_the_file_is_refused_before_any_connect(self):
        def listed(fixture):
            path = fixture.host.home / runner.PRIVATE_REAL_GATEWAYS
            path.write_text(json.dumps({"profiles": [ID_R, ID_A.upper()]}))
        fixture, code, items = self.run_real(setup=listed)
        self.assert_stopped(fixture, code, "the real-gateway file lists a fixture profile")
        self.assertNotIn("background connect --json-lines real 1", fixture.host.calls)

    def test_skipped_after_a_failed_check(self):
        fixture, code, items = self.run_real("no notice")
        self.assertEqual(items["real gateways"], ("skipped", "the fixture cleanup was not verified"))
        self.assertNotIn("background connect --json-lines real 1", fixture.host.calls)

    def test_a_profile_not_idle_is_not_connected(self):
        def busy(fixture):
            real = fixture.runner.real_gateway

            def connected_first(index, profile_id):
                fixture.host.app.set(ID_R, "connected")
                return real(index, profile_id)
            fixture.runner.real_gateway = connected_first
        fixture, code, items = self.run_real(setup=busy)
        self.assertEqual(items["real gateway 1"], ("info", "not run: the profile is 'connected'"))
        self.assertNotIn("background connect --json-lines real 1", fixture.host.calls)

    def test_a_missing_private_file_stops_before_the_password(self):
        fixture, code, items = self.run_real(write=False)
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("--real-gateways needs", fixture.output)
        self.assertNotIn("sudo will ask for your password", fixture.output)


for _name in [n for n in vars(CheckTests) if n.startswith("test_")]:
    setattr(RealGatewayTests, _name, None)


# The suite is part of task test, so a hung test must fail it, with every
# thread's stack, instead of holding the gate. The guard is per test, not per
# suite: the slowest test takes about 2.5 s, while a whole run reached 59 s on a
# host with a load average above 100, so a suite-wide minute also failed
# healthy runs under load.
class ResolverReadTests(unittest.TestCase):
    TAIL = "  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n"

    def text(self, ordinary, scoped=None):
        def section(title, blocks):
            out = title + "\n\n"
            for number, block in enumerate(blocks, 1):
                out += f"resolver #{number}\n" + block + self.TAIL + "\n"
            return out
        return section("DNS configuration", ordinary) + section(
            "DNS configuration (for scoped queries)", scoped or ["  nameserver[0] : 203.0.113.53\n"])

    def test_reads_both_sections_and_each_block(self):
        reading = runner.read_resolvers(self.text(["  nameserver[0] : 203.0.113.53\n",
                                                   "  domain   : a.fixture.test\n  nameserver[0] : 192.0.2.53\n"]))
        block = reading["DNS configuration"][1]
        self.assertEqual((block["domain"], block["nameservers"]), ("a.fixture.test", ["192.0.2.53"]))
        self.assertIsNone(runner.dns_problem(reading, frozenset({"A"})))
        self.assertIn("exactly one", runner.dns_problem(reading, frozenset({"A", "B"})))
        self.assertIn("slot A", runner.dns_problem(reading, frozenset()))

    def test_anything_but_the_strict_shape_is_unreadable(self):
        good = self.text(["  nameserver[0] : 203.0.113.53\n"])
        self.assertIsNotNone(runner.read_resolvers(good))
        cases = {
            "no final newline": good.rstrip("\n"),
            "scoped first": good.split("DNS configuration (for")[0].replace("DNS configuration", "DNS configuration (for scoped queries)", 1)
            + "DNS configuration" + good.split("DNS configuration (for scoped queries)")[1],
            "numbering gap": good.replace("resolver #1", "resolver #2", 1),
            "no reach line": good.replace("  reach    : 0x00000002 (Reachable)\n", "", 1),
            "only one section": good.split("DNS configuration (for")[0],
            "empty section": good.split("resolver #1", 2)[0] + "DNS configuration (for scoped queries)\n\n"
            + "resolver #1\n  nameserver[0] : 203.0.113.53\n" + self.TAIL,
            "line outside a block": "stray : 1\n" + good,
            "two domains": self.text(["  domain   : a.test\n  domain   : b.test\n"]),
        }
        for name, text in cases.items():
            self.assertIsNone(runner.read_resolvers(text), name)

    def test_a_published_slot_needs_its_exact_block_and_nothing_scoped(self):
        published = "  domain   : a.fixture.test\n  nameserver[0] : 192.0.2.53\n"
        scoped = runner.read_resolvers(self.text(["  nameserver[0] : 203.0.113.53\n", published], [published]))
        self.assertIn("scoped section", runner.dns_problem(scoped, frozenset({"A"})))
        extra = runner.read_resolvers(self.text([published.replace("\n  nameserver[0]",
                                                                   "\n  nameserver[1] : 203.0.113.9\n  nameserver[0]")]))
        self.assertIn("expected a.fixture.test with 192.0.2.53 only", runner.dns_problem(extra, frozenset({"A"})))
        b_named = runner.read_resolvers(self.text([published, "  search domain[0] : x.b.fixture.test\n"]))
        self.assertIn("slot B", runner.dns_problem(b_named, frozenset({"A"})))

    def test_a_published_domain_may_only_be_searched_by_the_first_resolver(self):
        first = "  search domain[0] : a.fixture.test\n  nameserver[0] : 203.0.113.53\n"
        published = "  domain   : a.fixture.test\n  nameserver[0] : 192.0.2.53\n"
        plain = "  nameserver[0] : 203.0.113.53\n"

        def problem(slots, ordinary, scoped=None):
            return runner.dns_problem(runner.read_resolvers(self.text(ordinary, scoped)), frozenset(slots))
        self.assertIsNone(problem("A", [first, published]))
        both = "  search domain[0] : a.fixture.test\n  search domain[1] : b.fixture.test\n  nameserver[0] : 203.0.113.53\n"
        other = "  domain   : b.fixture.test\n  nameserver[0] : 198.51.100.53\n"
        self.assertIsNone(problem("AB", [both, published, other]))
        # Left behind after a withdrawal, or published without its own block.
        self.assertIn("slot A", problem("", [first]))
        self.assertIn("slot B", problem("A", [both, published]))
        self.assertIn("0 resolver blocks", problem("A", [first]))
        # Any other mention still counts.
        self.assertIn("2 resolver blocks", problem("A", [first.replace(": a.", ": x.a."), published]))
        self.assertIn("2 resolver blocks", problem("A", [first.replace("203.0.113.53", "192.0.2.53"), published]))
        self.assertIn("2 resolver blocks", problem("A", [plain, first, published]))
        self.assertIn("2 resolver blocks", problem("A", ["  domain   : other.test\n" + first, published]))
        self.assertIn("scoped section", problem("A", [first, published], [first]))


class ResolverEvidenceTests(unittest.TestCase):
    def reading(self, block):
        text = ResolverReadTests().text(["  nameserver[0] : 203.0.113.53\n", block])
        return runner.read_resolvers(text)

    def test_the_published_block_must_use_the_default_port_and_no_interface(self):
        base = "  domain   : a.fixture.test\n  nameserver[0] : 192.0.2.53\n"
        self.assertIsNone(runner.dns_problem(self.reading(base + "  port     : 53\n"), frozenset({"A"})))
        self.assertIn("port '5353'", runner.dns_problem(self.reading(base + "  port     : 5353\n"), frozenset({"A"})))
        self.assertIn("bound to an interface",
                      runner.dns_problem(self.reading(base + "  if_index : 23 (utun10)\n"), frozenset({"A"})))

    def test_domain_case_and_a_trailing_dot_are_normalised(self):
        upper = self.reading("  domain   : A.Fixture.Test.\n  nameserver[0] : 192.0.2.53\n")
        self.assertIsNone(runner.dns_problem(upper, frozenset({"A"})))
        self.assertIn("slot A", runner.dns_problem(upper, frozenset()))
        # Absence matches the domain alone, whatever its case.
        other = self.reading("  domain   : A.FIXTURE.TEST.\n  nameserver[0] : 203.0.113.9\n")
        self.assertIn("slot A", runner.dns_problem(other, frozenset()))


class FixtureStatusTests(unittest.TestCase):
    def runner_with(self, profiles, owned=()):
        checker = runner.Runner.__new__(runner.Runner)
        checker.dns_ids = {"A": ID_A, "B": ID_B}
        checker.owned = {slot: "t" for slot in owned}
        checker.host = None
        status = {"app": {"helper": "ready", "helperFresh": True, "helperLeases": 1}, "profiles": profiles}
        return checker, status

    def entry(self, profile_id, state="disconnected"):
        return {"id": profile_id, "state": state, "cleanup": None}

    def test_both_fixture_profiles_must_appear_once_with_documented_states(self):
        checker, status = self.runner_with([])
        self.assertIn("appears 0 times", checker.fixture_entries(status))
        checker, status = self.runner_with([self.entry(ID_A), self.entry(ID_A), self.entry(ID_B)])
        self.assertIn("A appears 2 times", checker.fixture_entries(status))
        checker, status = self.runner_with([self.entry(ID_A, "sleeping"), self.entry(ID_B)])
        self.assertIn("'unknown'", checker.fixture_entries(status))
        checker, status = self.runner_with([self.entry(ID_A), self.entry(ID_B)])
        self.assertEqual(set(checker.fixture_entries(status)), {"A", "B"})

    def probe(self, status):
        original = runner.app_probe
        runner.app_probe = lambda host, name, fresh=False: ("answering", status)
        self.addCleanup(setattr, runner, "app_probe", original)

    def test_a_state_that_is_not_a_string_is_exit_9(self):
        for shape in (["connected"], {"state": "connected"}, None):
            with self.subTest(shape=shape):
                checker, status = self.runner_with([self.entry(ID_A, shape), self.entry(ID_B)], owned=("A",))
                self.probe(status)
                with self.assertRaises(runner.Stop) as stop:
                    checker.dns_leases("leases")
                self.assertEqual(stop.exception.code, runner.EXIT_STOP)
                self.assertEqual(stop.exception.keep, "lease-mismatch")
                self.assertIn("state is", stop.exception.reason)

    def test_activity_counts_only_as_an_owned_attempt(self):
        checker, status = self.runner_with([self.entry(ID_A, "connected"), self.entry(ID_B)])
        self.probe(status)
        with self.assertRaises(runner.Stop) as stop:
            checker.dns_leases("leases")
        self.assertIn("no attempt of this run", stop.exception.reason)
        self.assertEqual(stop.exception.keep, "lease-mismatch")
        checker.owned = {"A": "t"}
        checker.dns_leases("leases")  # one connected, one lease
        status["profiles"] = []
        with self.assertRaises(runner.Stop) as stop:
            checker.dns_leases("leases")
        self.assertIn("appears 0 times", stop.exception.reason)


class DNSDeadlineTests(unittest.TestCase):
    def test_polling_shares_one_deadline_and_a_late_reading_does_not_count(self):
        clock = [0.0]
        timeouts = []

        class Host:
            def monotonic(self):
                return clock[0]

            def sleep(self, seconds):
                clock[0] += seconds

            def run(self, name, argv, timeout):
                timeouts.append(timeout)
                clock[0] += 25  # a slow scutil
                return runner.Call(name, 0, b"", b"", False, None)

        checker = runner.Runner.__new__(runner.Runner)
        checker.host = Host()
        checker.dns_published = frozenset({"A"})
        with self.assertRaises(runner.CheckFailed) as failed:
            checker.expect_dns("resolvers")
        # Each slow reading is empty, so the problem is reported, not hidden.
        self.assertIn("could not be read strictly", str(failed.exception))
        self.assertEqual(len(timeouts), 2)
        self.assertEqual(timeouts[0], runner.DNS_SETTLE)
        self.assertLessEqual(timeouts[1], runner.DNS_SETTLE - 25)
        self.assertLessEqual(clock[0], runner.DNS_SETTLE + 25)

    def test_a_matching_reading_after_the_deadline_does_not_count(self):
        clock = [0.0]
        good = ResolverReadTests().text(["  nameserver[0] : 203.0.113.53\n",
                                         "  domain   : a.fixture.test\n  nameserver[0] : 192.0.2.53\n"]).encode()

        class Host:
            def monotonic(self):
                return clock[0]

            def sleep(self, seconds):
                clock[0] += seconds

            def run(self, name, argv, timeout):
                clock[0] += timeout + 1  # answers only after its time is up
                return runner.Call(name, 0, good, b"", False, None)

        checker = runner.Runner.__new__(runner.Runner)
        checker.host = Host()
        checker.dns_published = frozenset({"A"})
        with self.assertRaises(runner.CheckFailed) as failed:
            checker.expect_dns("resolvers")
        self.assertIn("the matching reading came after the deadline", str(failed.exception))


class DNSFixtureTests(CheckTests):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, runner, "DNS_SETTLE", runner.DNS_SETTLE)
        runner.DNS_SETTLE = 3

    def run_dns(self, *faults, scenario="pass", setup=None):
        fixture = self.fixture(scenario, phases="all", dns=True)
        fixture.host.app.faults.update(faults)
        if setup is not None:
            setup(fixture)
        code = fixture.execute()
        return fixture, code, fixture.items()

    def steps(self, fixture):
        events = [json.loads(line) for line in (fixture.run_dir / "broker-events.jsonl").read_text().splitlines()]
        return [e["step"] for e in events if e.get("event") == "step-finished"]

    def ended(self, fixture):
        return fixture.runner.session.ended["reason"]

    def test_arguments(self):
        parse = runner.parse_arguments
        base = ["--sha", SHA, "--app-run", "a", "--run", "r"]
        self.assertTrue(parse(base + ["--phases", "all", "--dns-fixture"], {}).dns_fixture)
        self.assertTrue(parse(base + ["--phases", "all"], {"ZEOVPN_LIVE_DNS_FIXTURE": "1"}).dns_fixture)
        self.assertFalse(parse(base + ["--phases", "all"], {}).dns_fixture)
        for argv, environ in ((base + ["--dns-fixture"], {}), (base + ["--phases", "all", "--dns-fixture",
                                                                       "--real-gateways"], {}),
                              (base + ["--phases", "all"], {"ZEOVPN_LIVE_DNS_FIXTURE": "yes"})):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse(argv, environ)

    def test_the_itinerary_and_manifest_without_the_case_are_unchanged(self):
        self.assertEqual(runner.itinerary("all"), runner.itinerary("all", False))
        self.assertEqual(runner.itinerary("root,helper", True), runner.M1_ITINERARY)
        steps = runner.itinerary("all", True)
        at = steps.index("baseline-app") + 1
        self.assertEqual(steps[at:at + 5], runner.DNS_FIXTURE_STEPS)
        self.assertEqual(steps[:at] + steps[at + 5:], runner.M1_ITINERARY)
        fixture = self.fixture(phases="all")
        self.assertEqual(fixture.execute(), runner.EXIT_PASS, fixture.output)
        self.assertNotIn("fixtureDNS", json.loads((fixture.run_dir / "manifest.json").read_text()))

    def test_a_passing_dns_session(self):
        fixture, code, items = self.run_dns()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        # A test build with the OpenVPN engine is refused.
        self.assertEqual(fixture.host.run_envs["verify live app"]["ZEOVPN_OPENVPN"], "0")
        manifest = json.loads((fixture.run_dir / "manifest.json").read_text())
        self.assertEqual(manifest["fixtureDNS"], {"stateDirectory": str(fixture.state_dir),
                                                  "profiles": {"A": ID_A, "B": ID_B}})
        # The binding is shown with the digest, before the password.
        shown = fixture.output.index("DNS fixture case")
        self.assertLess(shown, fixture.output.index("sudo will ask for your password"))
        self.assertIn(ID_A, fixture.output[shown:])
        steps = self.steps(fixture)
        at = steps.index("baseline-app") + 1
        self.assertEqual(steps[at:at + 5], runner.DNS_FIXTURE_STEPS)
        for name in self.CHECKS + ["fixture teardown", "check leases", "fixture profiles",
                                   "DNS quiet before the fixture starts", "DNS quiet before the activation",
                                   "DNS quiet before the withdrawal", "DNS quiet after the withdrawal"]:
            self.assertEqual(items[name][0], "pass", (name, items[name]))
        self.assertIn("A's resolver [domain: a.fixture.test; nameserver[0]: 192.0.2.53", items[self.CHECKS[0]][1])
        self.assertIn("B publication: not exercised", items[self.CHECKS[1]][1])
        self.assertIn("B's cancel left A's resolver", items[self.CHECKS[2]][1])
        # Two fixture events and one receipt for each of A's three lookups.
        self.assertEqual(items["fixture stop"], ("pass", "stopped on end of input after 5 event(s), all seen in order"))
        self.assertRegex(items[self.CHECKS[0]][1], r"delivered n[0-9a-f]{16}\.a\.fixture\.test -> 203\.0\.113\.65, "
                                                   r"1 receipt\(s\) from A")
        delivery = items["fixture query delivery"]
        self.assertEqual(delivery[0], "pass")
        self.assertEqual(delivery[1].count("-> 203.0.113.65"), 3)
        self.assertIn("ordinary DNS fallback not excluded", delivery[1])
        nonces = [n for s, n in fixture.runner.session.receipts]
        self.assertEqual(len(set(nonces)), 3)
        self.assertEqual(set(fixture.runner.session.expected_nonces.values()), {"A"})
        # The broker owns the fixture: the runner never starts one.
        self.assertNotIn("gateway fixture", fixture.host.calls)
        self.assertEqual(fixture.host.recorder.active, {})

    def test_setup_ids_not_in_canonical_form_stop_before_sudo(self):
        fixture = self.fixture(phases="all", dns=True)
        fixture.write_state({"profileA": ID_A, "profileB": ID_B.upper()})
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("lowercase canonical form", fixture.output)
        self.assertEqual(fixture.host.launched, [])

    def test_a_missing_setup_state_stops_before_sudo(self):
        fixture = self.fixture(phases="all", dns=True)
        (fixture.state_dir / runner.FIXTURE_STATE_FILE).unlink()
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("cannot be bound", fixture.output)
        self.assertEqual(fixture.host.launched, [])

    def test_a_live_app_that_fails_verification_stops(self):
        fixture = self.fixture(phases="all", dns=True)
        fixture.host.tools["verify live app"] = (1, b"")
        self.assertEqual(fixture.execute(), runner.EXIT_STOP, fixture.output)
        self.assertIn("failed verification (build it with task app:build-live)", fixture.output)
        self.assertEqual(fixture.host.launched, [])

    def test_pins_that_differ_from_the_broker_fixture_abort_before_activation(self):
        fixture, code, items = self.run_dns(scenario="dns-wrong-pin")
        # Exit 1 from the runner; the stub broker answers every abort as a
        # safety stop, which makes it 9.
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("do not match the broker's fixture", fixture.output)
        self.assertNotIn("fixture-dns-activate", self.steps(fixture))
        self.assertEqual(self.ended(fixture), "abort")
        self.assertFalse([n for n in fixture.host.calls if n.startswith("connect")])

    def test_a_profile_outside_the_fixture_active_during_the_checks_is_exit_9(self):
        fixture, code, items = self.run_dns("foreign active later")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("a profile outside the fixture is 'connected'", fixture.output)
        self.assertEqual(self.ended(fixture), "abort keep-evidence lease-mismatch")

    def test_event_faults_fail_the_fixture_stop(self):
        for scenario, fragment in (("dns-seq-gap", "fixture event 3 after 1"),
                                   ("dns-seq-repeat", "fixture event 1 after 1"),
                                   ("dns-drop-last", "fixture event 3 after 1"),
                                   ("dns-dropped", "dropped while the fixture ran")):
            with self.subTest(scenario):
                fixture, code, items = self.run_dns(scenario=scenario)
                self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
                self.assertEqual(items["fixture stop"][0], "fail")
                self.assertIn(fragment, items["fixture stop"][1])

    def test_malformed_telemetry_is_a_fault_and_the_reader_goes_on(self):
        fixture, code, items = self.run_dns(scenario="dns-malformed")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertEqual(items["fixture stop"][0], "fail")
        self.assertIn("a malformed fixture event", items["fixture stop"][1])
        # The later events and the session's end were still read.
        session = fixture.runner.session
        self.assertEqual(session.fixture_seq, 2 + len(session.receipts))
        self.assertTrue(session.receipts)
        self.assertEqual(items["restoration and cleanup"][0], "pass")

    def test_retransmitted_receipts_from_the_right_slot_pass(self):
        fixture, code, items = self.run_dns("receipt twice")
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        receipts = fixture.runner.session.receipts
        self.assertEqual(len(receipts), 6)
        self.assertTrue(all(receipts.count(receipt) == 2 for receipt in receipts))
        self.assertEqual(items["fixture query delivery"][0], "pass")

    def test_lookup_faults_fail_check_a(self):
        for fault, fragment in (("lookup exit", "dscacheutil exit 1"),
                                ("lookup wrong address", "not the slot's answer"),
                                ("lookup ipv6", "1 IPv6 address(es)"),
                                ("lookup wrong name", "expected one named the query"),
                                ("lookup empty", "0 entr(ies)"),
                                ("lookup unreadable", "not a name or an address"),
                                ("lookup late", "the answer came at or after"),
                                ("no receipt", "no receipt from A's fixture"),
                                ("receipt other slot", "a receipt from B for A's nonce"),
                                ("stray receipt", "a receipt from A for a nonce never asked")):
            with self.subTest(fault):
                fixture, code, items = self.run_dns(fault)
                self.assertIn(code, (runner.EXIT_FAIL, runner.EXIT_STOP), fixture.output)
                self.assertEqual(items[self.CHECKS[0]][0], "fail", items)
                self.assertIn(fragment, items[self.CHECKS[0]][1])

    def test_a_stray_receipt_during_the_look_at_the_receipts_fails_the_lookup(self):
        # The reader thread adds both receipts after the look at the fault and
        # before the next one. The second reading of the clock after the lookup
        # lies there.
        def setup(fixture):
            host, readings = fixture.host, []
            lookup, monotonic = host.lookup, host.monotonic

            def first_lookup(name, query):
                if host.lookup_count == 0:
                    readings.append(query.partition(".")[0])
                return lookup(name, query)

            def reading():
                if readings:
                    readings.append(None)
                    if len(readings) == 3:
                        session, nonce = fixture.runner.session, readings[0]
                        readings.clear()
                        session.receipts.append(("A", "n" + "f" * 16))
                        session.receipt_fault = "a receipt from A for a nonce never asked"
                        session.receipts.append(("A", nonce))
                return monotonic()

            host.lookup, host.monotonic = first_lookup, reading

        fixture, code, items = self.run_dns("no receipt", setup=setup)
        self.assertNotEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(items[self.CHECKS[0]][0], "fail", items)
        self.assertIn("a receipt from A for a nonce never asked", items[self.CHECKS[0]][1])

    def test_a_stray_receipt_after_a_passed_lookup_still_fails_delivery(self):
        fixture, code, items = self.run_dns("late stray receipt")
        self.assertEqual(items[self.CHECKS[0]][0], "pass", items)
        self.assertNotEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertEqual(items["fixture query delivery"],
                         ("fail", "a receipt from A for a nonce never asked"))

    def test_a_failed_later_lookup_fails_delivery_after_a_pass(self):
        fixture, code, items = self.run_dns("second lookup fails")
        self.assertEqual(items[self.CHECKS[0]][0], "pass", items)
        self.assertEqual(items[self.CHECKS[2]][0], "fail", items)
        self.assertEqual(items["fixture query delivery"], ("fail", "1 of 3 required lookups passed (2 started)"))
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)

    def test_a_wrong_slot_receipt_after_a_passed_lookup_fails_delivery(self):
        fixture, code, items = self.run_dns("late wrong-slot receipt")
        self.assertEqual(items[self.CHECKS[0]][0], "pass", items)
        self.assertEqual(items["fixture query delivery"], ("fail", "a receipt from B for A's nonce"))
        self.assertNotEqual(code, runner.EXIT_PASS, fixture.output)

    def test_an_unverified_event_stream_fails_delivery(self):
        fixture, code, items = self.run_dns(scenario="dns-seq-gap")
        self.assertEqual(items["fixture query delivery"], ("fail", "the fixture event stream was not verified"))

    def test_a_fixture_lost_while_waiting_for_a_receipt_is_exit_9(self):
        fixture, code, items = self.run_dns("lose during receipt")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("the broker lost the fixture", fixture.output)
        self.assertIn(self.ended(fixture), ("abort keep-evidence fixture-lost", "abort keep-evidence fixture-stop"))
        self.assertNotIn("fixture query delivery", items)
        # The loss ended the receipt wait itself, not its deadline.
        self.assertNotIn("no receipt from A's fixture", fixture.output)

    def test_a_malformed_receipt_is_a_fixture_fault(self):
        fixture, code, items = self.run_dns(scenario="dns-malformed-receipt")
        self.assertEqual(code, runner.EXIT_FAIL, fixture.output)
        self.assertIn("a malformed fixture event", items["fixture stop"][1])

    def test_lookup_output_is_read_strictly(self):
        call = lambda text, status=0: runner.Call("lookup", status, text.encode(), b"", False, None)
        query, answer = "n0123456789abcdef.a.fixture.test", "203.0.113.65"
        good = f"name: {query}\nip_address: {answer}\n\n"
        self.assertIsNone(runner.lookup_problem(call(good), query, answer))
        self.assertIsNone(runner.lookup_problem(call(good.replace(query, query.upper() + ".")), query, answer))
        for text, fragment in ((good + good, "2 entr(ies)"), (good.replace("ip_address", "ip address"), "not a name"),
                               (good + f"ip_address: {answer}\n", "2 IPv4"), ("name: x\n", "expected one named"),
                               (f"name: {query}\n", "0 IPv4 address(es), expected"), ("\xff", "not ASCII")):
            with self.subTest(text):
                self.assertIn(fragment, runner.lookup_problem(runner.Call("lookup", 0, text.encode("latin-1"), b"",
                                                                          False, None), query, answer))

    def test_a_lost_fixture_is_exit_9_with_the_evidence(self):
        fixture, code, items = self.run_dns(scenario="dns-lost")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("the broker lost the fixture", fixture.output)
        # The loss is seen at the runner's next call: before the checks it is
        # kept as fixture-lost; during a connect the attempt may not be owned
        # yet, and the stop that cannot end it keeps fixture-stop.
        self.assertIn(self.ended(fixture), ("abort keep-evidence fixture-lost", "abort keep-evidence fixture-stop"))

    def test_a_resolver_that_outlives_its_disconnect_is_not_confirmed(self):
        fixture, code, items = self.run_dns("dns lingers")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertEqual(items[self.CHECKS[0]][0], "fail")
        self.assertIn("slot A's domain or server is in the resolver configuration", items[self.CHECKS[0]][1])
        self.assertEqual(self.ended(fixture), "abort keep-evidence dns-unconfirmed")
        self.assertNotIn("fixture-dns-withdraw", self.steps(fixture))

    def test_a_resolver_after_the_withdrawal_is_not_confirmed(self):
        fixture, code, items = self.run_dns("dns after revoke")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("fixture-dns-withdraw", self.steps(fixture))
        self.assertNotIn("fixture-stop", self.steps(fixture))
        self.assertEqual(self.ended(fixture), "abort keep-evidence dns-unconfirmed-after-revoke")

    def test_publication_faults_fail_check_a(self):
        for fault, fragment in (("dns missing", "0 resolver blocks name slot A's"),
                                ("dns second block", "2 resolver blocks name slot A's"),
                                ("dns wrong server", "expected a.fixture.test with 192.0.2.53 only"),
                                ("dns scoped", "the scoped section names slot A's"),
                                ("dns unreadable", "could not be read strictly"),
                                ("no guard", "192.0.2.52/31")):
            with self.subTest(fault):
                fixture, code, items = self.run_dns(fault)
                self.assertIn(code, (runner.EXIT_FAIL, runner.EXIT_STOP), fixture.output)
                self.assertEqual(items[self.CHECKS[0]][0], "fail", items)
                self.assertIn(fragment, items[self.CHECKS[0]][1])

    def test_a_lease_count_the_attempts_cannot_explain_is_exit_9(self):
        fixture, code, items = self.run_dns("lease extra")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("2 helper leases with 1 fixture profile(s) connected and 1 active", fixture.output)
        self.assertEqual(self.ended(fixture), "abort keep-evidence lease-mismatch")
        self.assertEqual(fixture.runner.owned, {})


class SupervisedDNSTests(FixtureCase):
    CHECKS = CheckTests.CHECKS
    TWO = "check two at once"

    def setUp(self):
        CheckTests.setUp(self)
        self.addCleanup(setattr, runner, "DNS_SETTLE", runner.DNS_SETTLE)
        runner.DNS_SETTLE = 3

    def run_supervised(self, *faults, person="answers", setup=None, supervised=True):
        fixture = self.fixture("pass", phases="all", dns=True, supervised=supervised)
        fixture.host.app.faults.update(faults)
        fixture.host.person_action = person
        if setup is not None:
            setup(fixture)
        code = fixture.execute()
        return fixture, code, fixture.items()

    def b_disconnects(self, fixture):
        """Every disconnect of B, in order (check B's cancel is the first)."""
        return [n for n in fixture.host.calls if n.startswith("disconnect --attempt B")]

    def assert_two_failed(self, fixture, code, items, fragment, exit_code=runner.EXIT_FAIL):
        self.assertEqual(code, exit_code, fixture.output)
        self.assertEqual(items[self.TWO][0], "fail", items)
        self.assertIn(fragment, items[self.TWO][1])
        self.assertEqual(items[self.CHECKS[3]][0], "skipped")

    def test_arguments(self):
        parse = runner.parse_arguments
        base = ["--sha", SHA, "--app-run", "a", "--run", "r", "--phases", "all"]
        self.assertTrue(parse(base + ["--dns-fixture", "--dns-supervised"], {}, terminal=True).dns_supervised)
        self.assertFalse(parse(base + ["--dns-fixture"], {}, terminal=False).dns_supervised)
        for argv, terminal in ((base + ["--dns-supervised"], True),
                               (base + ["--dns-fixture", "--dns-supervised"], False)):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse(argv, {}, terminal=terminal)

    def test_a_passing_supervised_session(self):
        fixture, code, items = self.run_supervised()
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        for name in self.CHECKS + ["fixture teardown", "check leases", "fixture stop"]:
            self.assertEqual(items[name][0], "pass", (name, items[name]))
        detail = items[self.TWO][1]
        self.assertIn("A's resolver [domain: a.fixture.test", detail)
        self.assertIn("B's resolver [domain: b.fixture.test; nameserver[0]: 198.51.100.53", detail)
        self.assertRegex(detail, r"n[0-9a-f]{16}\.b\.fixture\.test -> 203\.0\.113\.66, 1 receipt\(s\) from B")
        self.assertIn("B's cancel", items[self.CHECKS[1]][1] + " B's cancel")  # check B unchanged
        self.assertIn("cancelled by its token", items[self.CHECKS[1]][1])
        self.assertIn("guarded quit accepted", items[self.CHECKS[3]][1])
        # A alone, A and B both connected, A after B's disconnect: four.
        delivery = items["fixture query delivery"]
        self.assertEqual(delivery[0], "pass", delivery)
        self.assertEqual((delivery[1].count("-> 203.0.113.65"), delivery[1].count("-> 203.0.113.66")), (3, 1))
        self.assertEqual(sorted(fixture.runner.session.expected_nonces.values()), ["A", "A", "A", "B"])
        self.assertEqual(len(fixture.host.told), 1)
        self.assertIn(runner.FIXTURE_B_ANSWER, fixture.host.told[0])
        self.assertIn(ID_B, fixture.host.told[0])
        self.assertIn("Supervised: stay at this Mac", fixture.output)
        self.assertEqual(fixture.runner.owned, {})

    def test_without_the_flag_nothing_changes(self):
        fixture, code, items = self.run_supervised(supervised=False)
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        self.assertIn("B's cancel left A's resolver", items[self.TWO][1])
        self.assertEqual(fixture.host.told, [])
        self.assertNotIn("Supervised", fixture.output)
        self.assertEqual(sorted(fixture.runner.session.expected_nonces.values()), ["A", "A", "A"])

    def test_a_cancel_in_the_app_fails_the_check_and_the_teardown_is_clean(self):
        fixture, code, items = self.run_supervised(person="cancels")
        self.assert_two_failed(fixture, code, items, "supervised B connect: ")
        self.assertEqual(items["fixture teardown"][0], "fail")  # A was still connected
        self.assertEqual(items["check leases"][0], "pass")
        self.assertEqual(fixture.runner.owned, {})

    def test_no_answer_ends_at_the_deadline_and_the_teardown_cancels_b_by_its_token(self):
        self.addCleanup(setattr, runner, "SUPERVISED_WAIT", runner.SUPERVISED_WAIT)
        runner.SUPERVISED_WAIT = 1.5
        fixture, code, items = self.run_supervised(person="ignores")
        self.assert_two_failed(fixture, code, items, "B was not connected before the deadline")
        self.assertIn("within 1 s", fixture.host.told[0])
        self.assertIn("B was still active", items["fixture teardown"][1])
        self.assertEqual(self.b_disconnects(fixture), ["disconnect --attempt B"] * 2)
        self.assertEqual(fixture.runner.owned, {})

    def test_an_answer_at_or_after_the_deadline_does_not_count(self):
        fixture, code, items = self.run_supervised(person="answers late")
        self.assert_two_failed(fixture, code, items, "B was not connected before the deadline")

    def test_an_exit_after_the_deadline_does_not_count(self):
        self.addCleanup(setattr, runner, "SUPERVISED_WAIT", runner.SUPERVISED_WAIT)
        runner.SUPERVISED_WAIT = 1.5
        fixture, code, items = self.run_supervised(person="never exits")
        self.assert_two_failed(fixture, code, items, "did not exit before the deadline")

    def test_a_replacing_attempt_is_exit_9_and_left_untouched(self):
        fixture, code, items = self.run_supervised(person="replaces")
        self.assert_two_failed(fixture, code, items, "supervised B connect: ", runner.EXIT_STOP)
        self.assertIn("not this run's", fixture.output)
        self.assertEqual(fixture.host.app.current[ID_B], FakeApp.FOREIGN)
        self.assertEqual(fixture.host.app.profiles[ID_B]["state"], "connected")

    def test_a_result_for_another_attempt_stops_at_once(self):
        fixture, code, items = self.run_supervised(person="foreign result")
        self.assertEqual(code, runner.EXIT_STOP, fixture.output)
        self.assertIn("a result for another attempt on fixture profile B", fixture.output)
        # Nothing more is sent to the app: no disconnect of B by any token.
        self.assertEqual(self.b_disconnects(fixture), ["disconnect --attempt B"])
        self.assertNotIn("disconnect --attempt A on stop", fixture.host.calls)
        self.assertEqual(fixture.host.app.current[ID_B], FakeApp.FOREIGN)
        self.assertEqual(fixture.host.app.profiles[ID_B]["state"], "connected")

    def test_the_activation_expiry_shortens_the_wait(self):
        def near(fixture):
            fixture.host.wall_now = 1_800_000_600 - runner.SUPERVISED_RESERVE - 100
        fixture, code, items = self.run_supervised(setup=near)
        self.assertEqual(code, runner.EXIT_PASS, fixture.output)
        left = int(fixture.host.told[0].split("within ")[1].split(" s")[0])
        self.assertTrue(80 <= left <= 100, left)

    def test_no_time_left_before_the_expiry_fails_before_b_starts(self):
        def late(fixture):
            fixture.host.wall_now = 1_800_000_600 - runner.SUPERVISED_RESERVE
        fixture, code, items = self.run_supervised(setup=late)
        self.assert_two_failed(fixture, code, items, "no time left")
        self.assertEqual(fixture.host.told, [])
        # B still as check B's cancel left it: never started again.
        self.assertEqual(fixture.host.app.profiles[ID_B]["state"], "failed")
        self.assertNotIn(ID_B, fixture.host.app.current)

    def awaiting(self, clock, exit_code=0, exit_at=None):
        """A runner and B's stub tool: one reached result line for the
        token, read at clock[0]; wait_exit records its bound and moves the
        clock to exit_at."""
        checker = runner.Runner.__new__(runner.Runner)
        checker.check_ids = {"B": ID_B}
        token = "00000001-0000-4000-8000-000000000000"
        reached = json.dumps({"attempt": token, "event": "result",
                              "result": {"outcome": "reached", "state": {"id": ID_B, "state": "connected"}}})
        bounds = []

        class Host:
            def monotonic(self):
                return clock[0]

        class Tool:
            problem = None

            def next_line(self, deadline):
                return reached

            def wait_exit(self, seconds):
                bounds.append(seconds)
                if exit_at is not None:
                    clock[0] = exit_at
                return exit_code
        checker.host = Host()
        return checker, Tool(), token, bounds

    def test_a_result_read_at_the_deadline_does_not_count(self):
        checker, tool, token, _ = self.awaiting([100.0])
        with self.assertRaises(runner.CheckFailed) as failed:
            checker.await_answered(tool, token, 100.0)
        self.assertIn("not connected before the deadline", str(failed.exception))

    def test_the_exit_wait_is_capped_to_the_time_left_and_a_late_exit_does_not_count(self):
        checker, tool, token, bounds = self.awaiting([99.5])
        checker.await_answered(tool, token, 100.0)
        self.assertEqual(bounds, [0.5])
        checker, tool, token, bounds = self.awaiting([99.5], exit_at=100.0)
        with self.assertRaises(runner.CheckFailed) as failed:
            checker.await_answered(tool, token, 100.0)
        self.assertIn("did not exit before the deadline", str(failed.exception))

    def test_the_check_window_also_bounds_the_wait(self):
        checker = runner.Runner.__new__(runner.Runner)

        class Host:
            def monotonic(self):
                return 1000.0
        checker.host = Host()
        checker.dns_expires = 1000.0 + 3 * 3600
        checker.checks_end = 1000.0 + runner.SUPERVISED_RESERVE + 50
        self.assertEqual(checker.supervised_deadline(), 1050.0)
        checker.dns_expires = None
        with self.assertRaises(runner.CheckFailed):
            checker.supervised_deadline()

    def test_a_missing_b_resolver_or_guard_with_both_connected_fails(self):
        for fault, fragment in (("dns no B", "0 resolver blocks name slot B"),
                                ("no guard B", "B's routes are")):
            with self.subTest(fault=fault):
                fixture, code, items = self.run_supervised(fault)
                self.assertEqual(items[self.TWO][0], "fail", items)
                self.assertIn(fragment, items[self.TWO][1])
                self.assertIn("with both connected", items[self.TWO][1])

PER_TEST_GUARD = 60


class GuardedResult(unittest.TextTestResult):
    def startTest(self, test):
        faulthandler.dump_traceback_later(PER_TEST_GUARD, exit=True)
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        faulthandler.cancel_dump_traceback_later()


WORKERS = 4


def test_names():
    """Every test of this file, as unittest finds them."""
    def names(suite):
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                yield from names(item)
            else:
                yield ".".join(item.id().split(".")[-2:])
    return list(names(unittest.defaultTestLoader.loadTestsFromModule(sys.modules["__main__"])))


def run_worker(record, names):
    """Runs `names` here and writes which ones finished, and whether all passed."""
    finished = []

    class Recorded(GuardedResult):
        def stopTest(self, test):
            super().stopTest(test)
            finished.append(".".join(test.id().split(".")[-2:]))

    suite = unittest.defaultTestLoader.loadTestsFromNames(names, sys.modules["__main__"])
    result = unittest.TextTestRunner(resultclass=Recorded).run(suite)
    passed = result.wasSuccessful() and not result.skipped and not result.expectedFailures
    Path(record).write_text(json.dumps({"finished": finished, "passed": passed}))
    return 0 if passed else 1


def problems(expected, records):
    """What is wrong with the workers' records; empty only when every expected test ran once and all passed."""
    found, finished = [], []
    for number, (code, record) in enumerate(records):
        if code != 0:
            found.append(f"process {number} exited {code}")
        if record is None:
            found.append(f"process {number} left no record")
            continue
        if record["passed"] is not True:
            found.append(f"process {number} reports a failure")
        finished += record["finished"]
    if sorted(finished) != sorted(expected):
        missing, extra = sorted(set(expected) - set(finished)), len(finished) - len(set(finished))
        found.append(f"{len(finished)} tests ran, {len(expected)} expected; not run: {missing[:5]}; repeated: {extra}")
    if not expected or len(set(expected)) != len(expected):
        found.append("the list of tests is empty or names one twice")
    return found


def wait_unreaped(processes):
    """Returns once every process has ended, without reaping any: its number, and its group's, stays reserved."""
    with closing(select.kqueue()) as queue:
        waiting = 0
        for process in processes:
            try:
                queue.control([select.kevent(process.pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                             select.KQ_NOTE_EXIT)], 0)
                waiting += 1
            except ProcessLookupError:
                pass  # it has ended already
        while waiting:
            waiting -= len(queue.control(None, waiting))


def group_members(leader):
    """The processes of the group `leader` leads that have not ended."""
    listing = subprocess.run(["/bin/ps", "-axo", "pid=,pgid=,stat="], capture_output=True, text=True, check=True).stdout
    rows = [line.split() for line in listing.splitlines()]
    return [int(pid) for pid, group, state in rows if int(group) == leader and not state.startswith("Z")]


def end_group(process):
    """Ends the process group `process` leads, proves that nobody in it is left, and only then reaps the leader.

    `process` must not have been reaped: until then no other group can have its number. An error from the signal proves
    nothing (a group of ended processes answers EPERM too), so the process list decides.
    """
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    deadline = time.monotonic() + 10
    while left := group_members(process.pid):
        if time.monotonic() > deadline:
            raise RuntimeError(f"processes {left} of a test group could not be ended")
        time.sleep(0.05)
    process.wait()


def run_together(commands, logs):
    """Runs `commands` at once, each writing to its log, and returns their exit codes.

    Whatever goes wrong, a command that cannot start or one that dies before its children included, nothing of the
    groups they lead is left when this returns. It raises when that cannot be shown.
    """
    started, failures = [], []
    try:
        for command, log in zip(commands, logs):
            with open(log, "wb") as out:
                started.append(subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                                start_new_session=True))
        wait_unreaped(started)
    finally:
        for process in started:
            try:
                end_group(process)
            except (RuntimeError, subprocess.CalledProcessError) as error:
                failures.append(str(error))
        if failures:
            raise RuntimeError("; ".join(failures))
    return [process.returncode for process in started]


def run_all():
    names, started = test_names(), time.monotonic()
    with tempfile.TemporaryDirectory() as folder:
        files = [(Path(folder) / f"{number}.json", Path(folder) / f"{number}.log") for number in range(WORKERS)]
        codes = run_together([[sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(record), *names[number::WORKERS]]
                              for number, (record, _) in enumerate(files)], [log for _, log in files])
        records = []
        for (record, log), code in zip(files, codes):
            sys.stdout.write(log.read_text(errors="replace"))
            try:
                records.append((code, json.loads(record.read_text())))
            except (OSError, ValueError):
                records.append((code, None))
    found = problems(names, records)
    for line in found:
        print(f"FAILED: {line}")
    print(f"Ran all {len(names)} tests once in {WORKERS} processes, {time.monotonic() - started:.1f} s: "
          + ("FAILED" if found else "OK"))
    return 1 if found else 0


class SplitRunTests(unittest.TestCase):
    """The check that lets the tests run in several processes."""

    ONE, TWO = {"finished": ["A.a", "A.c"], "passed": True}, {"finished": ["A.b"], "passed": True}
    ALL = ["A.a", "A.b", "A.c"]

    def test_every_test_once_and_passed_is_accepted(self):
        self.assertEqual(problems(self.ALL, [(0, self.ONE), (0, self.TWO)]), [])

    def test_anything_else_is_refused(self):
        one, two = (0, self.ONE), (0, self.TWO)
        for name, expected, records in (
            ("a test did not run", self.ALL, [one, (0, {"finished": [], "passed": True})]),
            ("a test ran twice", self.ALL, [one, two, two]),
            ("a test nobody expected", self.ALL[:2], [one, two]),
            ("a process failed", self.ALL, [one, (1, self.TWO)]),
            ("a process died without a record", self.ALL, [one, two, (0, None)]),
            ("a failure with exit 0", self.ALL, [one, (0, dict(self.TWO, passed=False))]),
            ("no tests at all", [], [(0, {"finished": [], "passed": True})]),
            ("one name twice", ["A.a", "A.a"], [(0, {"finished": ["A.a", "A.a"], "passed": True})]),
        ):
            with self.subTest(name):
                self.assertNotEqual(problems(expected, records), [])

    def together(self, *commands):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.pids = Path(folder.name) / "pids"
        return run_together([[part.replace("PIDS", str(self.pids)) for part in command] for command in commands],
                            [Path(folder.name) / str(number) for number in range(len(commands))])

    def assert_ended(self, count=1):
        pids = self.pids.read_text().split()
        self.assertEqual(len(pids), count)
        for pid in map(int, pids):
            deadline = time.monotonic() + 5  # launchd reaps an orphan a moment after it was killed
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.02)
            else:
                self.fail(f"process {pid} is still there")

    def test_a_group_is_signalled_only_while_its_leader_is_unreaped(self):
        real, seen = os.killpg, []

        def watched(group, number):
            state = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(group)], capture_output=True, text=True).stdout.strip()
            seen.append(state[:1])
            real(group, number)

        os.killpg = watched
        self.addCleanup(setattr, os, "killpg", real)
        self.assertEqual(self.together(["/bin/sh", "-c", "exit 0"], ["/bin/sh", "-c", "sleep 0.3"]), [0, 0])
        self.assertEqual(seen, ["Z", "Z"])  # ended, but still holding their numbers

    def test_a_group_that_cannot_be_ended_is_an_error(self):
        real = globals()["group_members"]
        clock = iter(range(0, 1000, 6))
        globals()["group_members"] = lambda leader: [leader]
        self.addCleanup(globals().__setitem__, "group_members", real)
        monotonic = time.monotonic
        time.monotonic = lambda: next(clock)
        try:
            with self.assertRaisesRegex(RuntimeError, "could not be ended"):
                self.together(["/bin/sh", "-c", "exit 0"])
        finally:
            time.monotonic = monotonic

    def test_a_process_that_dies_before_its_child_takes_the_child_along(self):
        started = time.monotonic()
        codes = self.together(["/bin/sh", "-c", "sleep 30 & echo $! >PIDS; kill -9 $$"], ["/bin/sh", "-c", "exit 0"])
        self.assertEqual(codes, [-signal.SIGKILL, 0])  # which fails the check
        self.assert_ended()
        self.assertLess(time.monotonic() - started, 20)  # ended, not waited for

    def test_a_process_that_ends_early_does_not_cut_off_the_others(self):
        codes = self.together(["/bin/sh", "-c", "exit 3"], ["/bin/sh", "-c", "echo $$ >PIDS; sleep 0.5; exit 4"])
        self.assertEqual(codes, [3, 4])
        self.assert_ended()

    def test_a_process_that_cannot_start_leaves_none_behind(self):
        real, waiting = subprocess.Popen, self

        class SecondWaits(real):
            def __init__(self, command, **options):
                if command[0] == "/nonexistent":
                    deadline = time.monotonic() + 10
                    while not (waiting.pids.exists() and waiting.pids.read_text().endswith("\n")) and time.monotonic() < deadline:
                        time.sleep(0.02)
                super().__init__(command, **options)

        subprocess.Popen = SecondWaits
        self.addCleanup(setattr, subprocess, "Popen", real)
        with self.assertRaises(FileNotFoundError):
            self.together(["/bin/sh", "-c", "echo $$ >PIDS; sleep 30"], ["/nonexistent"])
        self.assert_ended()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        sys.exit(run_worker(sys.argv[2], sys.argv[3:]))
    if len(sys.argv) == 1:
        sys.exit(run_all())
    if sys.argv[1:2] == ["--stub-broker"]:
        stub_broker(sys.argv[2])
        sys.exit(0)
    if sys.argv[1:2] == ["--stub-fixture"]:
        stub_fixture(sys.argv[2])
        sys.exit(0)
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=GuardedResult))
