#!/usr/bin/python3 -I
"""Stub tests for Scripts/run-live-session: no sudo, no root, no live app.

A stub broker (this file, run with --stub-broker) speaks the broker's pipe
protocol; a fake host answers every external tool. Run with
`task test:live-session-runner`.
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
from contextlib import redirect_stdout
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

    def emit(event):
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
    itinerary = list(runner.M1_ITINERARY)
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
        if command == "abort":
            emit({"event": "session-ended", "outcome": "safety-stop", "reason": "abort requested",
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
        self.renames = []
        self.rename_fault = None
        self.app_running = True
        self.helper = "ready"
        self.real = {}  # call name -> argv run for real through the recorder
        self.sudo_statuses = []  # sudo -k results to return, in order; 0 after
        self.sudo_checks = []  # sudo -n true results, in order; 1 (refused) after
        self.before_status = {}  # zeovpn call name -> hook run before it answers
        self.status_answer = None  # (status, stdout) for every status read
        self.remove_noop = self.quit_noop = self.process_lingers = self.launchd_lingers = False
        self.ticket_marker = self.root / "sudo-ticket"  # written by a stub sudo that authenticates
        self.launched = []
        self.after_launch = None
        self.signals = []
        self.signals_blocked = False
        self.resets_with_launch_alive = []
        self.watch = None

    def run(self, name, argv, timeout, **kwargs):
        self.calls.append(name)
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
            present = self.helper == "ready" and self.app_running or self.launchd_lingers
            return runner.Call(name, 0 if present else 113, b"", b"", False, None)
        if name == "app process":
            return runner.Call(name, 0 if self.app_running or self.process_lingers else 1, b"", b"", False, None)
        if name.startswith("pgrep"):
            return runner.Call(name, 1, b"", b"", False, None)
        if name == "open app":
            self.app_running = True
        if name == "ditto app":
            shutil.copytree(argv[1], argv[2], symlinks=True, dirs_exist_ok=True)
        return runner.Call(name, 0, b"", b"", False, None)

    def zeovpn(self, name, args, timeout=60, app=None):
        if name in self.real:
            return self.run(name, None, timeout)
        if name == "helper install" and self.tools.get("approval"):
            self.calls.append(name)
            return runner.Call(name, 4, b"{}", b"", False, None)
        self.calls.append(name)
        if name in self.before_status:
            self.before_status[name]()
        if args[:2] == ["status", "--json"] and self.status_answer is not None:
            status, out = self.status_answer
            return runner.Call(name, status, out, b"", False, None if status is not None else "timed out")
        if args[:2] == ["status", "--json"]:
            if not self.app_running:
                return runner.Call(name, 69, b"", b"", False, None)
            status = {"app": {"store": "ok", "helperText": "-", "helper": self.helper},
                      "profiles": [{"id": "1", "name": "Profile A", "state": "disconnected", "cleanup": None}]}
            return runner.Call(name, 0, json.dumps(status).encode(), b"", False, None)
        if args[:2] == ["helper", "remove"]:
            if not self.remove_noop:
                self.helper = "notInstalled"
        elif args[:1] == ["quit"]:
            if not self.quit_noop:
                self.app_running = False
        elif args[:2] == ["helper", "install"]:
            self.helper = "ready"
        return runner.Call(name, 0, b"{}", b"", False, None)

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
                                   env=dict(os.environ, ZEOVPN_TEST_TICKET=str(self.ticket_marker)))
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


def make_app(path, executable=b"app-binary"):
    (path / "Contents/MacOS").mkdir(parents=True)
    (path / "Contents/Helpers").mkdir(parents=True)
    (path / runner.APP_EXECUTABLE).write_bytes(executable)
    (path / "Contents/Helpers" / runner.RUNNER_IDENTIFIER).write_bytes(b"runner")
    (path / runner.ZEOVPN_IN_APP).write_bytes(b"cli")


class Fixture:
    """A temp repo with built products, a live app, an installed app and a run directory."""

    def __init__(self, scenario="pass"):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.repo = root / "repo"
        self.lane_bin = self.repo / ".build/privileged-lane/debug"
        self.lane_bin.mkdir(parents=True)
        for name in ("ZeoVPNSessionBroker", "ZeoVPNPrivilegedLane", "ZeoVPNPrivilegedGatewayFixture"):
            (self.lane_bin / name).write_bytes(name.encode())
        self.live_app = self.repo / ".build/live-app" / SHA / "app1/DerivedData/Build/Products/Integration" / runner.APP_NAME
        make_app(self.live_app, b"reviewed-build")
        self.host = FakeHost(root, scenario, tools={"lane bin path": (0, str(self.lane_bin).encode() + b"\n")})
        make_app(self.host.applications / runner.APP_NAME, b"old-build")
        self.run_dir = root / "run"
        self.run_dir.mkdir(mode=0o700)
        self.host.recorder = runner.Recorder(self.run_dir)
        args = SimpleNamespace(sha=SHA, app_run="app1", run="r1", phases="root,helper", real_gateways=False)
        self.runner = runner.Runner(args, self.host, self.run_dir, repo=self.repo)

    def execute(self):
        with redirect_stdout(io.StringIO()) as out:
            code = self.runner.execute()
        self.output = out.getvalue()
        return code

    def installed(self):
        return (self.host.applications / runner.APP_NAME / runner.APP_EXECUTABLE).read_bytes()

    def close(self):
        self.temp.cleanup()


class FixtureCase(unittest.TestCase):
    def fixture(self, scenario="pass"):
        fixture = Fixture(scenario)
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

    def test_refuses_all_phases_and_real_gateways_until_m2(self):
        self.refused("--sha", SHA, "--app-run", "a", "--run", "r", "--phases", "all")
        self.refused("--sha", SHA, "--app-run", "a", "--run", "r", "--real-gateways")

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
        text = runner.describe_manifest(SHA, data)
        self.assertIn(hashlib.sha256(data).hexdigest(), text)
        self.assertIn("example-agent", text)
        self.assertNotIn("quiescence", json.loads(runner.build_manifest(SHA, "root,helper", artifacts, None)))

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
        self.assertEqual([i["grade"] for i in summary["items"]], ["pass", "pass"])
        self.assertTrue((fixture.run_dir / "summary-share.txt").exists())
        self.assertIn("EXIT 0", fixture.output)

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


if __name__ == "__main__":
    if sys.argv[1:2] == ["--stub-broker"]:
        stub_broker(sys.argv[2])
        sys.exit(0)
    # The suite is part of task test: a hang fails it within a minute, with
    # every thread's stack, instead of holding the gate.
    faulthandler.dump_traceback_later(60, exit=True)
    unittest.main()
