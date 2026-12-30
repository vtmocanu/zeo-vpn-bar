#!/usr/bin/env python3
"""Offline launcher controls. All privileged/system preflight calls are stubbed."""
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("launcher", Path(__file__).with_name("run-network-measurement-spike.py"))
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def console_worker(directory, batch_status):
    """Real capture/launch with real desktop children; no system/sudo commands."""
    code = r'''
import pathlib, sys
name, directory, batch_status = sys.argv[1:]
directory = pathlib.Path(directory)
if name == "plan":
    print('sudo /usr/bin/install -d "unused stub staging"')
elif name == "stage":
    (directory / "lane-bin").write_text("/example/staged\n")
elif name == "batch":
    print('Overall online baseline verification, after all affected case recoveries and restoring physical networking:')
    print('sudo "/example/staged/ZeoVPNPrivilegedLane" --network-spike-verify 0123456789abcdef')
    sys.stdout.flush()
    sys.stdout.buffer.write(b"x" * 131072)
    sys.stderr.buffer.write(b"y" * 131072)
    sys.exit(int(batch_status))
elif name == "verify":
    print("independent verification actually executed")
'''

    class DesktopRecorder(launcher.Recorder):
        def run(self, name, argv, **kwargs):
            return super().run(name, [sys.executable, "-c", code, name, str(directory), str(batch_status)])

    with patch.object(launcher, "preflight"):
        try:
            launcher.launch(Path("/example/source"), DesktopRecorder(directory), "store-lifetime")
        except RuntimeError as error:
            (directory / "expected-error").write_text(str(error))


class LauncherTests(unittest.TestCase):
    def test_only_explicit_online_selection(self):
        for value in ["", "store-lifetime,", "offline-publication", "empty-default", "unmatched-default", "full", "detach, offline-publication", "--help", "store-lifetime;true"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                launcher.selection(value)
        self.assertEqual(launcher.selection("store-lifetime,detach"), "store-lifetime,detach")
        for value in launcher.ONLINE:
            self.assertEqual(launcher.selection(value), value)

    def test_private_directory_outside_git_and_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 128)):
                directory = launcher.private_run(Path(temporary))
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
                with self.assertRaisesRegex(RuntimeError, "outside git"):
                    launcher.private_run(Path(temporary))
            directory.parent.chmod(0o755)
            with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 128)):
                with self.assertRaisesRegex(RuntimeError, "0700"):
                    launcher.private_run(Path(temporary))

    def preflight_results(self, registration=113, processes="/usr/bin/sudo\n", vpn="(Disconnected)"):
        return [subprocess.CompletedProcess([], registration, b"", b""),
                subprocess.CompletedProcess([], 0, processes, ""),
                subprocess.CompletedProcess([], 0, vpn, "")]

    def test_preflight_refuses_registered_helper_and_lookup_errors(self):
        for status in [0, 1, 13, -15]:
            with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results(status)):
                with self.assertRaisesRegex(RuntimeError, "registered.*lookup failed"):
                    launcher.preflight()

    def test_preflight_live_executable_not_orphan_wrapper_arguments(self):
        with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results()):
            launcher.preflight()
        with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results(processes="/example/" + launcher.HELPER)):
            with self.assertRaisesRegex(RuntimeError, "executable is live"):
                launcher.preflight()
        for client in ["/opt/example/bin/openconnect", "openvpn"]:
            with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results(processes="/usr/bin/sudo\n" + client + "\n")):
                with self.assertRaisesRegex(RuntimeError, "standalone VPN client is running"):
                    launcher.preflight()
        # The app's own runner and argv text naming a client are not clients.
        with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results(
                processes="/example/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner\n/usr/bin/openconnect-helper-notes\n")):
            launcher.preflight()
        for state in ["Connected", "Connecting", "Disconnecting"]:
            with patch.object(launcher.subprocess, "run", side_effect=self.preflight_results(vpn="(" + state + ")")):
                with self.assertRaisesRegex(RuntimeError, "VPN is active"):
                    launcher.preflight()

    def test_exact_overall_nonce_not_case_nonce_or_shell_text(self):
        lane = "/example/bin.123/ZeoVPNPrivilegedLane"
        marker = "Overall online baseline verification, after all affected case recoveries and restoring physical networking:\n"
        command = f'sudo "{lane}" --network-spike-verify 0123456789abcdef\n'
        self.assertEqual(launcher.overall_nonce(command + marker + command, lane), "0123456789abcdef")
        for output in [command, marker + command + marker + command, marker + command.replace("0123456789abcdef", "$(false)"), marker + command.replace(lane, "/foreign")]:
            with self.assertRaises(RuntimeError):
                launcher.overall_nonce(output, lane)

    def test_real_recorder_saves_both_streams_exact_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            recorder = launcher.Recorder(Path(temporary))
            status = recorder.run("stub", [sys.executable, "-c", "import sys; print('output'); print('diagnostic', file=sys.stderr); sys.exit(37)"])
            self.assertEqual(status, 37)
            self.assertEqual((Path(temporary) / "stub.stdout").read_text(), "output\n")
            self.assertEqual((Path(temporary) / "stub.stderr").read_text(), "diagnostic\n")
            receipt = json.loads((Path(temporary) / "statuses.json").read_text())["stub"]
            self.assertEqual(receipt["returncode"], 37)
            self.assertEqual(receipt["capture"], "complete")
            self.assertEqual(receipt["argv"][0], sys.executable)

    def test_recorder_reaps_timed_out_observation_and_retains_signal_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            recorder = launcher.Recorder(Path(temporary))
            with self.assertRaisesRegex(RuntimeError, "killed and reaped"):
                recorder.run("timeout", [sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.05)
            self.assertEqual(recorder.statuses["timeout"]["returncode"], -9)
            self.assertEqual(recorder.statuses["timeout"]["capture"], "complete")

    def test_spawn_failure_is_not_recorded_as_command_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            recorder = launcher.Recorder(Path(temporary))
            with self.assertRaises(OSError):
                recorder.run("absent", [str(Path(temporary) / "not-an-executable")])
            self.assertIsNone(recorder.statuses["absent"]["returncode"])
            self.assertEqual(recorder.statuses["absent"]["capture"], "not-started")

    def test_closed_and_stalled_console_still_capture_and_independently_verify(self):
        for mode in ["closed", "stalled"]:
            for batch_status in [0, 37]:
                with self.subTest(mode=mode, batch_status=batch_status), tempfile.TemporaryDirectory() as temporary:
                    directory = Path(temporary)
                    reader, writer = os.pipe()
                    try:
                        if mode == "closed":
                            os.close(reader)
                            reader = None
                        else:
                            # Keep the reader alive but never drain it. Fill to
                            # EAGAIN, then restore BLOCKING before the worker.
                            os.set_blocking(writer, False)
                            while True:
                                try:
                                    os.write(writer, b"z" * 4096)
                                except BlockingIOError:
                                    break
                            os.set_blocking(writer, True)
                        before = fcntl.fcntl(writer, fcntl.F_GETFL)
                        worker = subprocess.Popen([sys.executable, "-B", __file__, "--console-worker", str(directory), str(batch_status)], stdout=writer, stderr=writer)
                        try:
                            result = worker.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            worker.kill()
                            worker.wait()
                            self.fail("console backpressure prevented independent verification within five seconds")
                        self.assertEqual(result, 0)
                        mask = os.O_ACCMODE | os.O_NONBLOCK
                        self.assertEqual(fcntl.fcntl(writer, fcntl.F_GETFL) & mask, before & mask)
                        receipts = json.loads((directory / "statuses.json").read_text())
                        self.assertEqual(set(receipts), {"plan", "products", "authenticate", "stage", "batch", "verify"})
                        for name, receipt in receipts.items():
                            self.assertEqual(receipt["returncode"], batch_status if name == "batch" else 0)
                            self.assertEqual(receipt["capture"], "complete")
                        self.assertEqual((directory / "verify.stdout").read_text(), "independent verification actually executed\n")
                        self.assertTrue((directory / "batch.stdout").read_bytes().endswith(b"x" * 131072))
                        self.assertEqual((directory / "batch.stderr").read_bytes(), b"y" * 131072)
                        self.assertEqual((directory / "expected-error").exists(), batch_status != 0)
                    finally:
                        os.close(writer)
                        if reader is not None:
                            os.close(reader)

    def test_empty_console_pipe_receives_event_and_preserves_blocking_mode(self):
        for blocking in [True, False]:
            reader, writer = os.pipe()
            try:
                os.set_blocking(writer, blocking)
                with os.fdopen(os.dup(writer), "wb", buffering=0) as console:
                    launcher.status("event", console)
                self.assertEqual(os.read(reader, 512), b"event\n")
                self.assertEqual(os.get_blocking(writer), blocking)
            finally:
                os.close(reader)
                os.close(writer)

    def run_stub_launch(self, batch=0, verify=0, missing_nonce=False, stage=0):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            calls = []
            canonical = 'sudo /usr/bin/install -d "canonical staging sentinel"'
            lane_bin = "/example/bin.123"

            class StubRecorder:
                def __init__(self):
                    self.directory = directory

                def run(self, name, argv, **kwargs):
                    calls.append((name, argv))
                    if name == "plan":
                        (directory / "plan.stdout").write_text('{}\n' + canonical + '\n')
                    if name == "stage":
                        (directory / "lane-bin").write_text(lane_bin + "\n")
                        return stage
                    if name == "batch":
                        output = "" if missing_nonce else 'Overall online baseline verification, after all affected case recoveries and restoring physical networking:\nsudo "' + lane_bin + '/ZeoVPNPrivilegedLane" --network-spike-verify 0123456789abcdef\n'
                        (directory / "batch.stdout").write_text(output)
                        return batch
                    if name == "verify":
                        return verify
                    return 0

            with patch.object(launcher, "preflight") as preflight:
                try:
                    launcher.launch(Path("/example/source"), StubRecorder(), "store-lifetime")
                    error = None
                except RuntimeError as caught:
                    error = str(caught)
                self.assertEqual(preflight.call_count, 2)
            return calls, error, canonical

    def test_canonical_staging_fresh_batch_and_independent_verify(self):
        calls, error, canonical = self.run_stub_launch()
        self.assertIsNone(error)
        self.assertEqual([name for name, _ in calls], ["plan", "products", "authenticate", "stage", "batch", "verify"])
        self.assertIn("\n" + canonical + "\n", dict(calls)["stage"][2])
        self.assertEqual(dict(calls)["batch"][2:], ["--network-spike", "--batches", "store-lifetime", "--online-preflight-confirmed"])
        self.assertEqual(dict(calls)["verify"][-2:], ["--network-spike-verify", "0123456789abcdef"])
        self.assertFalse(any(Path(arg).name in ["rm", "rmdir"] or "--network-spike-cleanup" == arg for _, argv in calls for arg in argv))

    def test_failure_and_interrupt_still_verify_without_masking_batch_failure(self):
        for status in [1, 69, 130, -2]:
            calls, error, _ = self.run_stub_launch(batch=status)
            self.assertEqual(calls[-1][0], "verify")
            self.assertIn("verification failed", error)
        _, error, _ = self.run_stub_launch(verify=69)
        self.assertIn("verification failed", error)

    def test_missing_manifest_never_invents_nonce_and_stage_failure_never_runs(self):
        calls, error, _ = self.run_stub_launch(missing_nonce=True)
        self.assertNotIn("verify", dict(calls))
        self.assertIn("unique overall baseline nonce", error)
        calls, error, _ = self.run_stub_launch(stage=1)
        self.assertNotIn("batch", dict(calls))
        self.assertIn("Staging failed", error)

    def test_partial_staging_shell_retains_exact_directory_and_failure(self):
        calls, _, canonical = self.run_stub_launch()
        script = dict(calls)["stage"][2]
        with tempfile.TemporaryDirectory() as temporary:
            receipt = Path(temporary) / "lane-bin"
            # Replace the entire canonical command with a non-root partial-stage
            # fixture. Exercise the real surrounding EXIT trap, not a copy.
            script = script.replace(canonical, "lane_bin='/example/staged with spaces'; (exit 37)")
            result = subprocess.run(["/bin/bash", "-c", script, "stage", str(receipt)])
            self.assertEqual(result.returncode, 37)
            self.assertEqual(receipt.read_text(), "/example/staged with spaces\n")

    def test_main_refuses_root_or_nonterminal_before_private_output_or_launch(self):
        argv = ["launcher", "--batches", "store-lifetime", "--online-preflight-confirmed"]
        with patch.object(sys, "argv", argv), patch.object(launcher, "private_run") as private:
            with patch.object(os, "getuid", return_value=0), self.assertRaises(SystemExit):
                launcher.main()
            with patch.object(os, "getuid", return_value=501), patch.object(os, "geteuid", return_value=501), patch.object(sys.stdin, "isatty", return_value=False), self.assertRaises(SystemExit):
                launcher.main()
            private.assert_not_called()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--console-worker":
        console_worker(Path(sys.argv[2]), int(sys.argv[3]))
    else:
        unittest.main()
