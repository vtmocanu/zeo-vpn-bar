#!/usr/bin/env python3
"""User-operated online batch launcher. Never invoke this script as root."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading


ONLINE = frozenset("publication positive silent failure negative unreachable truncation resolver-options match-domains-nosearch explicit-search resolver-selection negative-cache store-lifetime detach helper-kill lan-prefix lan-prefix-7b lan-prefix-7c confinement trusted-confinement guard-confinement guard-withdrawal tcp-working guard-tcp guard-tcp-detach tcp-hold-healthy guard-tcp-retry guard-tcp-calibrated guard-tcp-calibrated-pilot tcp-source-probe guard-tcp-new-attempts guard-coexistence guard-neighbour guard-replacement publication-marker configured-boundary readiness-boundary".split())
HELPER = "io.github.vtmocanu.zeo-vpn-bar.helper"
FOREIGN_VPN_CLIENTS = {"openconnect", "openvpn"}
CONSOLE_LOCK = threading.Lock()


def console(data, stream=None):
    """Lossy console only: one <=512-byte nonblocking write, never buffered IO.

    Files and other unsupported destinations are omitted. Serialize temporary
    flag changes across stdout/stderr aliases and restore caller flags. This
    bounds pipe backpressure, not arbitrary kernel/device stalls or private disk IO.
    """
    try:
        fd = (sys.stdout if stream is None else stream).fileno()
        with CONSOLE_LOCK:
            mode = os.fstat(fd).st_mode
            if not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or os.isatty(fd)):
                return
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            try:
                fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
                os.write(fd, data[:512])
            finally:
                fcntl.fcntl(fd, fcntl.F_SETFL, flags)
    except (OSError, ValueError, AttributeError):
        pass  # Console delivery is never a prerequisite for capture or recovery.


def status(message, stream=None):
    console((message + "\n").encode(errors="replace"), stream)


class ArgumentParser(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        if message:
            console(message.encode(errors="replace"), file)


def selection(value):
    if not value or any(member not in ONLINE for member in value.split(",")):
        raise argparse.ArgumentTypeError("Select explicit online batch IDs only; full/offline/default selections are refused.")
    return value


def private_run(home):
    state = home / "Library/Application Support/zeo-vpn-bar/network-spike-runs"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Resolve before checking git, including a symlinked Application Support.
    state = state.resolve(strict=True)
    if subprocess.run(["git", "-C", str(state), "rev-parse", "--show-toplevel"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        raise RuntimeError("Private state must be outside git.")
    info = state.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("Private state directory must be user-owned with mode 0700.")
    return Path(tempfile.mkdtemp(prefix="run-", dir=state))


class Recorder:
    def __init__(self, directory):
        self.directory = directory
        self.statuses = {}

    def save(self):
        pending = self.directory / "statuses.pending"
        with pending.open("w") as stream:
            json.dump(self.statuses, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        pending.replace(self.directory / "statuses.json")

    def run(self, name, argv, show_output=True, timeout=None, **kwargs):
        status(f"[{name}] starting")
        errors = []
        with (self.directory / (name + ".stdout")).open("xb") as out, (self.directory / (name + ".stderr")).open("xb") as err:
            try:
                child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
            except OSError as error:
                self.statuses[name] = {"returncode": None, "capture": "not-started", "argv": argv, "error": str(error)}
                self.save()
                raise

            def copy(source, saved, visible):
                try:
                    while True:
                        data = os.read(source.fileno(), 4096)
                        if not data:
                            break
                        saved.write(data)
                        saved.flush()
                        if show_output:
                            console(data, visible)
                except Exception as error:
                    errors.append(str(error))
                    child.terminate()

            threads = [threading.Thread(target=copy, args=(child.stdout, out, sys.stdout)),
                       threading.Thread(target=copy, args=(child.stderr, err, sys.stderr))]
            for thread in threads:
                thread.start()
            timed_out = False
            try:
                returncode = child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                child.kill()
                returncode = child.wait()
            for thread in threads:
                thread.join()
            child.stdout.close()
            child.stderr.close()
            os.fsync(out.fileno())
            os.fsync(err.fileno())
        self.statuses[name] = {"returncode": returncode, "capture": "failed" if errors else "complete", "argv": argv}
        self.save()
        status(f"[{name}] exit={returncode} capture={self.statuses[name]['capture']}")
        if errors:
            raise RuntimeError("Output capture failed; retained state requires review.")
        if timed_out:
            raise RuntimeError("Preflight observation timed out; child killed and reaped.")
        return returncode


def preflight(recorder=None, phase="preflight"):
    def inspect(name, argv, check=False):
        if recorder is None:
            return subprocess.run(argv, capture_output=True, text=True, check=check, timeout=5)
        label = phase + "-" + name
        status = recorder.run(label, argv, show_output=False, timeout=5)
        result = subprocess.CompletedProcess(argv, status,
                    (recorder.directory / (label + ".stdout")).read_text(errors="replace"),
                    (recorder.directory / (label + ".stderr")).read_text(errors="replace"))
        if check:
            result.check_returncode()
        return result

    result = inspect("helper-job", ["/bin/launchctl", "print", "system/" + HELPER])
    if result.returncode != 113:
        raise RuntimeError("Installed helper registered, or helper lookup failed.")
    result = inspect("executables", ["/bin/ps", "-axo", "comm="], check=True)
    # Executable identity, not argv text: orphan sudo wrappers are not helpers.
    names = {Path(line.strip()).name for line in result.stdout.splitlines()}
    if HELPER in names:
        raise RuntimeError("Installed helper executable is live.")
    # Standalone VPN clients bypass the system VPN list below but own routes
    # and resolvers that would contaminate every measurement.
    if names & FOREIGN_VPN_CLIENTS:
        raise RuntimeError("A standalone VPN client is running: " + ", ".join(sorted(names & FOREIGN_VPN_CLIENTS)) + ".")
    result = inspect("vpn-status", ["/usr/sbin/scutil", "--nc", "list"], check=True)
    if re.search(r"\((?:Connected|Connecting|Disconnecting)\)", result.stdout):
        raise RuntimeError("A system VPN is active or transitioning.")
    # This cannot detect all third-party VPN/encrypted DNS transports. The explicit
    # caller assertion is required as well; the root lane repeats its own guards.


def overall_nonce(output, lane):
    marker = "Overall online baseline verification, after all affected case recoveries and restoring physical networking:\n"
    expected = re.escape(f'sudo "{lane}" --network-spike-verify ') + r"([0-9a-f]{16})"
    matches = re.findall(re.escape(marker) + expected + r"(?:\r?\n|$)", output)
    if len(matches) != 1:
        raise RuntimeError("No unique overall baseline nonce; use retained recovery commands after review.")
    return matches[0]


def launch(root, recorder, batches):
    printer = root / "Scripts/print-privileged-lane-command.sh"
    if recorder.run("plan", [str(printer), "--network-spike", "--batches", batches, "--online-preflight-confirmed"]):
        raise RuntimeError("Canonical command printer failed.")
    lines = (recorder.directory / "plan.stdout").read_text().splitlines()
    staging = [line for line in lines if line.startswith("sudo /usr/bin/install -d ")]
    if len(staging) != 1:
        raise RuntimeError("Canonical staging command missing or ambiguous.")
    products = [root / ".build/privileged-lane/debug/ZeoVPNPrivilegedLane",
                root / ".build/privileged-lane/debug/ZeoVPNPrivilegedGatewayFixture",
                root / "DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"]
    if recorder.run("products", ["/usr/bin/shasum", "-a", "256", *map(str, products)]):
        raise RuntimeError("Cannot record product hashes.")
    preflight(recorder, "before-auth")
    if recorder.run("authenticate", ["sudo", "-v"]):
        raise RuntimeError("Administrator authentication failed.")
    preflight(recorder, "after-auth")
    # Execute the printer's exact staging line, not a parallel implementation.
    # The shell is unprivileged; only the canonical individual commands use sudo.
    script = ('trap \'status=$?; if [ -n "${lane_bin:-}" ]; then printf "%s\\n" "$lane_bin" > "$1"; fi; exit "$status"\' EXIT\n'
              + staging[0] + '\n')
    if recorder.run("stage", ["/bin/bash", "-c", script, "stage", str(recorder.directory / "lane-bin")]):
        raise RuntimeError("Staging failed; preserve logs and any staged files.")
    lane = (recorder.directory / "lane-bin").read_text().strip() + "/ZeoVPNPrivilegedLane"
    batch_status = recorder.run("batch", ["sudo", lane, "--network-spike", "--batches", batches, "--online-preflight-confirmed"])
    # Always independently verify when the overall manifest exists, even after
    # batch failure/interrupt. Do not clean up binaries or manifests automatically.
    nonce = overall_nonce((recorder.directory / "batch.stdout").read_text(), lane)
    verify_status = recorder.run("verify", ["sudo", lane, "--network-spike-verify", nonce])
    if batch_status or verify_status:
        raise RuntimeError("Batch or independent verification failed; review retained recovery output before VPN work.")
    status("Batch and independent baseline verification passed. Staged binaries and recovery manifests retained.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--batches", required=True, type=selection)
    parser.add_argument("--online-preflight-confirmed", required=True, action="store_true",
                        help="assert approved downtime, no active VPN/point-to-point egress, Private Relay/encrypted DNS disabled, and lane prerequisites checked")
    args = parser.parse_args()
    if os.getuid() == 0 or os.geteuid() == 0:
        parser.error("Run as the desktop user, never as root.")
    if not sys.stdin.isatty() or os.tcgetpgrp(sys.stdin.fileno()) != os.getpgrp():
        parser.error("Run in a real foreground terminal for sudo password input.")
    os.umask(0o077)
    directory = private_run(Path.home())
    status(f"Private run output: {directory}")
    recorder = Recorder(directory)
    root = Path(__file__).resolve().parent.parent
    # SIGINT goes to the foreground children too. Let the lane reap and clean up,
    # then run independent verification rather than abandoning it on Ctrl-C.
    signal.signal(signal.SIGINT, lambda *_: None)
    try:
        recorder.run("source", ["git", "status", "--short"], cwd=root)
        recorder.run("head", ["git", "rev-parse", "HEAD"], cwd=root)
        launch(root, recorder, args.batches)
        return 0
    except Exception as error:
        (directory / "launcher-error.txt").write_text(str(error) + "\n")
        status(str(error), sys.stderr)
        status(f"Retained output and exact subprocess return codes: {directory}", sys.stderr)
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        status(str(error), sys.stderr)
        sys.exit(1)
