#!/usr/bin/env python3
"""Exercise the actual index scanner in private disposable repositories."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("address_filter", ROOT / "Scripts/public-content-addresses.py")
FILTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FILTER)
SOURCE = "Sources/ZeoVPNHelper/Networking/RoutePreprocessing.swift"
RESERVED = sorted(FILTER.ALLOWED[SOURCE])[0]
PRIVATE = ".".join(map(str, [10, 17, 23, 41]))
UNKNOWN_RESERVED = ".".join(map(str, [127, 0, 0, 2])) + "/32"
LOCAL_PATH = "/" + "Users" + "/someone/private-project"
PRIVATE_HOST = ".".join(["host", "internal"])
BASE_ENV = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
BASE_ENV.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")


def git(repo, *args):
    return subprocess.run(["/usr/bin/git", "-C", str(repo), "-c", "init.defaultBranch=main", *args],
                          env=BASE_ENV, check=True, capture_output=True)


def check(label, path, source, expected, worktree=None, git_mode=None, broken_filter=False):
    with tempfile.TemporaryDirectory(prefix="zeo-public-content-control-", dir="/tmp") as temporary:
        repo = Path(temporary)
        (repo / "Scripts").mkdir()
        for name in ("check-public-content.sh", "public-content-addresses.py"):
            shutil.copy2(ROOT / "Scripts" / name, repo / "Scripts" / name)
        git(repo, "init", "-q")
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source if isinstance(source, bytes) else (source + "\n").encode())
        git(repo, "add", "--", "Scripts", path)
        if worktree is not None:
            target.write_text(worktree + "\n")
        env = dict(BASE_ENV)
        if broken_filter:
            (repo / "Scripts/public-content-addresses.py").write_text("raise SystemExit(2)\n")
        if git_mode is not None:
            binary = repo / "fake-bin"
            binary.mkdir()
            shim = binary / "git"
            shim.write_text({
                "error": "#!/bin/sh\nexit 2\n",
                "path-error": "#!/bin/sh\nfor arg in \"$@\"; do\n    [ \"$arg\" = \"-qE\" ] && exit 2\ndone\nexec /usr/bin/git \"$@\"\n",
                "empty-success": "#!/bin/sh\nexit 0\n",
                "malformed": "#!/bin/sh\nprintf '%s\\n' malformed\nexit 0\n",
            }[git_mode])
            shim.chmod(0o700)
            env["PATH"] = str(binary) + os.pathsep + env.get("PATH", "")
        result = subprocess.run(["/bin/bash", str(repo / "Scripts/check-public-content.sh")],
                                env=env, capture_output=True, text=True, timeout=30)
        assert (result.returncode == 0) is expected, f"{label}: unexpected exit {result.returncode}"
        if not expected:
            assert PRIVATE not in result.stdout + result.stderr, f"{label}: matched private literal leaked"
            assert LOCAL_PATH not in result.stdout + result.stderr, f"{label}: local path leaked"
            assert PRIVATE_HOST not in result.stdout + result.stderr, f"{label}: private hostname leaked"
        print(f"PASS: {label}")


def main():
    check("clean index", "README.md", "Neutral documentation.", True)
    for path, values in FILTER.ALLOWED.items():
        check("reviewed literals in exact path", path, "let fixtures = [" + ", ".join('"' + value + '"' for value in sorted(values)) + "]", True)
    quoted = '"' + RESERVED + '"'
    check("same reserved token in unrelated path", "README.md", quoted, False)
    check("colon path cannot borrow an exception", SOURCE + ":9:forged", quoted, False)
    check("newline path cannot borrow an exception", SOURCE + "\nforged", quoted, False)
    check("binary private text cannot hide beside an allowed token", SOURCE, (quoted + "\0" + PRIVATE + "\n").encode(), False)
    check("unapproved reserved variation", SOURCE, '"' + UNKNOWN_RESERVED + '"', False)
    check("approved token plus private token on same line", SOURCE, quoted + ' "' + PRIVATE + '"', False)
    check("approved token plus unquoted private token", SOURCE, quoted + " " + PRIVATE, False)
    check("unquoted reserved token is not excepted", SOURCE, RESERVED, False)
    check("longer token cannot borrow prefix exception", SOURCE, '"' + RESERVED + '.example"', False)
    check("unsafe index cannot be hidden by clean worktree", "README.md", PRIVATE, False, worktree="Clean worktree.")
    check("clean index unaffected by unstaged change", "README.md", "Clean index.", True, worktree=PRIVATE)
    check("local account path rejected without leak", "README.md", LOCAL_PATH, False)
    check("git errors fail closed", "README.md", "Clean index.", False, git_mode="error")
    check("local-path git errors fail closed", "README.md", "Clean index.", False, git_mode="path-error")
    check("approved address cannot hide a private hostname", SOURCE, quoted + ' "' + PRIVATE_HOST + '"', False)
    check("reported match without data fails closed", "README.md", "Clean index.", False, git_mode="empty-success")
    check("malformed match framing fails closed", "README.md", "Clean index.", False, git_mode="malformed")
    check("filter failures fail closed", "README.md", "Clean index.", False, broken_filter=True)
    print("PASS: exact publication exceptions, index boundary and fail-closed controls")


if __name__ == "__main__":
    main()
