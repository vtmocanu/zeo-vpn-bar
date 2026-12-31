#!/usr/bin/env python3
"""Checks Scripts/check-test-folders.py with stand-in commands and a parent folder of its own."""
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check", ROOT / "Scripts/check-test-folders.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

# Stand-in for a test process: makes a folder of this run, with one test's folder in it.
LEAVES = "import os, sys; os.makedirs(os.path.join(sys.argv[1], '12-' + os.environ['ZEO_TEST_RUN'] + '-0a1b2c', 'profilestore-tests-1'))"


class Controls(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.parent = Path(folder.name) / "root", Path(folder.name) / "zeo-tests"
        self.parent.mkdir()
        (self.root / "Tests/SomeTests").mkdir(parents=True)

    def run_check(self, code):
        self.said = io.StringIO()
        with contextlib.redirect_stderr(self.said):
            return check.main([sys.executable, "-c", code, str(self.parent)], root=self.root, parent=self.parent)

    def test_a_clean_run_passes(self):
        self.assertEqual(self.run_check("import os; assert os.environ['ZEO_TEST_RUN']"), 0)

    def test_a_folder_left_behind_fails_and_is_named(self):
        self.assertEqual(self.run_check(LEAVES), 1)
        self.assertIn("profilestore-tests-1", self.said.getvalue())

    def test_a_folder_that_cannot_be_listed_is_named_too(self):
        closes = LEAVES + "; os.chmod(os.path.join(sys.argv[1], '12-' + os.environ['ZEO_TEST_RUN'] + '-0a1b2c'), 0)"
        self.assertEqual(self.run_check(closes + "; sys.exit(7)"), 7)
        self.assertIn("-0a1b2c behind: Permission denied", self.said.getvalue())
        self.assertEqual(check.contents(self.parent / "gone"), "No such file or directory")
        for folder in self.parent.iterdir():
            folder.chmod(0o700)  # so that the clean-up of this test can remove it

    def test_another_run_does_not_count(self):
        (self.parent / "34-abcdef-0a1b2c").mkdir()
        self.assertEqual(self.run_check("pass"), 0)
        self.assertEqual(os.listdir(self.parent), ["34-abcdef-0a1b2c"])

    def test_the_commands_own_failure_is_returned(self):
        self.assertEqual(self.run_check("import sys; sys.exit(7)"), 7)
        self.assertEqual(self.run_check("import os, signal; os.kill(os.getpid(), signal.SIGTERM)"), 143)

    def test_a_stop_reaches_the_command(self):
        for stop in ("SIGINT", "SIGTERM", "SIGHUP"):
            code = f"import os, signal, time; signal.signal(signal.{stop}, lambda *_: os._exit(9)); os.kill(os.getppid(), signal.{stop}); time.sleep(20)"
            self.assertEqual(self.run_check(code), 9, stop)

    def test_a_test_that_writes_elsewhere_is_refused_before_the_run(self):
        source = self.root / "Tests/SomeTests/A.swift"
        for use in ("FileManager.default.temporaryDirectory", "URL.temporaryDirectory", "NSTemporaryDirectory()", 'mkdtemp("/tmp/x")'):
            source.write_text(f"import Foundation\nlet a = {use}\n")
            self.assertEqual(self.run_check(LEAVES), 1, use)
            self.assertIn("Tests/SomeTests/A.swift:2:", self.said.getvalue())
            self.assertNotIn("behind", self.said.getvalue())
        source.write_text('let a = TestFolders.run\nvar template = Array((a.path + "/x-XXXXXX").utf8CString)\nmkdtemp(&template)\n')
        self.assertEqual(self.run_check("pass"), 0)

    def test_the_repository_itself_is_clean(self):
        self.assertEqual(check.elsewhere(ROOT), [])

    def test_the_folder_is_in_the_users_temporary_folder(self):
        self.assertEqual(check.parent_folder().name, "zeo-tests")
        self.assertTrue(check.parent_folder().parent.is_dir())


if __name__ == "__main__":
    unittest.main()
