"""Tests for web-app-hardening 0.5.1: PR-mode companion tools skip what SCAN skips, and diff mode only reports
vendored files the change touched. Offline."""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import scan  # noqa: E402
import wah_tools  # noqa: E402
from test_v03 import Tmp, run  # noqa: E402


class ChangedFiles(Tmp):
    def setUp(self):
        super().setUp()
        self.root = self.tmp.resolve()
        for rel, text in {"app/login.py": "x\n", "tests/test_auth.py": "x\n", "node_modules/m/index.js": "x\n",
                          "svc/handler_test.go": "x\n", "static/jquery.js": "x\n", "svc/main.go": "x\n"}.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text)
        self.only = {str(self.root / r): {1} for r in ("app/login.py", "tests/test_auth.py", "node_modules/m/index.js",
                                                       "svc/handler_test.go", "static/jquery.js", "svc/main.go",
                                                       "app/deleted.py")}

    def rels(self):
        return [p.relative_to(self.root).as_posix() for p in wah_tools.changed_files(self.root, self.only)]

    def test_skips_what_scan_skips(self):
        self.assertEqual(self.rels(), ["app/login.py", "svc/main.go"])

    def test_include_tests_and_vendored_widen_it(self):
        scan.SKIP_DIRS.difference_update(scan.TEST_DIRS)
        scan.INCLUDE_VENDORED = True
        try:
            got = self.rels()
        finally:
            scan.SKIP_DIRS.update(scan.TEST_DIRS)
            scan.INCLUDE_VENDORED = False
        self.assertEqual(got, ["app/login.py", "static/jquery.js", "svc/handler_test.go", "svc/main.go",
                               "tests/test_auth.py"])


class DiffVendoredNote(Tmp):
    def git(self, *a):
        subprocess.run(["git", "-C", str(self.tmp), *a], check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@e"})

    def test_only_touched_vendored_files_are_mentioned(self):
        self.git("init", "-q")
        self.write("static/jquery.js", "x = 1\n")
        self.write("app.js", "a()\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.write("app.js", "a()\nb()\n")
        _, _, err = run(scan, "--repo", str(self.tmp), "--diff", "HEAD")
        self.assertNotIn("vendored", err)
        self.write("static/jquery.js", "x = 2\n")
        _, _, err = run(scan, "--repo", str(self.tmp), "--diff", "HEAD")
        self.assertIn("1 vendored library file(s) skipped", err)
