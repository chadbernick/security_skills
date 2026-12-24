"""Tests for web-app-hardening 0.4.1: fixes from the 0.4.0 review (incident rules, suppressed findings in the
report, dependency SARIF metadata, Gitleaks history in diff mode, lockfile line lookups, narrower skips, the
concurrency review queue, race-prone ranking). Offline."""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import scan  # noqa: E402
import surface  # noqa: E402
import report  # noqa: E402
import deps  # noqa: E402
import wah_ci  # noqa: E402
import wah_tools  # noqa: E402
from test_v03 import Tmp, run  # noqa: E402
from test_v04 import finding  # noqa: E402


class Incident(Tmp):
    def test_new_rce_class_rules_survive_incident_mode(self):
        self.write("a.js", "fs.writeFileSync(path.join(base, req.body.name), data)\n"
                           "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)\n")
        self.write("u.py", "f.save(os.path.join(UPLOADS, f.filename))\n")
        self.write("t.py", "import tarfile\nt = tarfile.open(p)\nt.extractall(dest)\n")
        _, out, _ = run(scan, "--repo", str(self.tmp), "--mode", "incident")
        got = {json.loads(x)["rule"] for x in out.splitlines() if x.strip()}
        self.assertTrue({"path-traversal-write", "zip-slip", "upload-client-filename", "cors-origin-reflected"} <= got,
                        got)


class Suppressed(Tmp):
    def test_suppressed_finding_has_no_priority_and_is_listed(self):
        f = finding("sqli-string-built", "critical", file="a.py")
        f["suppressed"] = {"status": "accepted", "owner": "Dana Lee", "expires": "2099-01-01", "reason": "r"}
        s = self.tmp / "s.jsonl"
        s.write_text(json.dumps(f) + "\n")
        self.assertIsNone(report.priority(f))
        code, out, _ = run(report, "--scan", str(s), "--fail-on", "P0")
        self.assertEqual(code, 0)
        self.assertIn("GREEN", out)
        self.assertIn("## Suppressed (1)", out)
        self.assertIn("0 of 0 open scanner findings triaged (1 suppressed)", out)


class DepsMeta(Tmp):
    def test_dependency_sarif_keeps_cwe_and_cookbook(self):
        f = {"rule": "vulnerable-dependency", "severity": "high", "file": "package-lock.json", "line": 3,
             "message": "m", "fingerprint": "f" * 16, "tag": "[osv]", "cwe": "CWE-1395"}
        doc = json.loads(wah_ci.to_sarif([f], scan.ALL_RULE_META, scan.VERSION))
        r = doc["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertIn("external/cwe/cwe-1395", r["properties"]["tags"])
        self.assertIn("owasp-top10-2021-A06", r["properties"]["tags"])
        self.assertIn("cookbook/dependencies.md", r["help"]["text"])
        self.assertIs(deps.RULE, scan.DEPS_RULE)

    def test_npm_end_line_is_the_version_line_and_lookup_is_indexed(self):
        pkgs = {f"node_modules/p{i}": {"version": f"1.0.{i}", "resolved": "x", "integrity": "y"} for i in range(3000)}
        text = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "w"}, **pkgs}}, indent=2)
        self.write("package-lock.json", text)
        lines = text.split("\n")
        got, _ = deps.packages(self.tmp)
        self.assertEqual(len(got), 3000)
        for p in (got[0], got[1500], got[-1]):
            self.assertIn(f'"node_modules/{p["name"]}"', lines[p["line"] - 1])
            self.assertIn('"version"', lines[p["end_line"] - 1])


class GitleaksDiff(Tmp):
    def test_history_skipped_in_diff_mode_and_textconv_off(self):
        (self.tmp / ".git").mkdir()
        calls = []

        def fake(argv, timeout=600, cwd=None, env=None):
            calls.append(argv)
            Path(argv[argv.index("--report-path") + 1]).write_text("[]")
            return 0, "", ""
        wah_tools._RUNNABLE["gitleaks"] = {"path": "/x/gitleaks", "version": "1"}
        orig = wah_tools._run
        wah_tools._run = fake
        try:
            wah_tools.run_gitleaks(self.tmp)
            self.assertIn("--no-textconv", calls[-1][calls[-1].index("--log-opts") + 1])
            calls.clear()
            wah_tools.run_gitleaks(self.tmp, history=False)
            self.assertEqual([c[1] for c in calls], ["dir"])
        finally:
            wah_tools._run = orig
            wah_tools._RUNNABLE.pop("gitleaks", None)


class Skips(unittest.TestCase):
    def rules(self, src, lang):
        return {f["rule"] for f in scan.scan_text("x", src, lang)}

    def test_unrelated_startswith_does_not_disable_zip_slip(self):
        base = "const AdmZip = require('adm-zip')\nconst out = path.join(dir, entry.entryName)\n"
        self.assertIn("zip-slip", self.rules(base + "if (req.path.startsWith('/api')) next()\n", "js"))
        self.assertNotIn("zip-slip", self.rules(
            base + "if (!out.startsWith(path.resolve(dir) + path.sep)) throw e\n", "js"))


class AuthzQueue(Tmp):
    def test_concurrency_unknown_goes_to_the_queue(self):
        self.write("r.ts", "x\n" * 10)
        _, _, unknown = report.authz_items([{"method": "POST", "path": "/redeem", "where": "r.ts:2", "auth": "yes",
                                             "ownership": "yes", "concurrency": "unknown", "verdict": "ok"}], self.tmp)
        self.assertEqual(len(unknown), 1)

    def test_race_prone_routes_rank_higher(self):
        rs = surface.routes_in("a.js", "app.post('/api/coupons/redeem', h)\n", "js") + \
            surface.routes_in("b.js", "app.post('/api/profile/update', h)\n", "js")
        ranked = surface.rank_files(rs, 5)
        self.assertEqual(ranked[0]["file"], "a.js")
        self.assertEqual(ranked[0]["race_prone"], 1)


if __name__ == "__main__":
    unittest.main()
