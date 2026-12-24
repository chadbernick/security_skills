"""Tests for web-app-hardening 0.3.1: the fixes from the 0.3.0 code review (fingerprints, evidence paths, SARIF,
taint defaults, redaction, Gitleaks history, gosec per module, diff spans, cross-scanner merging, per-service
surface gaps). Offline: companion tools are faked. Secret-shaped values are generated at run time."""
import json
import os
import random
import string
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import scan  # noqa: E402
import surface  # noqa: E402
import report  # noqa: E402
import wah_ci  # noqa: E402
import wah_tools  # noqa: E402
from test_v03 import Tmp, run  # noqa: E402


def rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(random.Random(n).choice(alphabet) for _ in range(n))


def tool_finding(tool, rule, file, line, cwe="CWE-89", msg="same message for every hit"):
    return wah_tools._finding(tool, rule, "high", file, line, msg, cwe)


class Fingerprints(Tmp):
    def test_identical_lines_get_distinct_fingerprints(self):
        one = scan.number_repeats(scan.scan_text("a.js", "eval(req.body.x)\n", "js"))
        two = scan.number_repeats(scan.scan_text("a.js", "eval(req.body.x)\nfoo()\neval(req.body.x)\n", "js"))
        fps = [f["fingerprint"] for f in two]
        self.assertEqual(len(set(fps)), 2)
        self.assertEqual(fps[0], one[0]["fingerprint"])  # the first keeps its plain fingerprint

    def test_tool_findings_fingerprint_on_source_not_message(self):
        self.write("a.py", "a()\nb()\na()\n")
        fs = [tool_finding("bandit", "B608", "a.py", n) for n in (1, 2, 3)]
        fps = [f["fingerprint"] for f in wah_tools.fingerprint_by_source(self.tmp, fs)]
        self.assertEqual(len(set(fps)), 3)
        again = wah_tools.fingerprint_by_source(self.tmp, [tool_finding("bandit", "B608", "a.py", 2, msg="other")])
        self.assertEqual(again[0]["fingerprint"], fps[1])  # same line, same rule: same fingerprint


class Evidence(Tmp):
    def setUp(self):
        super().setUp()
        self.write("Dockerfile", "FROM x\nUSER app\n")
        self.write(".env", "A=1\nB=2\nC=3\n")
        self.write("app/x.py", "x\n")

    def test_refs(self):
        refs = wah_ci.evidence_refs("binds localhost:8080 and 10.0.0.1:443; see Dockerfile:2, .env:3 and app/x.py:1.")
        self.assertEqual(refs, [("Dockerfile", 2), (".env", 3), ("app/x.py", 1)])

    def test_paths_outside_the_repo_are_refused(self):
        for ev in ("/etc/hosts:1", "../outside.py:1", "app/../../x.py:1"):
            ok, why = report._evidence_ok([ev], self.tmp)
            self.assertFalse(ok, ev)
            self.assertIn("outside the repo", why)
            self.assertFalse(report._evidence_ok([ev], None)[0], ev)  # refused even without --repo
        self.assertTrue(report._evidence_ok(["Dockerfile:2"], self.tmp)[0])
        self.assertTrue(report._evidence_ok([".env:3"], self.tmp)[0])

    def test_symlink_out_of_the_repo_is_refused(self):
        (self.tmp / "link.py").symlink_to("/etc/hosts")
        ok, why = report._evidence_ok(["link.py:1"], self.tmp)
        self.assertFalse(ok)
        self.assertIn("outside the repo", why)

    def test_suppression_evidence_outside_the_repo_is_refused(self):
        e = {"fingerprint": "a" * 16, "rule": "r", "file": "f", "status": "mitigated", "reason": "r", "owner": "o",
             "expires": "2099-01-01", "evidence": "/etc/hosts:1"}
        self.assertIn("outside the repo", wah_ci.validate_entry(e))


class Sarif(Tmp):
    def test_report_sarif_has_authz_and_file_rule_metadata(self):
        self.write("app/actions.ts", "'use server'\nexport async function promote(id) {}\n")
        self.write("routes.ts", "x\n" * 10)
        fs, _ = scan.scan([str(self.tmp)])
        s = self.tmp / "s.jsonl"
        s.write_text("".join(json.dumps(f) + "\n" for f in fs))
        a = self.tmp / "a.jsonl"
        a.write_text(json.dumps({"method": "PUT", "path": "/orders/:id", "where": "routes.ts:4", "auth": "yes",
                                 "auth_evidence": "routes.ts:2", "ownership": "no", "verdict": "bola"}) + "\n")
        out = self.tmp / "new" / "dir" / "r.sarif"
        code, _, err = run(report, "--scan", str(s), "--authz", str(a), "--repo", str(self.tmp), "--sarif", str(out))
        self.assertEqual(code, 0, err)
        doc = json.loads(out.read_text())["runs"][0]
        rules = {r["id"]: r for r in doc["tool"]["driver"]["rules"]}
        self.assertIn("external/cwe/cwe-862", rules["server-action-no-auth"]["properties"]["tags"])
        self.assertIn("external/cwe/cwe-639", rules["authz:bola"]["properties"]["tags"])
        bola = [r for r in doc["results"] if r["ruleId"] == "authz:bola"][0]
        self.assertEqual(bola["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "routes.ts")
        self.assertEqual(bola["locations"][0]["physicalLocation"]["region"]["startLine"], 4)

    def test_scan_sarif_has_file_rule_metadata(self):
        self.write("app/actions.ts", "'use server'\nexport async function promote(id) {}\n")
        _, out, _ = run(scan, "--repo", str(self.tmp), "--format", "sarif")
        rules = {r["id"]: r for r in json.loads(out)["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("external/cwe/cwe-862", rules["server-action-no-auth"]["properties"]["tags"])


class Rules(unittest.TestCase):
    def test_default_value_does_not_clear_taint(self):
        src = "import requests\nfrom flask import request\nu = request.args.get('u') or ''\nrequests.get(u)\n"
        self.assertIn("ssrf-fetch", {f["rule"] for f in scan.scan_text("a.py", src, "py")})

    def test_unquoted_client_exposed_secret_is_redacted(self):
        value = rand(24)
        fs = scan.scan_text(".env", f"NEXT_PUBLIC_API_SECRET={value}\n", "cfg")
        self.assertIn("client-exposed-secret", {f["rule"] for f in fs})
        self.assertNotIn(value, json.dumps(fs))

    def test_actuator_yaml_needs_an_exposure_key(self):
        spring = "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n"
        ci = "jobs:\n  build:\n    strategy:\n      matrix:\n        include: '*'\n"
        self.assertIn("exposed-debug-surface", {f["rule"] for f in scan.scan_text("application.yml", spring, "cfg")})
        self.assertNotIn("exposed-debug-surface", {f["rule"] for f in scan.scan_text("ci.yml", ci, "cfg")})


class FakeRun:
    """Stands in for wah_tools._run: records each call and answers from a function of (argv, cwd)."""

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, argv, timeout=600, cwd=None, env=None):
        self.calls.append((argv, cwd, env))
        return self.answer(argv, cwd)


class Tools(Tmp):
    def patch(self, name, fake):
        wah_tools._RUNNABLE[name] = {"path": f"/x/{name}", "version": "1"}
        orig = wah_tools._run
        wah_tools._run = fake
        self.addCleanup(setattr, wah_tools, "_run", orig)
        self.addCleanup(wah_tools._RUNNABLE.pop, name, None)

    def test_gosec_runs_once_per_module(self):
        for d in ("svc/a", "svc/b"):
            self.write(f"{d}/go.mod", "module x\n")
            self.write(f"{d}/main.go", "package main\n")
        self.write("node_modules/m/go.mod", "module y\n")

        def answer(argv, cwd):
            issue = {"rule_id": "G101", "severity": "HIGH", "file": str(Path(cwd) / "main.go"), "line": "1",
                     "details": "d", "cwe": {"id": "798"}}
            return 0, json.dumps({"Issues": [issue]}), ""
        fake = FakeRun(answer)
        self.patch("gosec", fake)
        fs = wah_tools.run_gosec(self.tmp.resolve())
        self.assertEqual(sorted(Path(c[1]).relative_to(self.tmp.resolve()).as_posix() for c in fake.calls),
                         ["svc/a", "svc/b"])
        self.assertEqual(sorted(f["file"] for f in fs), ["svc/a/main.go", "svc/b/main.go"])

    def test_gitleaks_scans_history_with_git_locked_down(self):
        (self.tmp / ".git").mkdir()

        def answer(argv, cwd):
            mode = argv[1]
            rows = [{"RuleID": "aws-access-token", "File": "live.py", "StartLine": 1}]
            if mode == "git":
                rows += [{"RuleID": "aws-access-token", "File": "gone.py", "StartLine": 2, "Commit": "c" * 40},
                         {"RuleID": "aws-access-token", "File": "live.py", "StartLine": 1, "Commit": "d" * 40}]
            Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps(rows))
            return 0, "", ""
        fake = FakeRun(answer)
        self.patch("gitleaks", fake)
        fs = wah_tools.run_gitleaks(self.tmp)
        self.assertEqual([c[0][1] for c in fake.calls], ["dir", "git"])
        self.assertEqual(fake.calls[1][2]["GIT_CONFIG_KEY_2"], "diff.external")
        self.assertEqual([(f["rule"], f["file"], f.get("commit")) for f in fs],
                         [("gitleaks:aws-access-token", "live.py", None),
                          ("gitleaks-history:aws-access-token", "gone.py", "c" * 12)])

    def test_merge_duplicates_across_scanners_only(self):
        a = {**tool_finding("semgrep", "x", "a.py", 11), "tag": "[regex]", "rule": "sqli-string-built",
             "severity": "critical"}
        b = tool_finding("semgrep", "sqli", "a.py", 12)
        c = tool_finding("bandit", "B608", "a.py", 10)
        d = {**a, "line": 12, "rule": "sqli-other"}  # scan.py again, 1 line away: a separate finding
        e = tool_finding("semgrep", "sqli", "a.py", 40)  # too far away
        out = wah_tools.merge_duplicates([b, a, c, d, e])
        self.assertEqual(sorted((f["rule"], f["line"]) for f in out),
                         [("semgrep:sqli", 40), ("sqli-other", 12), ("sqli-string-built", 11)])
        lead = [f for f in out if f["rule"] == "sqli-string-built"][0]
        self.assertEqual(sorted(lead["also_found_by"]), ["bandit", "semgrep"])


class Diff(Tmp):
    def git(self, *a):
        subprocess.run(["git", "-C", str(self.tmp), *a], check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@e"})

    def base(self, files):
        self.git("init", "-q")
        for k, v in files.items():
            self.write(k, v)
        self.git("add", "-A")
        self.git("commit", "-qm", "base")

    def diff_rules(self):
        _, out, _ = run(scan, "--repo", str(self.tmp), "--diff", "HEAD")
        return {json.loads(x)["rule"] for x in out.splitlines() if x.strip()}

    def test_edit_inside_a_multiline_statement(self):
        self.base({"a.js": "child_process.exec(\n  'ls ' +\n  'x'\n)\n"})
        self.write("a.js", "child_process.exec(\n  'ls ' +\n  req.query.dir\n)\n")
        self.assertIn("command-injection", self.diff_rules())

    def test_deleting_an_auth_check_in_a_server_action_file(self):
        self.base({"app/a.ts": "'use server'\nexport async function promote(id) {\n  const s = await auth()\n}\n"})
        self.write("app/a.ts", "'use server'\nexport async function promote(id) {\n}\n")
        self.assertIn("server-action-no-auth", self.diff_rules())

    def test_new_taint_source_for_an_existing_sink(self):
        self.base({"a.py": "import requests\nfrom flask import request\nu = 'https://api.example'\n"
                           "\n\n\nrequests.get(u)\n"})
        self.write("a.py", "import requests\nfrom flask import request\nu = request.args['u']\n\n\n\nrequests.get(u)\n")
        self.assertIn("ssrf-fetch", self.diff_rules())


class Surface(Tmp):
    def test_gaps_are_per_service(self):
        self.write("svc/a/package.json", json.dumps({"dependencies": {"express": "4", "express-rate-limit": "7",
                                                                       "helmet": "7"}}))
        self.write("svc/a/server.js", "const rateLimit = require('express-rate-limit')\nconst helmet = "
                   "require('helmet')\napp.post('/login', h)\n")
        self.write("svc/b/package.json", json.dumps({"dependencies": {"express": "4"}}))
        self.write("svc/b/server.js", "app.post('/login', h)\n")
        s = surface.survey(str(self.tmp))
        got = {(g["gap"], g.get("service")) for g in s["gaps"]}
        self.assertIn(("no-rate-limit", "svc/b"), got)
        self.assertIn(("no-security-headers-library", "svc/b"), got)
        self.assertNotIn(("no-rate-limit", "svc/a"), got)

    def test_pyproject_is_parsed_as_toml(self):
        self.write("pyproject.toml", '[project]\nname = "secure"\nversion = "1"\ndependencies = ["Flask>=3", '
                   '"flask_limiter"]\n[tool.poetry.dependencies]\npython = "^3.11"\nTalisman = "*"\n')
        self.assertEqual(set(surface._deps(self.tmp)), {"flask", "flask-limiter", "talisman"})

    def test_graphql_files_and_scan_reuse(self):
        self.write("schema.graphql", "type Query { me: User }\n")
        self.write(".env.local", "NEXT_PUBLIC_KEY=x\n")
        s = surface.survey(str(self.tmp), scan_findings=[{"rule": "client-exposed-secret", "file": "q.js", "line": 3,
                                                          "message": "m"}])
        self.assertEqual(s["graphql_files"], ["schema.graphql"])
        self.assertIn(("client-exposed-secret", "q.js:3"), {(r["kind"], r["where"]) for r in s["recon"]})
        self.assertIn("schema.graphql", surface.to_md(s))


if __name__ == "__main__":
    unittest.main()
