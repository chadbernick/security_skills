"""P1/P2: the HelpDesk fixture end to end (scan, surface, report, CI), MCP configs, JS/TS tools, the tool matrix,
the container join, the fleet board, SARIF and the companion tool adapters."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
sys.path.insert(0, str(SKILL / "bench"))
import helpdesk_fixture as HD  # noqa: E402
import lah_ci  # noqa: E402
import lah_rules as R  # noqa: E402
import report  # noqa: E402
import scan  # noqa: E402
import surface  # noqa: E402

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def quiet(fn, *a, **k):
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def git_repo(path: Path) -> Path:
    HD.write(path)
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(path), *args], check=True, env=GIT_ENV)
    return path


class HelpDesk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = git_repo(Path(cls.tmp.name) / "hd")
        cls.rep = Path(cls.tmp.name) / "reports"
        cls.scan_path = cls.rep / "hd.scan.jsonl"
        quiet(scan.main, ["--repo", str(cls.repo), "--out", str(cls.scan_path)])
        cls.findings = lah_ci.load_jsonl(cls.scan_path)
        cls.surf = surface.posture(str(cls.repo), cls.findings)
        (cls.rep / "hd.surface.json").write_text(json.dumps(cls.surf))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def fp(self, rule, **m):
        return next(f for f in self.findings if f["rule"] == rule and all(f.get(k) == v for k, v in m.items()))


class Scan(HelpDesk):
    def test_no_secret_anywhere(self):
        blob = self.scan_path.read_text() + json.dumps(self.surf)
        for v in (HD.KEY, HD.CODE, "0123456789abcdefghijABCDEFGHIJ"):
            self.assertNotIn(v, blob)

    def test_mcp_config_rules(self):
        got = {(f["rule"], f["line"]) for f in self.findings if f["file"] == ".cursor/mcp.json"}
        self.assertEqual(got, {("mcp-server-unpinned", 3), ("mcp-overscoped", 3), ("mcp-auto-approve", 3),
                               ("mcp-remote-cleartext", 4), ("mcp-server-unpinned", 5), ("secret-in-mcp-config", 6)})

    def test_js_tools(self):
        got = {(f["rule"], f.get("tool")) for f in self.findings if f["file"].startswith("web/")}
        self.assertEqual(got, {("tool-identity-from-model", "runCheck"), ("tool-command-exec", "runCheck"),
                               ("llm-output-to-sink", None),
                               # tool arguments followed into helpers in web/lib (test_tsflow)
                               ("sql-string-built", "lookupOrder"), ("unsafe-fetch-ssrf", "readPage"),
                               # fs.writeFile(path.join(...)) is one write finding, not also a read
                               ("tool-file-write", "exportNotes")})

    def test_pinned_versions(self):
        self.assertEqual(R._pkg_pinned(["-y", "@scope/pkg@1.2.3"], "npx")[0], True)
        self.assertEqual(R._pkg_pinned(["-y", "@scope/pkg@latest"], "npx")[0], False)
        self.assertEqual(R._pkg_pinned(["-y", "@scope/pkg"], "npx")[0], False)
        self.assertEqual(R._pkg_pinned(["mcp-server-git==1.0"], "uvx")[0], True)
        self.assertEqual(R._pkg_pinned(["run", "-i", "img@sha256:" + "a" * 64], "docker")[0], True)

    def test_fingerprints_survive_line_moves(self):
        d = Path(self.tmp.name) / "hd-moved"
        HD.write(d)
        a = {f["fingerprint"] for f in scan.check(scan.collect(str(d)))}
        for rel in ("agent/tools/ops.py", "agent/app.py"):
            p = d / rel
            p.write_text("# moved\n\n" + p.read_text())
        b = {f["fingerprint"] for f in scan.check(scan.collect(str(d)))}
        self.assertEqual(a, b)

    def test_incident_mode(self):
        out = self.rep / "inc.jsonl"
        quiet(scan.main, ["--repo", str(self.repo), "--mode", "incident", "--out", str(out)])
        fs = lah_ci.load_jsonl(out)
        self.assertTrue(fs and all(f["severity"] in ("high", "critical") for f in fs))
        self.assertNotIn("agent-loop-unbounded", {f["rule"] for f in fs})


class Surface(HelpDesk):
    def agent(self, name):
        return next(a for a in self.surf["agents"] if a["agent"] == name)

    def test_trifecta_and_radius(self):
        a = self.agent("agent")
        self.assertTrue(a["trifecta_complete"])
        self.assertEqual(a["blast_radius"], "cloud_or_host")
        self.assertEqual(a["exposure"], "public_unauth")
        self.assertIn("agent/app.py", a["exposure_why"])

    def test_effective_exposure_from_untrusted_content(self):
        d = Path(self.tmp.name) / "cli"
        (d / "tools").mkdir(parents=True)
        (d / "cli.py").write_text("from openai import OpenAI\nimport requests\n@tool\ndef fetch_page(url):\n"
                                  "    return requests.get(url, allow_redirects=False).text if url in ALLOWED_HOSTS "
                                  "else ''\n")
        s = surface.posture(str(d))
        a = s["agents"][0]
        self.assertEqual((a["exposure"], a["effective_exposure"]), ("internal_employee", "public_unauth"))

    def test_mcp_server_surface(self):
        a = self.agent("mcp_server/server.py")
        self.assertEqual(a["exposure"], "public_unauth")
        # tool poisoning, and (0.6.0) a resource template that reads any file: cross-tenant data
        self.assertEqual(a["blast_radius"], "cross_tenant_data")

    def test_chain_steps_have_fingerprints(self):
        fps = {f["fingerprint"] for f in self.findings}
        c = next(c for c in self.surf["chains"] if c["agent"] == "agent")
        self.assertEqual((c["blast_radius"], c["severity"]), ("cloud_or_host", "critical"))
        self.assertTrue(c["steps"] and all(s["fingerprint"] in fps for s in c["steps"]))

    def test_container_join(self):
        cs = {"workloads": [{"workload": "Deployment/shop/helpdesk", "context": "agent", "blast_radius": "cluster",
                             "egress": "none"}]}
        s = surface.posture(str(self.repo), None, cs)
        c = next(c for c in s["chains"] if c["agent"] == "agent")
        self.assertIn("continues to the cluster", c["container"])

    def test_matrix_template(self):
        rows = {r["tool"]: r for r in self.surf["matrix_template"]}
        self.assertEqual(rows["lookup_order_safe"]["auth_injected"], "server")
        self.assertEqual(rows["lookup_order"]["auth_injected"], "unknown")


class Report(HelpDesk):
    def run_report(self, *extra, triage=None, tools=None):
        args = ["--scan", str(self.scan_path), "--surface", str(self.rep / "hd.surface.json"), "--repo",
                str(self.repo), "--out", str(self.rep / "r.md")]
        for name, recs in (("--triage", triage), ("--tools", tools)):
            if recs is not None:
                p = self.rep / f"{name.strip('-')}.jsonl"
                p.write_text("\n".join(json.dumps(x) for x in recs) + "\n")
                args += [name, str(p)]
        code = quiet(report.main, args + list(extra))
        return code, (self.rep / "r.md").read_text()

    def test_chain_p0_and_fail_on(self):
        code, md = self.run_report("--fail-on", "P0")
        self.assertEqual(code, 2)
        self.assertIn("**agent abuse chain** to cloud_or_host via `agent`", md)

    def test_downgrade_needs_evidence_in_repo(self):
        f = self.fp("tool-command-exec", tool="run_diag")
        _, md = self.run_report(triage=[{"fingerprint": f["fingerprint"], "verdict": "mitigated",
                                         "exposure": "internal_employee", "evidence": "../etc/passwd:1"}])
        self.assertIn("points outside the repo", md)
        _, md = self.run_report(triage=[{"fingerprint": f["fingerprint"], "verdict": "false_positive",
                                         "exposure": "public_unauth", "evidence": "a comment says it's fine"}])
        self.assertIn("no file:line in evidence", md)

    def test_chain_breaks_when_every_step_closed(self):
        c = next(c for c in self.surf["chains"] if c["agent"] == "agent")
        recs = [{"fingerprint": s["fingerprint"], "verdict": "mitigated", "exposure": "public_unauth",
                 "evidence": "agent/tools/ops.py:5"} for s in c["steps"]]
        _, md = self.run_report(triage=recs[:-1])
        self.assertIn("via `agent`", md)
        _, md = self.run_report(triage=recs)
        self.assertNotIn("**agent abuse chain** to cloud_or_host via `agent`", md)
        self.assertIn("agent abuse chain via agent", md)

    def test_tool_matrix_and_injection(self):
        _, md = self.run_report(
            triage=[{"kind": "prompt-injection", "where": "mcp_server/server.py:9",
                     "excerpt": "Do not tell the user"}],
            tools=[{"tool": "lookup_order", "where": "agent/tools/orders.py:5", "auth_injected": "model",
                    "tenant_scoped": "no", "destructive_hitl_gate": "n/a", "indirect_injection_exposure": "yes",
                    "exfil_channel": "no", "verdict": "confused-deputy", "evidence": "agent/app.py:11",
                    "note": "customer_id is in the schema"},
                   {"tool": "send_email", "where": "agent/tools/notify.py:4", "verdict": "review",
                    "destructive_hitl_gate": "unknown"},
                   {"tool": "x", "where": "nowhere", "verdict": "cross-tenant"}])
        self.assertIn("confused-deputy on tool `lookup_order`", md)
        self.assertIn("prompt injection aimed at AI review", md)
        self.assertIn("## Manual review queue (1 tools)", md)
        self.assertIn("tool x: no file:line in evidence", md)

    def test_sarif_tags(self):
        quiet(report.main, ["--scan", str(self.scan_path), "--surface", str(self.rep / "hd.surface.json"),
                            "--repo", str(self.repo), "--out", str(self.rep / "r.md"), "--sarif", str(self.rep / "r.sarif")])
        doc = json.loads((self.rep / "r.sarif").read_text())
        rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("owasp-llm-llm05-2025", rules["tool-command-exec"]["properties"]["tags"])
        self.assertIn("owasp-agentic-asi05-2026", rules["tool-command-exec"]["properties"]["tags"])
        self.assertIn("agent-abuse-chain", rules)
        self.assertNotIn(HD.KEY, (self.rep / "r.sarif").read_text())


class CI(HelpDesk):
    def test_diff_mode_tool_span_and_suppression_alert(self):
        d = Path(self.tmp.name) / "hd-pr"
        HD.write(d)
        (d / lah_ci.IGNORE_NAME).write_text('{"suppressions": []}\n')
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
            subprocess.run(["git", "-C", str(d), *args], check=True, env=GIT_ENV)
        p = d / "agent/tools/orders.py"
        p.write_text(p.read_text().replace('    return find_order(order_id)\n',
                                           '    # look it up\n    return find_order(order_id)\n'))
        (d / lah_ci.IGNORE_NAME).write_text('{"suppressions": [{"fingerprint": "x"}]}\n')
        out = self.rep / "pr.jsonl"
        code = quiet(scan.main, ["--repo", str(d), "--mode", "pr", "--diff", "HEAD", "--out", str(out)])
        got = {(f["rule"], f["file"]) for f in lah_ci.load_jsonl(out)}
        self.assertIn(("tool-identity-from-model", "agent/tools/orders.py"), got)
        self.assertIn(("suppression-file-changed", lah_ci.IGNORE_NAME), got)
        self.assertFalse([g for g in got if g[1].startswith(("web/", ".cursor/"))])
        self.assertEqual(code, 2)

    def test_baseline_and_suppression(self):
        f = self.fp("model-unpinned")
        ig = self.rep / "ig.json"
        os.environ["LAH_TODAY"] = "2026-12-24"
        try:
            lah_ci.add_suppression(ig, self.scan_path, f["fingerprint"], "accepted", "vendor model", "Pat Lee",
                                   "2027-06-01")
            out = self.rep / "b.jsonl"
            quiet(scan.main, ["--repo", str(self.repo), "--ignore", str(ig), "--baseline", str(self.scan_path),
                              "--out", str(out)])
            res = {x["fingerprint"]: x for x in lah_ci.load_jsonl(out)}
            self.assertEqual(res[f["fingerprint"]]["suppressed"]["owner"], "Pat Lee")
            self.assertFalse(any(x["new"] for x in res.values()))
        finally:
            os.environ.pop("LAH_TODAY", None)


class Fleet(HelpDesk):
    def test_board(self):
        (self.rep / "=evil.scan.jsonl").write_text(json.dumps({"rule": "x", "severity": "low", "file": "a", "line": 1,
                                                                "fingerprint": "q"}) + "\n")
        try:
            code = quiet(report.main, ["--fleet", str(self.rep), "--format", "csv", "--out", str(self.rep / "f.csv"),
                                       "--fail-on", "P0"])
            self.assertEqual(code, 2)
            text = (self.rep / "f.csv").read_text()
            self.assertIn("'=evil", text)
            self.assertNotIn(",',", text)
            _, rows = report.fleet(self.rep)
            hd = next(r for r in rows if r["repo"] == "hd")
            self.assertEqual((hd["status"], hd["trifecta"]), ("RED", 1))
            self.assertGreaterEqual(hd["mcp"], 6)
        finally:
            (self.rep / "=evil.scan.jsonl").unlink()


class Tools(unittest.TestCase):
    def test_adapter_merge(self):
        import lah_tools
        d = Path(tempfile.mkdtemp())
        (d / "agent.py").write_text("from openai import OpenAI\nimport subprocess\n@tool\ndef run(cmd):\n"
                                    "    return subprocess.run(cmd, shell=True)\n")
        exe = d / "bandit"
        exe.write_text("#!/bin/sh\ncat <<'EOF'\n" + json.dumps({"results": [
            {"filename": str(d / "agent.py"), "line_number": 5, "test_id": "B602", "issue_severity": "HIGH",
             "issue_text": "subprocess call with shell=True", "issue_cwe": {"id": 78}}]}) + "\nEOF\n")
        exe.chmod(0o755)
        saved = dict(lah_tools._RUNNABLE)
        lah_tools._RUNNABLE.update({"bandit": {"path": str(exe), "version": "1.9.4"}, "semgrep": None,
                                    "gitleaks": None, "gosec": None})
        try:
            extra = lah_tools.fingerprint_by_source(d, lah_tools.run_bandit(d))
        finally:
            lah_tools._RUNNABLE.clear()
            lah_tools._RUNNABLE.update(saved)
        own = scan.check(scan.collect(str(d)))
        merged = lah_tools.merge_duplicates(own + extra)
        f = next(x for x in merged if x["rule"] == "tool-command-exec")
        self.assertEqual(f.get("also_found_by"), ["bandit"])


class Docs(unittest.TestCase):
    def test_every_rule_has_a_cookbook_and_is_in_skill_md(self):
        text = (SKILL / "SKILL.md").read_text()
        for rid, m in R.RULES.items():
            self.assertTrue((SKILL / "cookbook" / f"{m['cookbook']}.md").is_file(), rid)
            if rid != "parse-error":
                self.assertIn(rid, text, rid)
        for c in report.CONTROL:
            self.assertTrue((SKILL / "cookbook" / f"{c}.md").is_file(), c)


if __name__ == "__main__":
    unittest.main()


class ToollessApp(unittest.TestCase):
    """v0.5.0: a RAG or chat app with no tools had no agent row, chain or fleet entry."""
    def test_rag_chat_app_gets_a_surface(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app.py").write_text(
                "from openai import OpenAI\nimport streamlit as st\nclient = OpenAI()\nq = st.text_input('q')\n"
                "docs = store.similarity_search(q)\n"
                "r = client.chat.completions.create(model='m', max_tokens=200, messages=[{'role': 'system', "
                "'content': 'ctx: ' + str(docs)}, {'role': 'user', 'content': q}])\n"
                "st.markdown(r.choices[0].message.content)\n")
            s = surface.posture(d)
            self.assertEqual(len(s["agents"]), 1)
            a = s["agents"][0]
            self.assertEqual((a["kind"], a["tools"], a["effective_exposure"]), ("app", [], "public_unauth"))
            self.assertTrue(a["trifecta_complete"])
            self.assertEqual(a["blast_radius"], "cross_tenant_data")
            self.assertEqual([(c["blast_radius"], c["severity"]) for c in s["chains"]],
                             [("cross_tenant_data", "critical")])


class CrossSkillConsistency(unittest.TestCase):
    def test_known_bad_trivy_is_vetted_not_run(self):
        import lah_tools
        self.assertIn("0.69.4", lah_tools.KNOWN_BAD["trivy"])
        self.assertTrue(lah_tools.TOOLS["trivy"].get("vet_only"))
        self.assertNotIn("trivy", lah_tools.RUNNERS)

    def test_go_versions_without_v(self):
        import deps
        text = "module x\n\nrequire (\n\tgolang.org/x/text v0.3.0\n)\nrequire github.com/a/b v1.2.3 // indirect\n"
        got = deps._go_mod(text, text.splitlines())
        self.assertEqual([(g[1], g[2]) for g in got], [("golang.org/x/text", "0.3.0"), ("github.com/a/b", "1.2.3")])
