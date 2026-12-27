"""Offline tests for the pipeline orchestrator. No network calls: kev_index is monkeypatched.
Run: python3 -m unittest discover -s pipeline/tests"""
import contextlib
import io
import datetime as dt
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import pipeline  # noqa: E402

ROOT = HERE.parent.parent  # the repo root
EXAMPLE_CFG = ROOT / "portfolio" / "example-company.yaml"


class CompanyConfig(unittest.TestCase):
    def test_loads_example(self):
        cfg = pipeline.load_company(EXAMPLE_CFG)
        self.assertEqual(cfg["name"], "example-company")
        self.assertEqual(len(cfg["repos"]), 5)
        self.assertTrue(all("path" in r for r in cfg["repos"]))

    def test_missing_keys_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("name: x\n")
            path = f.name
        try:
            with self.assertRaises(ValueError):
                pipeline.load_company(path)
        finally:
            Path(path).unlink()

    def test_bare_string_repo_normalized_to_dict(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("name: x\nrepos:\n  - /some/path\n")
            path = f.name
        try:
            cfg = pipeline.load_company(path)
            self.assertEqual(cfg["repos"], [{"path": "/some/path"}])
        finally:
            Path(path).unlink()

    def test_overlapping_repos_warn_not_raise(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (Path(tmp) / "inner").mkdir()
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, dir=tmp) as f:
            f.write(f"name: x\nrepos:\n  - {tmp}\n  - {tmp}/inner\n")
            path = f.name
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            cfg = pipeline.load_company(path)  # must not raise
        self.assertEqual(len(cfg["repos"]), 2)
        self.assertIn("inside", buf.getvalue())


class Normalize(unittest.TestCase):
    def test_cve_triage_record(self):
        rec = {"priority": "P1", "cve": "CVE-2024-1", "ecosystem": "npm", "name": "x", "manifest": "a/package.json",
               "reasons": ["EPSS 0.2 >= 0.1"]}
        n = pipeline._normalize("cve-triage", rec)
        self.assertEqual(n["severity"], "high")
        self.assertEqual(n["id"], "CVE-2024-1")
        self.assertEqual(n["package"], "npm:x")

    def test_hardening_record(self):
        rec = {"rule": "sql-string-built", "severity": "critical", "file": "app.php", "line": 5,
               "message": "SQL built from input"}
        n = pipeline._normalize("web-app-hardening", rec)
        self.assertEqual(n["severity"], "critical")
        self.assertEqual(n["location"], "app.php:5")

    def test_missing_severity_defaults_low(self):
        n = pipeline._normalize("cve-triage", {"priority": "P9"})  # unknown priority
        self.assertEqual(n["severity"], "low")


class Autonomy(unittest.TestCase):
    def test_cve_with_the_skills_exact_change_is_agent_safe(self):
        rec = {"cve": "CVE-2024-1", "fixed": ["1.2.3"], "autonomy": "agent", "autonomy_reason": "fixed version",
               "fix_command": "npm install x@1.2.3"}
        level, reason = pipeline.classify_autonomy(pipeline._normalize("cve-triage", rec))
        self.assertEqual(level, "agent")
        self.assertIn("fixed version", reason)
        # a fixed version with no exact change from the skill (a transitive dependency, Maven) goes to a person
        del rec["fix_command"]
        self.assertEqual(pipeline.classify_autonomy(pipeline._normalize("cve-triage", rec))[0], "human")

    def test_cve_with_no_fix_is_human(self):
        f = pipeline._normalize("cve-triage", {"cve": "CVE-2024-1", "fixed": []})
        level, _ = pipeline.classify_autonomy(f)
        self.assertEqual(level, "human")

    def test_malicious_package_is_always_human(self):
        f = pipeline._normalize("cve-triage", {"cve": "CVE-2024-1", "fixed": ["1.2.3"], "malicious": True})
        level, reason = pipeline.classify_autonomy(f)
        self.assertEqual(level, "human")
        self.assertIn("incident-triage", reason)

    def test_mechanical_rule_needs_the_skills_fix(self):
        rec = {"rule": "no-new-privileges-missing", "severity": "medium", "autonomy": "agent",
               "fix": {"file": "compose.yaml", "line": 2, "old_sha256": "0" * 64, "new": "  web:\n    x: 1"}}
        self.assertEqual(pipeline.classify_autonomy(pipeline._normalize("container-hardening", rec))[0], "agent")
        rec.pop("fix")
        self.assertEqual(pipeline.classify_autonomy(pipeline._normalize("container-hardening", rec))[0], "human")
        img = pipeline._normalize("container-hardening", {"rule": "image-unpinned", "severity": "medium"})
        self.assertEqual(pipeline.classify_autonomy(img)[0], "agent")  # the one native fixer (local docker digest)

    def test_unknown_rule_defaults_human(self):
        f = pipeline._normalize("web-app-hardening", {"rule": "some-new-rule-not-in-the-table", "severity": "high"})
        level, reason = pipeline.classify_autonomy(f)
        self.assertEqual(level, "human")
        self.assertIn("default", reason)

    def test_sqli_is_human_not_agent(self):
        # security logic, not a mechanical config flip -- must not be misclassified as agent-safe
        f = pipeline._normalize("web-app-hardening", {"rule": "sqli-string-built", "severity": "critical"})
        level, _ = pipeline.classify_autonomy(f)
        self.assertEqual(level, "human")

    def test_company_override_forces_level(self):
        f = pipeline._normalize("container-hardening", {"rule": "cap-drop-missing", "severity": "medium"})
        level, reason = pipeline.classify_autonomy(f, overrides={"cap-drop-missing": "human"})
        self.assertEqual(level, "human")
        self.assertIn("override", reason)

    def test_override_on_cve_triage(self):
        f = pipeline._normalize("cve-triage", {"cve": "CVE-2024-1", "fixed": ["1.2.3"]})
        level, _ = pipeline.classify_autonomy(f, overrides={"cve-triage": "human"})
        self.assertEqual(level, "human")


class ScannerContract(unittest.TestCase):
    """What the pipeline reads from each skill's scanner. A skill rewrite that changes these breaks every company
    scan, so the shape is pinned here: scan([repo])[0] is a list of dicts with rule, file, line, severity."""

    def test_each_scanner_shape(self):
        repo = Path(tempfile.mkdtemp())
        try:
            (repo / "compose.yaml").write_text("services:\n  app:\n    image: x:1\n    privileged: true\n")
            (repo / "agent.py").write_text("from openai import OpenAI\nclient = OpenAI()\nimport os\n"
                                           "TOOLS = {'run': run}\ndef run(cmd):\n    os.system(cmd)\n")
            (repo / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n")
            for mod, name in ((pipeline.llmscan, "llm-app-hardening"), (pipeline.ctscan, "container-hardening"),
                              (pipeline.wscan, "web-app-hardening")):
                out = mod.scan([str(repo)])
                self.assertIsInstance(out, tuple, name)
                self.assertTrue(out[0], f"{name} found nothing in a repo built to trip it")
                for f in out[0]:
                    for k in ("rule", "file", "line", "severity"):
                        self.assertIn(k, f, f"{name} finding lacks {k}")
                    self.assertIn(pipeline._normalize(name, f)["severity"], pipeline.SEV_ORDER)
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_company_yaml_reader(self):
        cfg = pipeline.chyaml.load("name: x\nrepos:\n  - /a\n  - path: /b\n    notes: n\n")
        self.assertEqual(cfg["name"], "x")
        self.assertEqual(cfg["repos"][1]["path"], "/b")


class ScanCompanyOffline(unittest.TestCase):
    """Runs the real scanners (no network: --offline, relies on the shared triage cache already being warm
    from cve-triage's own tests). Validates the merge, sort order and state file, not live data."""

    @classmethod
    def setUpClass(cls):
        pipeline.triage.OFFLINE = True
        cfg = pipeline.load_company(EXAMPLE_CFG)
        cls.tmp_state = tempfile.mkdtemp()
        # the example's demo repos are generated, not stored: write them into the temp dir
        import make_demo
        demos = make_demo.write(Path(cls.tmp_state) / "demo")
        for r in cfg["repos"]:
            if r["path"].startswith(".cache/demo/"):
                r["path"] = str(demos[Path(r["path"]).name])
            else:
                r["path"] = str(ROOT / r["path"])
        pipeline.STATE_DIR = Path(cls.tmp_state)
        cls.findings = pipeline.scan_company(cfg, use_nvd=False, policy=pipeline.triage.POLICY, offline=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp_state, ignore_errors=True)
        pipeline.triage.OFFLINE = False

    def test_all_five_skills_contributed(self):
        skills = {f["skill"] for f in self.findings}
        self.assertEqual(skills, {"cve-triage", "llm-app-hardening", "container-hardening", "web-app-hardening",
                                  "pq-migrate"})

    def test_sorted_by_severity(self):
        order = [pipeline.SEV_ORDER[f["severity"]] for f in self.findings]
        self.assertEqual(order, sorted(order))

    def test_log4shell_present_and_critical(self):
        if not any(f["skill"] == "cve-triage" and f["raw"].get("cve") for f in self.findings):
            self.skipTest("cve-triage's offline cache ($SECLAB_CACHE, default ~/.cache/sec-lab) is cold: run "
                          "pipeline/scripts/make_demo.py, then `pipeline.py scan --company "
                          "portfolio/example-company.yaml` once without --offline")
        hits = [f for f in self.findings if f.get("id") == "CVE-2021-44228"]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["severity"], "critical")

    def test_every_finding_has_repo(self):
        self.assertTrue(all("repo" in f for f in self.findings))

    def test_every_finding_has_autonomy(self):
        self.assertTrue(all(f.get("autonomy") in ("agent", "human") for f in self.findings))
        self.assertTrue(all(f.get("autonomy_reason") for f in self.findings))

    def test_save_and_load_state_roundtrip(self):
        path = pipeline.save_state("unittest-co", self.findings)
        self.assertTrue(Path(path).exists())
        loaded = pipeline.load_state("unittest-co")
        cve_count = sum(1 for f in self.findings if f["skill"] == "cve-triage" and f["raw"].get("cve"))
        self.assertEqual(len(loaded), cve_count)

    def test_save_state_writes_a_snapshot(self):
        pipeline.save_state("unittest-co2", self.findings)
        snapshots = pipeline.load_snapshots("unittest-co2")
        self.assertEqual(len(snapshots), 1)
        stamp, recs = snapshots[0]
        self.assertEqual(len(recs), len(self.findings))
        self.assertNotIn("raw", recs[0])  # the written snapshot drops the raw scanner record

    def test_finding_key_stable_across_runs(self):
        a = pipeline._normalize("web-app-hardening", {"rule": "x", "severity": "high", "file": "f.py", "line": 3})
        b = dict(a)
        self.assertEqual(pipeline.finding_key(a), pipeline.finding_key(b))


class WatchKev(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        pipeline.STATE_DIR = Path(self.tmp)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._orig_kev = pipeline.triage.kev_index
        self.addCleanup(setattr, pipeline.triage, "kev_index", self._orig_kev)

    def _seed_state(self, company, records):
        d = pipeline.STATE_DIR / company
        d.mkdir(parents=True)
        (d / "cve-triage-latest.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n")

    def test_no_state_returns_note(self):
        result = pipeline.watch_kev("brand-new-co", 7, offline=True)
        self.assertEqual(result["escalations"], [])
        self.assertIn("run", result["note"])

    def test_known_cve_newly_in_kev_is_an_escalation(self):
        self._seed_state("co1", [{"cve": "CVE-2099-0001", "ecosystem": "npm", "name": "leftpad",
                                  "manifest": "a/package.json", "priority": "P2"}])
        pipeline.triage.kev_index = lambda: {
            "CVE-2099-0001": {"dateAdded": (dt.date.today() - dt.timedelta(days=1)).isoformat(), "dueDate": "2099-01-06",
                              "knownRansomwareCampaignUse": "Unknown"}}
        result = pipeline.watch_kev("co1", 7, offline=True)
        self.assertEqual(len(result["escalations"]), 1)
        e = result["escalations"][0]
        self.assertEqual(e["was_priority"], "P2")
        self.assertIn("confirmed in the wild", e["message"])

    def test_old_kev_entry_outside_window_not_escalated(self):
        self._seed_state("co2", [{"cve": "CVE-2010-0001", "ecosystem": "npm", "name": "old", "priority": "P3"}])
        pipeline.triage.kev_index = lambda: {"CVE-2010-0001": {"dateAdded": "2015-01-01", "dueDate": "2015-01-15"}}
        result = pipeline.watch_kev("co2", 7, offline=True)
        self.assertEqual(result["escalations"], [])

    def test_unknown_cve_in_kev_not_flagged(self):
        self._seed_state("co3", [{"cve": "CVE-2099-0002", "ecosystem": "npm", "name": "x", "priority": "P3"}])
        pipeline.triage.kev_index = lambda: {"CVE-9999-9999": {"dateAdded": "2026-12-16"}}
        result = pipeline.watch_kev("co3", 7, offline=True)
        self.assertEqual(result["escalations"], [])


if __name__ == "__main__":
    unittest.main()
