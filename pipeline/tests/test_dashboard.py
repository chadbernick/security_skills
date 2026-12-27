"""Offline tests for the dashboard generator. No network, no real scans: builds synthetic state directories.
Run: python3 -m unittest discover -s pipeline/tests"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import dashboard  # noqa: E402

F1 = {"skill": "web-app-hardening", "severity": "critical", "id": "sqli-string-built", "package": "",
      "location": "sys-a/app.php:3", "message": "SQL built from input", "owner": "web-app-hardening: fix it",
      "repo": "sys-a", "repo_notes": "", "autonomy": "human", "autonomy_reason": "security logic"}
F2 = {"skill": "cve-triage", "severity": "high", "id": "CVE-2024-1", "package": "npm:x", "location": "a:1",
      "message": "EPSS high", "owner": "cve-triage: upgrade", "repo": "sys-b", "repo_notes": "",
      "autonomy": "agent", "autonomy_reason": "fixed version published"}
F3 = {"skill": "container-hardening", "severity": "medium", "id": "no-new-privileges-missing",
      "package": "", "location": "sys-a/compose.yaml:5", "message": "missing no-new-privileges",
      "owner": "container-hardening: fix it", "repo": "sys-a", "repo_notes": "", "autonomy": "agent",
      "autonomy_reason": "mechanical"}


def write_snapshot(company, stamp, findings):
    d = dashboard.pipeline.STATE_DIR / company / "scans"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{stamp}.jsonl").write_text("\n".join(json.dumps(f) for f in findings) + "\n")


class Slugify(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(dashboard.slugify("Acme Co."), "acme-co")
        self.assertEqual(dashboard.slugify("under_score/Inc"), "under-score-inc")
        self.assertEqual(dashboard.slugify(""), "company")


class CompanySummary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        dashboard.pipeline.STATE_DIR = Path(self.tmp)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_unscanned_company_has_slug(self):
        cfg = {"name": "new-co", "repos": [{"path": "sys-a", "notes": "n"}]}
        s = dashboard.company_summary(cfg)
        self.assertFalse(s["scanned"])
        self.assertEqual(s["slug"], "new-co")

    def test_resolved_and_new_between_scans(self):
        write_snapshot("co2", "20260101T000000", [F1])
        write_snapshot("co2", "20260102T000000", [F2])  # F1 gone, F2 appeared
        s = dashboard.company_summary({"name": "co2", "repos": []})
        self.assertEqual(len(s["resolved"]), 1)
        self.assertEqual(len(s["new"]), 1)
        self.assertEqual(len(s["current"]), 1)


class GroupBySystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        dashboard.pipeline.STATE_DIR = Path(self.tmp)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_groups_findings_under_their_configured_system(self):
        write_snapshot("co", "20260101T000000", [F1, F2, F3])
        cfg = {"name": "co", "repos": [{"path": "sys-a", "notes": "system A"}, {"path": "sys-b", "notes": ""}]}
        s = dashboard.company_summary(cfg)
        groups = {g["path"]: g for g in dashboard.group_by_system(s)}
        self.assertEqual(len(groups["sys-a"]["findings"]), 2)   # F1 and F3
        self.assertEqual(len(groups["sys-b"]["findings"]), 1)   # F2

    def test_system_with_no_findings_still_appears(self):
        write_snapshot("co", "20260101T000000", [F1])
        cfg = {"name": "co", "repos": [{"path": "sys-a"}, {"path": "sys-clean", "notes": "nothing wrong here"}]}
        s = dashboard.company_summary(cfg)
        groups = {g["path"]: g for g in dashboard.group_by_system(s)}
        self.assertIn("sys-clean", groups)
        self.assertEqual(groups["sys-clean"]["findings"], [])

    def test_sorted_by_severity_within_system(self):
        low = dict(F1, severity="low", id="x")
        write_snapshot("co", "20260101T000000", [low, F1])
        s = dashboard.company_summary({"name": "co", "repos": [{"path": "sys-a"}]})
        groups = {g["path"]: g for g in dashboard.group_by_system(s)}
        sevs = [f["severity"] for f in groups["sys-a"]["findings"]]
        self.assertEqual(sevs, sorted(sevs, key=lambda sv: dashboard.SEV_ORDER[sv]))


class Rendering(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        dashboard.pipeline.STATE_DIR = Path(self.tmp)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _summary(self):
        write_snapshot("co", "20260101T000000", [F1, F2, F3])
        cfg = {"name": "co", "repos": [{"path": "sys-a", "notes": "A"}, {"path": "sys-b", "notes": "B"}]}
        return dashboard.company_summary(cfg)

    def test_no_script_no_external_in_any_page(self):
        s = self._summary()
        for html_out in (dashboard.render_index([s]), dashboard.render_company_page(s),
                         dashboard.render_board_page(s)):
            self.assertTrue(html_out.strip().startswith("<!DOCTYPE"))
            self.assertNotIn("<script", html_out.lower())
            self.assertNotIn("http://", html_out)
            self.assertNotIn("https://", html_out)

    def test_company_page_shows_both_systems(self):
        s = self._summary()
        out = dashboard.render_company_page(s)
        self.assertIn("sys-a", out)
        self.assertIn("sys-b", out)

    def test_company_page_shows_autonomy_counts(self):
        s = self._summary()
        out = dashboard.render_company_page(s)
        self.assertIn("agent-safe", out)
        self.assertIn("human-in-the-loop", out)

    def test_board_separates_agent_and_human_columns(self):
        s = self._summary()
        out = dashboard.render_board(s)
        agent_idx = out.find("Agent-safe to remediate")
        human_idx = out.find("Needs a human in the loop")
        self.assertGreater(agent_idx, -1)
        self.assertGreater(human_idx, -1)
        # F2 and F3 (agent) and F1 (human) each land under their own column, grouped by system
        self.assertLess(out.find("sys-b", agent_idx), human_idx)  # F2 (sys-b, agent) appears before the human column

    def test_board_caps_cards_per_system(self):
        many = [dict(F1, id=f"rule-{i}", location=f"sys-a/f{i}.php:1") for i in range(5)]
        write_snapshot("co3", "20260101T000000", many)
        s = dashboard.company_summary({"name": "co3", "repos": []})
        out = dashboard.render_board(s, cards_per_system=2)
        self.assertIn("+ 3 more in sys-a", out)

    def test_company_page_caps_findings_per_system(self):
        many = [dict(F1, id=f"rule-{i}", location=f"sys-a/f{i}.php:1") for i in range(50)]
        write_snapshot("co4", "20260101T000000", many)
        s = dashboard.company_summary({"name": "co4", "repos": []})
        out = dashboard.render_company_page(s)
        self.assertIn("+ 10 more", out)  # 50 findings, limit 40

    def test_board_shows_resolved_column(self):
        write_snapshot("co2", "20260101T000000", [F1])
        write_snapshot("co2", "20260102T000000", [])  # F1 resolved, nothing new
        s = dashboard.company_summary({"name": "co2", "repos": []})
        out = dashboard.render_board_page(s)
        self.assertIn("Remediated since", out)
        self.assertIn("SQL built from input", out)  # F1's message appears as a resolved card

    def test_render_escapes_hostile_content(self):
        hostile = dict(F1, message="<img src=x onerror=alert(1)>")
        write_snapshot("co", "20260101T000000", [hostile])
        s = dashboard.company_summary({"name": "co", "repos": []})
        out = dashboard.render_company_page(s)
        self.assertNotIn("<img src=x", out)
        self.assertIn("&lt;img", out)

    def test_unscanned_company_page_renders(self):
        s = dashboard.company_summary({"name": "never-scanned", "repos": [{"path": "x", "notes": "n"}]})
        out = dashboard.render_company_page(s)
        self.assertIn("Not yet scanned", out)
        out2 = dashboard.render_board_page(s)
        self.assertIn("Not yet scanned", out2)

    def test_empty_portfolio_index_renders_without_error(self):
        out = dashboard.render_index([])
        self.assertIn("No companies configured", out)


class BuildCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        dashboard.pipeline.STATE_DIR = Path(self.tmp) / "state"
        self.portfolio_dir = Path(self.tmp) / "portfolio"
        self.portfolio_dir.mkdir()
        self.out_dir = Path(self.tmp) / "out"
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        write_snapshot("acme", "20260101T000000", [F1])
        (self.portfolio_dir / "acme.yaml").write_text("name: acme\nrepos:\n  - path: sys-a\n")

    def test_build_writes_index_company_and_board_pages(self):
        dashboard.main(["build", "--dir", str(self.portfolio_dir), "--out-dir", str(self.out_dir)])
        self.assertTrue((self.out_dir / "index.html").exists())
        self.assertTrue((self.out_dir / "acme.html").exists())
        self.assertTrue((self.out_dir / "acme-board.html").exists())


if __name__ == "__main__":
    unittest.main()
