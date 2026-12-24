"""Tests for web-app-hardening 0.5: fleet JSON/CSV, the tenant-scope check, PR-scoped companion tools, Next.js
request sources and middleware coverage, GraphQL resolver arguments as input, SQLAlchemy text(), vendored
libraries, and the generated NextShop benchmark. Offline: companion tools are faked."""
import csv
import io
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
import bench  # noqa: E402
import wah_tools  # noqa: E402
from test_v03 import Tmp, run  # noqa: E402
from test_v04 import finding  # noqa: E402
from test_v031 import FakeRun  # noqa: E402


def rules(src, lang, rel="x"):
    return {f["rule"] for f in scan.scan_text(rel, src, lang)}


class FleetFormats(Tmp):
    def setUp(self):
        super().setUp()
        self.d = self.tmp / "reports"
        self.d.mkdir()
        (self.d / "api.scan.jsonl").write_text(json.dumps(finding("x", "critical")) + "\n")
        (self.d / "=cmd.scan.jsonl").write_text(json.dumps(finding("y", "high")) + "\n")

    def test_json(self):
        _, out, _ = run(report, "--fleet", str(self.d), "--format", "json")
        doc = json.loads(out)
        self.assertEqual([(r["rank"], r["repo"], r["status"]) for r in doc["repos"]],
                         [(1, "api", "RED"), (2, "=cmd", "AMBER")])

    def test_csv_and_formula_escaping(self):
        _, out, _ = run(report, "--fleet", str(self.d), "--format", "csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(rows[0]["repo"], "api")
        self.assertEqual(rows[1]["repo"], "'=cmd")  # a spreadsheet won't run it as a formula
        # empty cells stay empty: "" is in every string, so a plain v[:1] check quoted them as "'"
        self.assertEqual(rows[1]["top"], "")


class Tenant(Tmp):
    def test_cross_tenant_verdict(self):
        self.write("r.ts", "x\n" * 10)
        items, rej, unknown = report.authz_items([
            {"method": "GET", "path": "/invoices/:id", "where": "r.ts:3", "auth": "yes", "auth_evidence": "r.ts:1",
             "ownership": "yes", "tenant_scope": "no", "tenant_scope_evidence": "r.ts:4", "verdict": "cross-tenant"},
            {"method": "GET", "path": "/projects/:id", "where": "r.ts:6", "auth": "yes", "tenant_scope": "unknown",
             "verdict": "ok"}], self.tmp)
        self.assertEqual(rej, [])
        self.assertEqual((items[0]["rule"], items[0]["priority"]), ("authz:cross-tenant", "P1"))
        self.assertEqual(len(unknown), 1)

    def test_multi_tenant_detection(self):
        self.write("models.py", "class Invoice(Model):\n    org_id = ForeignKey(Org)\n")
        self.write("views.py", "def get(r, pk):\n    return Invoice.objects.get(pk=pk, org_id=r.user.org_id)\n"
                               "def lst(r):\n    return Invoice.objects.filter(org_id=r.user.org_id)\n")
        mt = surface.survey(str(self.tmp))["stack"]["multi_tenant"]
        self.assertEqual(mt["keys"], ["org_id"])
        self.assertGreaterEqual(mt["uses"], 3)
        self.write2 = self.tmp / "solo"
        self.write2.mkdir()
        (self.write2 / "app.py").write_text("def get(pk):\n    return Order.get(pk)\n")
        self.assertIsNone(surface.survey(str(self.write2))["stack"]["multi_tenant"])

    def test_tenant_path_flag(self):
        rs = surface.routes_in("a.js", "app.get('/api/orgs/:orgId/invoices/:id', h)\napp.get('/api/me', h)\n", "js")
        self.assertEqual([r["tenant_path"] for r in rs], [True, False])


class ScopedTools(Tmp):
    def setUp(self):
        super().setUp()
        self.root = self.tmp.resolve()
        for rel in ("svc/a/go.mod", "svc/b/go.mod"):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text("module x\n")
        for rel in ("svc/a/main.go", "svc/b/main.go", "web/app.py", "web/ui.js"):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text("x\n")
        self.calls = []

        def answer(argv, cwd):
            self.calls.append((Path(argv[0]).name, argv, cwd))
            if "semgrep" in argv[0]:
                return 0, json.dumps({"results": [], "errors": []}), ""
            if "bandit" in argv[0]:
                return 0, json.dumps({"results": []}), ""
            return 0, json.dumps({"Issues": []}), ""
        orig = wah_tools._run
        wah_tools._run = FakeRun(answer)
        self.addCleanup(setattr, wah_tools, "_run", orig)
        for n in ("semgrep", "bandit", "gosec"):
            wah_tools._RUNNABLE[n] = {"path": f"/x/{n}", "version": "1"}
            self.addCleanup(wah_tools._RUNNABLE.pop, n, None)

    def test_semgrep_gets_relative_targets_from_the_repo(self):
        wah_tools.run_semgrep(self.root, files=[self.root / "web/app.py", self.root / "web/gone.js"])
        _, argv, cwd = self.calls[-1]
        self.assertEqual(cwd, str(self.root))
        self.assertEqual(argv[argv.index("--") + 1:], ["web/app.py"])  # missing file dropped

    def test_bandit_only_python_and_gosec_only_changed_modules(self):
        self.assertEqual(wah_tools.run_bandit(self.root, files=[self.root / "web/ui.js"]), [])
        self.assertEqual(self.calls, [])
        wah_tools.run_bandit(self.root, files=[self.root / "web/app.py"])
        self.assertIn(str(self.root / "web/app.py"), self.calls[-1][1])
        self.assertNotIn("-r", self.calls[-1][1])
        self.calls.clear()
        wah_tools.run_gosec(self.root, files=[self.root / "svc/b/main.go", self.root / "web/app.py"])
        self.assertEqual([c[2] for c in self.calls], [str(self.root / "svc/b")])

    def test_run_all_in_diff_mode(self):
        only = {str(self.root / "web/app.py"): {1}}
        saved = dict(wah_tools.RUNNERS)
        wah_tools.RUNNERS.pop("gitleaks", None)
        self.addCleanup(wah_tools.RUNNERS.update, saved)
        _, notes = wah_tools.run_all([str(self.root)], only)
        tools_run = [c[0] for c in self.calls]
        self.assertIn("semgrep", tools_run)
        self.assertIn("bandit", tools_run)
        self.assertNotIn("gosec", tools_run)  # no Go file changed


class NextSources(unittest.TestCase):
    def test_route_handler_inputs(self):
        self.assertIn("ssrf-fetch", rules("export async function GET(request) {\n  const u = request.nextUrl."
                                          "searchParams.get('u')\n  await fetch(u)\n}\n", "js", "app/x/route.ts"))
        self.assertEqual(rules("export async function GET() {\n  await fetch('https://api.example.com/x')\n}\n", "js",
                               "app/x/route.ts"), set())

    def test_server_action_arguments_are_input(self):
        src = "'use server'\nexport async function preview(url) {\n  const s = await auth()\n  await fetch(url)\n}\n"
        self.assertIn("ssrf-fetch", rules(src, "js", "app/actions.ts"))
        self.assertNotIn("ssrf-fetch", rules(src.replace("'use server'\n", ""), "js", "lib/preview.ts"))

    def test_outside_middleware(self):
        routes = [surface._route("GET", "/api/admin/users", "app/api/admin/users/route.ts", 3, "", "next-route"),
                  surface._route("GET", "/dashboard/stats", "app/dashboard/stats/route.ts", 2, "", "next-route")]
        got = surface.outside_middleware(routes, [{"where": "middleware.ts", "matcher": "['/dashboard/:path*']"}])
        self.assertEqual([r["where"] for r in got], ["app/api/admin/users/route.ts:3"])
        # a regex matcher can't be modeled safely: say nothing
        self.assertEqual(surface.outside_middleware(routes, [{"where": "m.ts",
                                                              "matcher": "['/((?!_next).*)']"}]), [])


class Python(unittest.TestCase):
    def test_sqlalchemy_text(self):
        self.assertIn("sqli-string-built", rules("r = q.filter(text(\"a = '%s'\" % (f,)))\n", "py"))
        self.assertIn("sqli-string-built", rules("q = text(f\"SELECT 1 FROM t WHERE n = '{n}'\")\n", "py"))
        self.assertNotIn("sqli-string-built", rules("q = text('SELECT 1 FROM t WHERE n = :n')\n", "py"))

    def test_resolver_arguments_are_input(self):
        src = "import requests\ndef resolve_fetch(self, info, url=None):\n    return requests.get(url).text\n"
        self.assertIn("ssrf-fetch", rules(src, "py"))
        self.assertNotIn("ssrf-fetch", rules(src.replace("info, url=None", "url=None"), "py"))


class Vendored(Tmp):
    def test_libraries_and_minified_bundles_skipped_and_counted(self):
        self.write("static/jquery.js", "x = 1\n")
        self.write("static/lib.js", "/*!\n * Widget v2.3.1\n */\nvar a = 1;\n")
        self.write("static/bundle.js", "var a=1;" * 600)
        self.write("app.js", "eval(req.body.x)\n")
        fs, n = scan.scan([str(self.tmp)])
        self.assertEqual(n, 1)
        self.assertEqual(sorted(scan.VENDORED), ["static/bundle.js", "static/jquery.js", "static/lib.js"])
        _, _, err = run(scan, "--repo", str(self.tmp))
        self.assertIn("3 vendored library file(s) skipped", err)
        _, out, _ = run(scan, "--repo", str(self.tmp), "--include-vendored")
        scan.INCLUDE_VENDORED = False
        self.assertEqual(len([x for x in out.splitlines() if x.strip()]), 1)  # app.js only; the libs are clean


class Bench(unittest.TestCase):
    def test_nextshop_is_generated_and_scored_separately(self):
        spec = json.loads(bench.EXPECTED.read_text())
        r = bench.evaluate("NextShop", spec["apps"]["NextShop"], Path("/nonexistent"), False, spec["window"],
                           spec["known_false_positives"])
        self.assertTrue(r["synthetic"])
        missed = [it["id"] for it in r["items"] if not it["found_by"] and not it["agent_only"]]
        self.assertEqual(missed, [])
        self.assertEqual(r["known_fp_present"], [])  # the safe twins stay quiet
        self.assertEqual(bench.summarize([r]), {})
        self.assertEqual(bench.summarize([r], synthetic=True)["pattern_detectable"], 11)


if __name__ == "__main__":
    unittest.main()
