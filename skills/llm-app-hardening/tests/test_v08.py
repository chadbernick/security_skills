"""0.8.0 cross-skill joins: web-app-hardening's route table in the exposure decision, container egress in the
trifecta and chains, the incident-response handoff, cve-triage records instead of the OSV call, and the packages
public or trifecta agents import. Inputs (repos and the other skills' JSON) are generated at run time."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE.parent / "bench"))
import deps  # noqa: E402
import helpdesk_fixture as HD  # noqa: E402
import lah_ci  # noqa: E402
import report  # noqa: E402
import scan  # noqa: E402
import surface  # noqa: E402

NEXT_ROUTE = """import { openai } from "@ai-sdk/openai";
import { streamText, tool } from "ai";
import { z } from "zod";

export async function POST(req: Request) {
  const { messages } = await req.json();
  const result = streamText({
    model: openai("gpt-4o"),
    messages,
    tools: {
      lookup: tool({ description: "look up a page", parameters: z.object({ q: z.string() }),
        execute: async ({ q }) => q }),
    },
  });
  return result.toDataStreamResponse();
}
"""
MIDDLEWARE = """import { auth } from "./auth";
export default async function middleware(req) { const s = await auth(); if (!s) return Response.redirect("/login"); }
export const config = { matcher: ["/dashboard/:path*"] };
"""
FASTAPI = """from fastapi import FastAPI
from openai import OpenAI
import sqlite3

app = FastAPI()
client = OpenAI()
db = sqlite3.connect("x")


def lookup_order(order_id: str):
    return db.execute(f"SELECT * FROM o WHERE id = {order_id}").fetchall()


TOOLS = {"lookup_order": lookup_order}


@app.post("/chat")
def chat(msg: str):
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": msg}],
                                          tools=[{"type": "function", "function": {"name": "lookup_order"}}])
"""


def write(files, name="repo") -> Path:
    d = Path(tempfile.mkdtemp()) / name
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def quiet(fn, *a):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        rc = fn(*a)
    return rc, err.getvalue()


def web_surface(repo, routes, recon=()):
    """web-app-hardening surface.json in its Output contract shape (routes, recon), as it writes it."""
    base = {"takes_id": False, "state_changing": True, "sensitive": False, "webhook": False, "tenant_path": False,
            "race_prone": False}
    return {"repo": str(repo), "version": "0.6.0", "stack": {}, "routes": [{**base, **r} for r in routes],
            "route_files": [], "recon": list(recon), "next_middleware": [], "graphql_files": [], "gaps": []}


def agent(s, name):
    return next(a for a in s["agents"] if a["agent"] == name)


class WebJoin(unittest.TestCase):
    def test_route_outside_the_middleware_matcher_is_public(self):
        d = write({"web/app/api/chat/route.ts": NEXT_ROUTE, "web/middleware.ts": MIDDLEWARE})
        self.assertEqual(agent(surface.posture(str(d)), "web/app/api/chat")["exposure"], "auth_end_user")
        w = web_surface(d, [{"method": "POST", "path": "/api/chat", "where": "web/app/api/chat/route.ts:5",
                             "kind": "next-route", "auth": "none-visible"}],
                        [{"kind": "outside-middleware", "where": "web/app/api/chat/route.ts:5", "detail": "x"}])
        a = agent(surface.posture(str(d), None, None, w), "web/app/api/chat")
        self.assertEqual(a["exposure"], "public_unauth")
        self.assertIn("web-app-hardening", a["exposure_why"])
        self.assertIn("middleware matcher", a["exposure_why"])
        self.assertEqual(a["web_routes"][0]["effect"], "opened")

    def spec_repo(self):
        d = write({"api/main.py": FASTAPI})
        w = web_surface(d, [{"method": "POST", "path": "/chat", "where": "api/main.py:17", "kind": "flask/fastapi",
                             "auth": "hint"},
                            {"method": "POST", "path": "/chat", "where": "api/openapi.json:1", "kind": "openapi",
                             "auth": "spec: security required"}])
        return d, w

    def test_api_spec_security_closes_the_route_and_moves_the_chain_to_p1(self):
        d, w = self.spec_repo()
        before = surface.posture(str(d))
        self.assertEqual(agent(before, "api")["exposure"], "public_unauth")
        s = surface.posture(str(d), None, None, w)
        a = agent(s, "api")
        self.assertEqual(a["exposure"], "auth_end_user")
        self.assertIn("API spec at api/openapi.json:1", a["exposure_why"])
        self.assertEqual(s["web_surface"]["routes_matched"], 1)
        # the documented rule: the chain ranks at the new exposure (critical x auth_end_user = P1)
        rep = Path(tempfile.mkdtemp())
        quiet(scan.main, ["--repo", str(d), "--out", str(rep / "s.jsonl")])
        prio = {}
        for name, surf in (("before", before), ("after", s)):
            (rep / f"{name}.json").write_text(json.dumps(surf))
            quiet(report.main, ["--scan", str(rep / "s.jsonl"), "--surface", str(rep / f"{name}.json"), "--repo",
                                str(d), "--out", str(rep / "r.md"), "--plan", str(rep / f"{name}.plan.json")])
            plan = json.loads((rep / f"{name}.plan.json").read_text())
            prio[name] = next(c["priority"] for c in plan["chains"] if c["agent"] == "api")
        self.assertEqual(prio, {"before": "P0", "after": "P1"})

    def test_a_hint_never_overrides_this_skills_analysis(self):
        d, w = self.spec_repo()
        w["routes"] = w["routes"][:1]  # only the code route's "hint", no spec
        a = agent(surface.posture(str(d), None, None, w), "api")
        self.assertEqual(a["exposure"], "public_unauth")
        self.assertEqual(a["web_routes"][0]["effect"], "hint only")

    def test_other_repo_is_skipped_and_csp_is_stated(self):
        d, w = self.spec_repo()
        w["repo"] = "/elsewhere/other-app"
        s = surface.posture(str(d), None, None, w)
        self.assertIn("skipped", s["web_surface"])
        self.assertEqual(agent(s, "api")["exposure"], "public_unauth")
        self.assertIsNone(s["web_surface"]["csp"])
        self.assertIn("markdown-image-exfil", s["web_surface"]["csp_note"])

    def test_without_the_file_nothing_changes(self):
        d, _ = self.spec_repo()
        s = surface.posture(str(d))
        self.assertIsNone(s["web_surface"])
        self.assertNotIn("web_routes", agent(s, "api"))

    def test_cli(self):
        d, w = self.spec_repo()
        p = d.parent / "web.json"
        p.write_text(json.dumps(w))
        rc, _ = quiet(surface.main, ["--repo", str(d), "--web-surface", str(p), "--out", str(d.parent / "s.json")])
        self.assertEqual(rc, 0)
        self.assertEqual(agent(json.loads((d.parent / "s.json").read_text()), "api")["exposure"], "auth_end_user")


class HelpDeskBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = Path(cls.tmp.name) / "hd"
        HD.write(cls.repo)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def chain(self, s, name="agent"):
        return next(c for c in s["chains"] if c["agent"] == name)


def workload(**over):
    w = {"workload": "Deployment/shop/helpdesk", "kind": "Deployment", "file": "k8s/deploy.yaml", "line": 3,
         "context": "agent", "blast_radius": "cluster", "egress": "restricted", "non_root": "yes",
         "cloud_identity": None}
    w.update(over)
    return {"workloads": [w]}


class EgressJoin(HelpDeskBase):
    def test_constrained_egress_marks_ssrf_steps_and_the_exfil_leg(self):
        s = surface.posture(str(self.repo), None, workload())
        a = agent(s, "agent")
        self.assertTrue(a["egress_constrained"])
        self.assertIn("k8s/deploy.yaml:3", a["egress"]["evidence"])
        self.assertTrue(a["egress"]["exfil_legs_constrained"])
        c = self.chain(s)
        ssrf = [x for x in c["steps"] if x["rule"] in surface.SSRF_RULES]
        self.assertTrue(ssrf and all(x.get("egress_constrained") for x in ssrf))
        self.assertTrue(c["egress_constrained"])
        self.assertIn("egress is constrained", c["container"])
        self.assertIn("priority unchanged", c["container"])
        self.assertEqual(c["severity"], "critical")

    def test_browser_side_exfil_is_not_constrained(self):
        a = {"trifecta": {"exfil": ["markdown rendering at web/x.tsx:3", "send_email"]}}
        legs = a["trifecta"]["exfil"]
        self.assertEqual([x for x in legs if surface.CLIENT_SIDE_EXFIL.match(x)], ["markdown rendering at web/x.tsx:3"])

    def test_unrestricted_egress_with_a_cloud_identity_is_a_cloud_account_path(self):
        s = surface.posture(str(self.repo), None, workload(egress="none",
                                                            cloud_identity="aws: arn:aws:iam::123456789012:role/hd"))
        c = self.chain(s)
        self.assertTrue(c["cloud_account_path"])
        self.assertIn("Cloud-account path", c["container"])
        self.assertFalse(agent(s, "agent")["egress_constrained"])
        s2 = surface.posture(str(self.repo), None, workload(egress="none"))  # no identity: no cloud path
        self.assertFalse(self.chain(s2)["cloud_account_path"])

    def test_egress_values(self):
        cls = surface.egress_class
        self.assertEqual(cls({"kind": "compose", "egress": "none"})[0], "constrained")
        self.assertEqual(cls({"kind": "compose", "egress": "default network"})[0], "unrestricted")
        self.assertEqual(cls({"kind": "Deployment", "egress": "none"})[0], "unrestricted")  # no NetworkPolicy
        self.assertEqual(cls({"kind": "Deployment", "egress": "ingress-only"})[0], "unrestricted")
        self.assertEqual(cls({"kind": "Deployment", "egress": "cluster-wide policy present"})[0], "unknown")
        self.assertEqual(cls({"egress": "none"})[0], "unknown")  # no kind: can't tell Compose from Kubernetes

    def test_priorities_do_not_change(self):
        rep = Path(tempfile.mkdtemp())
        quiet(scan.main, ["--repo", str(self.repo), "--out", str(rep / "s.jsonl")])
        out = {}
        for name, cs in (("none", None), ("constrained", workload()),
                         ("cloud", workload(egress="none", cloud_identity="aws: arn:aws:iam::1:role/x"))):
            (rep / f"{name}.json").write_text(json.dumps(surface.posture(str(self.repo), None, cs)))
            quiet(report.main, ["--scan", str(rep / "s.jsonl"), "--surface", str(rep / f"{name}.json"), "--repo",
                                str(self.repo), "--out", str(rep / "r.md"), "--plan", str(rep / f"{name}.plan")])
            plan = json.loads((rep / f"{name}.plan").read_text())
            out[name] = sorted((c["agent"], c["priority"]) for c in plan["chains"])
        self.assertEqual(out["none"], out["constrained"])
        self.assertEqual(out["none"], out["cloud"])


class IncidentHandoff(HelpDeskBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rep = Path(cls.tmp.name) / "reports"
        quiet(scan.main, ["--repo", str(cls.repo), "--mode", "incident", "--out", str(cls.rep / "s.jsonl")])
        surf = surface.posture(str(cls.repo), None, workload(egress="none",
                                                             cloud_identity="aws: arn:aws:iam::123456789012:role/hd"))
        (cls.rep / "surf.json").write_text(json.dumps(surf))
        cls.rc, cls.err = quiet(report.main, ["--scan", str(cls.rep / "s.jsonl"), "--surface",
                                              str(cls.rep / "surf.json"), "--repo", str(cls.repo), "--out",
                                              str(cls.rep / "r.md"), "--incident-handoff", str(cls.rep / "h.json")])
        cls.text = (cls.rep / "h.json").read_text()
        cls.h = json.loads(cls.text)

    def test_shape(self):
        h = self.h
        self.assertEqual(self.rc, 0)
        self.assertEqual(h["schema"], "security-skills/incident-handoff/v1")
        self.assertEqual(h["version"], scan.VERSION)
        for k in ("chains", "tools_to_disable", "credentials_to_rotate", "container_workloads",
                  "mcp_servers_to_disable", "log_sources"):
            self.assertIsInstance(h[k], list, k)
            self.assertEqual(h["counts"][k], len(h[k]))
        self.assertTrue(set(h["case_types"]) <= {"web-compromise", "credential-compromise", "data-exfil"})
        self.assertIn("web-compromise", h["case_types"])
        self.assertIn("--from-handoff", self.err)

    def test_chains_and_tools(self):
        self.assertTrue(self.h["chains"])
        self.assertTrue(all(c["priority"] in ("P0", "P1") for c in self.h["chains"]))
        c = next(c for c in self.h["chains"] if c["agent"] == "agent")
        self.assertTrue(c["cloud_account_path"])
        self.assertEqual(c["workload"], "Deployment/shop/helpdesk")
        tools = {t["tool"]: t for t in self.h["tools_to_disable"]}
        self.assertIn("run_diag", tools)
        self.assertIn("tool-command-exec", tools["run_diag"]["rules"])
        self.assertTrue(tools["run_diag"]["where"] and tools["run_diag"]["why"])

    def test_credentials_are_locations_never_values(self):
        creds = self.h["credentials_to_rotate"]
        located = [c for c in creds if c.get("file")]
        self.assertTrue(located and all(isinstance(c["line"], int) and c["kind"] for c in located))
        self.assertTrue(any(c.get("kind") == "cloud workload identity" for c in creds))
        for rel in ("agent/settings.py", "prompts/system.md", ".cursor/mcp.json"):
            for line in (self.repo / rel).read_text().splitlines():
                for tok in line.replace('"', " ").replace("'", " ").split():
                    if len(tok) >= 16 and any(ch.isdigit() for ch in tok):
                        self.assertNotIn(tok, self.text, f"{rel} value copied into the handoff")
        self.assertNotIn("snippet", self.text)
        self.assertNotIn('"message"', self.text)

    def test_mcp_workloads_and_logs(self):
        servers = {m["server"]: m for m in self.h["mcp_servers_to_disable"]}
        self.assertIn("github", servers)
        self.assertTrue(servers["github"]["config"].startswith(".cursor/mcp.json:"))
        self.assertEqual([w["workload"] for w in self.h["container_workloads"]], ["Deployment/shop/helpdesk"])
        self.assertIn("agent", self.h["container_workloads"][0]["agents"])
        self.assertIn("kubernetes", self.h["case_envs"])
        self.assertIn("aws", self.h["case_envs"])
        fors = {x["for"] for x in self.h["log_sources"]}
        self.assertTrue({"*", "kubernetes", "cloud", "mcp", "mcp-config"} <= fors)

    def test_mcp_findings_name_their_server(self):
        fs = lah_ci.load_jsonl(self.rep / "s.jsonl")
        self.assertTrue(all(f.get("server") for f in fs if f["file"] == ".cursor/mcp.json"))

    def test_a_tool_name_the_sanitizer_changes_still_finds_its_workload(self):
        name = "read doc?x=1"  # _ident turns the space, ? and = into _
        surf = {"agents": [{"agent": "srv", "tools": [{"tool": name, "where": "s.py:3"}],
                            "container": {"workload": "Deployment/shop/srv", "kind": "Deployment"}}], "chains": []}
        f = {"rule": "tool-command-exec", "severity": "critical", "tool": name, "file": "s.py", "line": 3,
             "fingerprint": "f" * 16, "cookbook": "tool-authz", "tag": "[lah]"}
        h = report.incident_handoff([f], [], [], surf, None)
        self.assertEqual([w["workload"] for w in h["container_workloads"]], ["Deployment/shop/srv"])
        self.assertEqual([t["tool"] for t in h["tools_to_disable"]], ["read_doc_x_1"])

    def test_without_surface(self):
        out = self.rep / "h2.json"
        quiet(report.main, ["--scan", str(self.rep / "s.jsonl"), "--repo", str(self.repo), "--out",
                            str(self.rep / "r2.md"), "--incident-handoff", str(out)])
        h = json.loads(out.read_text())
        self.assertTrue(h["credentials_to_rotate"])
        self.assertEqual(h["container_workloads"], [])


def cve_record(repo_name, **over):
    r = {"ecosystem": "PyPI", "name": "langchain", "version": "0.0.300", "manifest": f"{repo_name}/requirements.txt",
         "manifests": [f"{repo_name}/requirements.txt"], "scopes": {f"{repo_name}/requirements.txt": "prod"},
         "vuln_id": "GHSA-aaaa-bbbb-cccc", "cve": "CVE-2023-0001", "aliases": ["CVE-2023-0001", "PYSEC-2023-1"],
         "summary": "advisory text", "fixed": ["0.0.312"], "fix_version": "0.0.312", "malicious": False,
         "cvss": 9.8, "epss": 0.91, "epss_percentile": 0.99, "kev": True, "kev_due": "2026-12-30",
         "priority": "P0", "reasons": ["in CISA KEV"], "sla_days": 2}
    r.update(over)
    return r


class CveTriageJoin(unittest.TestCase):
    def setUp(self):
        self.repo = write({"requirements.txt": "openai==1.0.0\nlangchain==0.0.300\n", "app.py": FASTAPI},
                          name="botrepo")
        recs = [cve_record("botrepo"),
                cve_record("botrepo", name="openai", version="1.0.0", vuln_id="GHSA-dddd-eeee-ffff", cve=None,
                           aliases=[], kev=False, epss=0.02, priority="P2", fixed=["1.2.0"], fix_version="1.2.0"),
                cve_record("botrepo", vuln_id="GHSA-gggg-hhhh-iiii", cve="CVE-2023-0002", kev=False, priority="P0",
                           decision_tier="P1", aliases=[]),
                cve_record("otherrepo"),
                cve_record("botrepo", ecosystem="Debian", name="openssl", manifest="trivy:bot:1",
                           manifests=["trivy:bot:1"])]
        self.cve = self.repo.parent / "cve.jsonl"
        self.cve.write_text("".join(json.dumps(r) + "\n" for r in recs))

    def run_scan(self, *extra):
        out = self.repo.parent / "s.jsonl"
        with mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("network call")):
            rc, err = quiet(scan.main, ["--repo", str(self.repo), "--out", str(out), *extra])
        return rc, err, [f for f in lah_ci.load_jsonl(out) if f["rule"] == "vulnerable-dependency"]

    def test_findings_use_cve_triage_and_no_network(self):
        rc, err, fs = self.run_scan("--cve-triage", str(self.cve), "--deps")
        self.assertEqual(rc, 0)
        self.assertIn("OSV check (--deps) didn't run", err)
        self.assertIn("1 for other repos, 1 for images", err)
        by = {(f["package"], f["advisory"]): f for f in fs}
        kev = by[("langchain", "GHSA-aaaa-bbbb-cccc")]
        self.assertEqual((kev["severity"], kev["kev"], kev["line"], kev["tag"]), ("critical", True, 2, "[cve-triage]"))
        self.assertEqual(kev["fixed"], ["0.0.312"])
        self.assertEqual(kev["cve_triage"]["epss"], 0.91)
        self.assertNotIn("advisory text", kev["message"])  # no advisory prose
        # same fingerprint as the OSV path would give, so baselines and suppressions carry over
        self.assertEqual(kev["fingerprint"], scan.fingerprint("vulnerable-dependency", "requirements.txt",
                                                              "PyPI:langchain@0.0.300:CVE-2023-0001"))
        self.assertEqual(by[("openai", "GHSA-dddd-eeee-ffff")]["severity"], "medium")
        self.assertEqual(by[("langchain", "GHSA-gggg-hhhh-iiii")]["severity"], "high")  # the decision tier wins

    def test_report_priority_is_cve_triages(self):
        _, _, _ = self.run_scan("--cve-triage", str(self.cve))
        rep = self.repo.parent
        quiet(report.main, ["--scan", str(rep / "s.jsonl"), "--repo", str(self.repo), "--out", str(rep / "r.md"),
                            "--plan", str(rep / "p.json")])
        items = {i.get("fingerprint"): i for i in json.loads((rep / "p.json").read_text())["items"]
                 if i["rule"] == "vulnerable-dependency"}
        fs = {f["advisory"]: f for f in lah_ci.load_jsonl(rep / "s.jsonl") if f["rule"] == "vulnerable-dependency"}
        self.assertEqual(items[fs["GHSA-aaaa-bbbb-cccc"]["fingerprint"]]["priority"], "P0")
        self.assertEqual(items[fs["GHSA-gggg-hhhh-iiii"]["fingerprint"]]["priority"], "P1")
        self.assertEqual(items[fs["GHSA-dddd-eeee-ffff"]["fingerprint"]]["priority"], "P2")
        self.assertEqual({(i["change_class"], i["autonomy"]) for i in items.values()}, {("dependency", "human")})

    def test_bad_file(self):
        bad = self.repo.parent / "bad.jsonl"
        bad.write_text("not json\n")
        with self.assertRaises(SystemExit):
            deps.from_cve_triage(self.repo, bad)


class AgentPackages(HelpDeskBase):
    def test_public_agents_list_their_pinned_packages(self):
        s = surface.posture(str(self.repo))
        a = next(x for x in s["agent_packages"] if x["agent"] == "agent")
        names = {p["name"]: p for p in a["packages"]}
        self.assertIn("openai", names)
        self.assertEqual(names["openai"]["manifest"], "requirements.txt")
        self.assertTrue(names["openai"]["where"].startswith("agent/"))
        listed = {x["agent"] for x in s["agent_packages"]}
        for ag in s["agents"]:
            if ag["agent"] in listed:
                self.assertTrue(ag["effective_exposure"] == "public_unauth" or ag["trifecta_complete"])
        svc = next(v for v in s["cve_profile_services"] if v["path"] == "hd")
        self.assertEqual((svc["exposure"], svc["ai_agent_runtime"]), ("internet-facing", True))
        self.assertIn("openai", s["inventory"]["frameworks"])

    def test_md_has_the_profile_snippet(self):
        md = surface.to_md(surface.posture(str(self.repo)))
        self.assertIn("[[service]]", md)
        self.assertIn('path = "hd"', md)


if __name__ == "__main__":
    unittest.main()
