"""The cross-skill joins: --container-surface, --web-surface, --llm-surface (surface.py / report.py), --cve-triage
(scan.py) and the workloads they put in --incident-handoff. Every test runs with network calls patched to fail:
the joins read local files only."""
import json
import socket
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import report as RP  # noqa: E402
import scan  # noqa: E402
import surface as SF  # noqa: E402


def write(files, name="app"):
    d = Path(tempfile.mkdtemp()) / name
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


class NoNetwork(unittest.TestCase):
    def setUp(self):
        boom = AssertionError("a join made a network call")
        for target in (mock.patch.object(urllib.request, "urlopen", side_effect=boom),
                       mock.patch.object(socket, "create_connection", side_effect=boom),
                       mock.patch.object(socket, "getaddrinfo", side_effect=boom)):
            target.start()

    def tearDown(self):
        mock.patch.stopall()


REPO = {"proxy/nginx.conf": "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n",
        "proxy/Dockerfile": "FROM nginx:1.27\n",
        "worker/Dockerfile": "FROM node:20-slim\n",
        "compose.yaml": "services:\n  proxy:\n    build: proxy\n  worker:\n    build: worker\n    network_mode: none\n",
        "k8s/s.yaml": "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\n",
        "api/auth.py": "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n",
        "api/routes.py": "@app.get('/public')\ndef p(): pass\n",
        "ai/client.py": 'BASE = "http://ollama:11434"\n',
        "ai/agent.py": "from openai import OpenAI\n"}


def by_where(doc):
    return {x["where"]: x for x in doc["findings"]}


class Container(NoNetwork):
    def cs(self, proxy_exposure="internal_cluster", repo="app"):
        return {"repo": f"/somewhere/{repo}", "workloads": [
            {"workload": "compose:proxy", "kind": "compose", "file": "compose.yaml", "line": 2, "context": "proxy",
             "dockerfile": "proxy/Dockerfile", "exposure": proxy_exposure, "exposure_why": "no published port",
             "egress": "default network", "blast_radius": "container"},
            {"workload": "compose:worker", "kind": "compose", "file": "compose.yaml", "line": 4, "context": "worker",
             "dockerfile": "worker/Dockerfile", "exposure": "internal_cluster", "egress": "none",
             "blast_radius": "container"}]}

    def test_server_side_takes_the_workload_exposure(self):
        d = write(REPO)
        doc = SF.posture(str(d), container_surface=self.cs())
        f = by_where(doc)["proxy/nginx.conf:3"]
        self.assertEqual((f["exposure"], f["priority"], f["workload"]), ("internal_network", "P1", "compose:proxy"))
        self.assertFalse(f["exposure_assumed"])
        self.assertIn("container-hardening", f["exposure_why"])
        doc = SF.posture(str(d), container_surface=self.cs("dev_only"))
        self.assertEqual(by_where(doc)["proxy/nginx.conf:3"]["priority"], "P3")
        doc = SF.posture(str(d), container_surface=self.cs("internet_exposed"))
        self.assertEqual(by_where(doc)["proxy/nginx.conf:3"]["priority"], "P0")

    def test_no_network_client_and_stored_ciphertext(self):
        doc = SF.posture(str(write(REPO)), container_surface=self.cs())
        w = by_where(doc)["worker/Dockerfile:1"]
        self.assertEqual(w["exposure"], "internal_network")
        self.assertIn("network_mode none", w["exposure_why"])
        self.assertEqual(by_where(doc)["k8s/s.yaml:2"]["exposure"], "internet_long_lived")
        self.assertIn("compose:proxy", {x["workload"] for x in doc["workloads"]})

    def test_compose_service_host_is_internal(self):
        d = write(dict(REPO, **{"app/db.py": 'DSN = "postgresql://db:5432/x?sslmode=disable"\n'}))
        cs = self.cs()
        cs["workloads"].append({"workload": "compose:db", "kind": "compose", "file": "compose.yaml", "line": 6,
                                "exposure": "internal_cluster", "egress": "default network"})
        f = by_where(SF.posture(str(d), container_surface=cs))["app/db.py:1"]
        self.assertEqual(f["exposure"], "internal_network")

    def test_other_repo_is_ignored(self):
        warn = []
        p = Path(tempfile.mkdtemp()) / "cs.json"
        p.write_text(json.dumps(self.cs(repo="elsewhere")))
        self.assertIsNone(SF.load_join(str(p), "container-hardening", "app", warn))
        self.assertIn("ignored", warn[0])

    def test_workloads_reach_the_incident_handoff(self):
        d = write(REPO)
        fs = scan.check(scan.collect(str(d)))
        surf = SF.posture(str(d), [dict(f) for f in fs], container_surface=self.cs("internet_exposed"))
        for f in fs:
            f["exposure"] = SF.exposure(f)[0]
        RP.compute(fs, surf)
        h = RP.incident_handoff(fs, surf, [], d)
        self.assertEqual([w["workload"] for w in h["container_workloads"]], ["compose:proxy"])


class Web(NoNetwork):
    def ws(self, auth):
        return {"repo": "app", "stack": {"services": [{"dir": "api"}]},
                "routes": [{"method": "GET", "path": "/public", "where": "api/routes.py:1", "auth": auth}]}

    def test_public_route_confirms_ephemeral(self):
        f = by_where(SF.posture(str(write(REPO)), web_surface=self.ws("none-visible")))["api/auth.py:2"]
        self.assertEqual((f["exposure"], f["exposure_assumed"]), ("internet_ephemeral", False))
        self.assertIn("GET /public", f["exposure_why"])
        f = by_where(SF.posture(str(write(REPO)), web_surface=self.ws("hint")))["api/auth.py:2"]
        self.assertTrue(f["exposure_assumed"])

    def test_web_services_group_the_chains(self):
        d = write({"api/Dockerfile": "FROM node:20\n", "billing/go.mod": "module b\n\ngo 1.22\n"})
        names = {c["name"] for c in SF.posture(str(d), web_surface={"repo": "app", "stack": {
            "services": [{"dir": "billing"}]}, "routes": []})["chains"]}
        self.assertIn("service billing", names)


class LLM(NoNetwork):
    def ls(self, exposure="public_unauth", private=("crm_lookup",)):
        return {"repo": "app", "agents": [{"agent": "ai/agent.py", "where": "ai/agent.py:1",
                                           "effective_exposure": exposure,
                                           "trifecta": {"private_data": list(private)}}]}

    def test_private_data_agent_raises_the_model_hop(self):
        base = by_where(SF.posture(str(write(REPO))))["ai/client.py:1"]
        f = by_where(SF.posture(str(write(REPO)), llm_surface=self.ls()))["ai/client.py:1"]
        self.assertEqual(base["severity"], "low")
        self.assertEqual(f["severity"], "high")
        self.assertIn("crm_lookup", f["join_note"])

    def test_dev_only_agent(self):
        f = by_where(SF.posture(str(write(REPO)), llm_surface=self.ls("dev_only")))["ai/client.py:1"]
        self.assertEqual(f["exposure"], "dev_only")


class CveTriage(NoNetwork):
    def test_lockfile_versions_and_images(self):
        d = write({"svc/poetry.lock": '[[package]]\nname = "grpcio"\nversion = "1.70.0"\n',
                   "svc/requirements.txt": "psycopg2-binary==2.9.9\n"})
        recs = [{"ecosystem": "PyPI", "name": "grpcio", "version": "1.70.0", "manifest": "app/svc/poetry.lock"},
                {"ecosystem": "PyPI", "name": "psycopg2-binary", "version": "2.9.9",
                 "manifest": "app/svc/requirements.txt"},
                {"ecosystem": "PyPI", "name": "grpcio", "version": "1.90.0", "manifest": "app/svc/poetry.lock"},
                {"ecosystem": "PyPI", "name": "grpcio", "version": "1.70.0", "manifest": "other/x/poetry.lock"},
                {"ecosystem": "PyPI", "name": "grpcio", "version": "1.70.0", "manifest": "app/../../etc/x.lock"},
                {"ecosystem": "Debian", "name": "libssl3", "version": "3.0.15-1", "vuln_id": "CVE-1",
                 "manifests": ["trivy:registry.example/app:1"]}]
        p = Path(tempfile.mkdtemp()) / "inv.jsonl"
        p.write_text("".join(json.dumps(r) + "\n" for r in recs))
        notes = []
        fs, _, _ = scan.scan([str(d)], None, str(p), notes)
        got = sorted((f["file"], f["tag"], f["technology"]) for f in fs)
        self.assertEqual(got, [("svc/poetry.lock", "[cve-triage]", "grpc"),
                               ("svc/requirements.txt", "[pqm]", "postgresql")])
        lock = next(f for f in fs if f["tag"] == "[cve-triage]")
        self.assertEqual((lock["line"], lock["change_class"], lock["autonomy"]), (2, "dependency", "human"))
        self.assertTrue(any("registry.example/app:1 ships libssl3 3.0.15" in n for n in notes))
        self.assertTrue(any("other repos ignored" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
