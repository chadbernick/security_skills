"""0.5.1: filtered scans don't change the surface map, IMDS egress through ports-only rules and wider CIDRs,
group RBAC bindings, serial RBAC chains, mkpatch edge cases, monorepo web links, and the small nits."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE.parent / "bench"))
import ch_rules as R  # noqa: E402
import ch_tools  # noqa: E402
import ch_yaml as Y  # noqa: E402
import mkpatch  # noqa: E402
import report  # noqa: E402
import scan  # noqa: E402
import shopstack_fixture  # noqa: E402
import surface  # noqa: E402

D = "sha256:" + "ab" * 32


def write(files):
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def netpol(egress: str):
    doc = Y.load("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p}\nspec:\n"
                 "  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n" + egress)
    return R.metadata_open(R.k8s_objects("np.yaml", [doc])[0])


class FilteredScan(unittest.TestCase):
    def test_incident_scan_gives_the_same_map(self):
        repo = shopstack_fixture.write(Path(tempfile.mkdtemp()))
        full = scan.check(scan.collect(str(repo)))
        trimmed = [f for f in full if f["severity"] in ("high", "critical")]
        a, b = surface.posture(str(repo), full), surface.posture(str(repo), trimmed)
        self.assertEqual(a["workloads"], b["workloads"])
        self.assertEqual(a["chains"], b["chains"])
        self.assertEqual(b["scan_mismatch"], 0)
        self.assertEqual(surface.posture(str(repo), [{"tag": "[ch]", "fingerprint": "gone"}])["scan_mismatch"], 1)


class Imds(unittest.TestCase):
    def test_ports_only_rule_reaches_port_80(self):
        self.assertIsNotNone(netpol("  - ports: [{port: 80}, {port: 443}]\n"))
        self.assertIsNotNone(netpol("  - ports: [{port: 1, endPort: 1024}]\n"))
        self.assertIsNotNone(netpol("  - ports: [{port: http}]\n"))
        self.assertIsNone(netpol("  - ports: [{port: 443}, {port: 53, protocol: UDP}]\n"))

    def test_any_cidr_containing_metadata(self):
        self.assertIsNotNone(netpol("  - to: [{ipBlock: {cidr: 169.254.0.0/16}}]\n"))
        self.assertIsNotNone(netpol("  - to: [{ipBlock: {cidr: 128.0.0.0/1}}]\n"))
        self.assertIsNotNone(netpol("  - to: [{ipBlock: {cidr: '::/0'}}]\n"))
        self.assertIsNone(netpol("  - to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.0.0/16]}}]\n"))
        self.assertIsNone(netpol("  - to: [{ipBlock: {cidr: 10.0.0.0/8}}]\n"))
        self.assertIsNone(netpol("  - to: [{ipBlock: {cidr: 0.0.0.0/0}}]\n    ports: [{port: 443}]\n"))


POD = ("apiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: app, labels: {app: web}}\nspec:\n"
       "  containers:\n  - name: web\n    image: web:1@" + D + "\n---\n"
       "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: app}\n"
       "spec: {type: LoadBalancer, selector: {app: web}}\n")


class GroupBindings(unittest.TestCase):
    def radius(self, binding):
        repo = write({"k8s/pod.yaml": POD, "k8s/rbac.yaml": binding})
        s = surface.posture(str(repo))
        return next(r for r in s["workloads"] if r["workload"] == "Pod/app/web"), s

    def test_broad_and_namespace_groups(self):
        for group, ns_line in (("system:serviceaccounts", ""), ("system:authenticated", ""),
                               ("system:serviceaccounts:app", "")):
            row, s = self.radius("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
                                 "metadata: {name: all}\nroleRef: {kind: ClusterRole, name: cluster-admin}\n"
                                 f"subjects:\n- {{kind: Group, name: '{group}'}}\n")
            self.assertEqual(row["blast_radius"], "cluster", group)
            self.assertIn(f"via group {group}", row["rbac"])
        row, _ = self.radius("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
                             "metadata: {name: other}\nroleRef: {kind: ClusterRole, name: cluster-admin}\n"
                             "subjects:\n- {kind: Group, name: 'system:serviceaccounts:other'}\n")
        self.assertNotEqual(row["blast_radius"], "cluster")


class SerialChain(unittest.TestCase):
    def test_closing_the_rbac_step_breaks_a_token_chain(self):
        repo = shopstack_fixture.write(Path(tempfile.mkdtemp()))
        fs = scan.check(scan.collect(str(repo)))
        surf = surface.posture(str(repo), fs)
        ch = next(c for c in surf["chains"] if c["workload"] == "CronJob/shop/worker")
        self.assertEqual(ch["requires"], "all")
        rbac_step = ch["steps"][1]
        self.assertTrue(rbac_step["fingerprint"])
        role = next(f for f in fs if f["fingerprint"] == rbac_step["fingerprint"])
        self.assertTrue(role["rule"].startswith("rbac-"))
        recs = [{"fingerprint": x, "verdict": "mitigated", "exposure": "internet_exposed",
                 "evidence": "k8s/shop/worker.yaml:8"} for x in rbac_step["fingerprints"]]
        report.apply_triage(fs, recs, repo)
        items, broken, _ = report.chain_items(surf, fs, [], repo)
        self.assertNotIn("CronJob/shop/worker", [i["workload"] for i in items])
        self.assertIn("CronJob/shop/worker", [b["workload"] for b in broken])
        md = report.build(fs, [], surf, items, broken, [], [])
        self.assertIn("| broken | rbac-secrets-read closed |", md)
        # a host chain with parallel primitives stays open while any one remains
        repo2 = write({"compose.yaml": "services:\n  ci:\n    image: runner:1@" + D + "\n    privileged: true\n"
                                       "    ports: [\"8080:8080\"]\n    volumes:\n"
                                       "      - /var/run/docker.sock:/var/run/docker.sock\n"})
        fs2 = scan.check(scan.collect(str(repo2)))
        s2 = surface.posture(str(repo2), fs2)
        host = s2["chains"][0]
        self.assertEqual((host["requires"], len(host["steps"])), ("any", 2))
        report.apply_triage(fs2, [{"fingerprint": host["steps"][0]["fingerprint"], "verdict": "mitigated",
                                   "exposure": "internet_exposed", "evidence": "compose.yaml:4"}], repo2)
        self.assertEqual([i["workload"] for i in report.chain_items(s2, fs2, [], repo2)[0]], ["compose:ci"])


class MkPatchEdges(unittest.TestCase):
    def test_flow_container_and_zero_ip_port(self):
        repo = write({
            "k8s/p.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n"
                          "  - {name: api, image: app:1.0}\n",
            "compose.yaml": "services:\n  cache:\n    image: redis:7@" + D + "\n    ports: [\"0.0.0.0:6379:6379\"]\n"})
        fs = scan.check(scan.collect(str(repo)))
        with contextlib.redirect_stderr(io.StringIO()):
            edits, notes = mkpatch.suggest(str(repo), fs)
        by = {e["file"]: e for e in edits}
        self.assertIn('"127.0.0.1:6379:6379"', by["compose.yaml"]["new"])
        k = by.get("k8s/p.yaml")
        self.assertTrue(k is None or "securityContext" not in k["new"])
        self.assertTrue(any("flow style" in n for n in notes))
        if k:
            Y.load_all(k["new"])  # still valid YAML


class WebLinks(unittest.TestCase):
    def test_deepest_context_wins(self):
        surf = {"workloads": [
            {"workload": "compose:root", "context": ".", "blast_radius": "container", "exposure": "internal_cluster"},
            {"workload": "compose:api", "context": "services/api", "blast_radius": "host",
             "exposure": "internet_exposed"}]}
        web = [{"rule": "command-injection", "severity": "critical", "file": "services/api/x.js", "line": 3},
               {"rule": "ssrf-fetch", "severity": "high", "file": "tools/y.py", "line": 1}]
        got = [(k["web_where"], k["workload"]) for k in report.web_links(surf, web)]
        self.assertEqual(got, [("services/api/x.js:3", "compose:api"), ("tools/y.py:1", "compose:root")])


class Nits(unittest.TestCase):
    def test_image_standalone_and_checkov_paths(self):
        saved = dict(ch_tools._RUNNABLE)
        ch_tools._RUNNABLE["grype"] = None
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(scan.main(["--image", "app:1.0"]), 0)
            self.assertIn("grype: not run", err.getvalue())
        finally:
            ch_tools._RUNNABLE.clear()
            ch_tools._RUNNABLE.update(saved)
        d = Path(tempfile.mkdtemp())
        exe = d / "checkov"
        exe.write_text("#!/bin/sh\ncat <<'EOF'\n" + json.dumps({"results": {"failed_checks": [
            {"check_id": "CKV_K8S_16", "file_path": "./k8s/d.yaml", "file_line_range": [1, 2]}]}}) + "\nEOF\n")
        exe.chmod(0o755)
        ch_tools._RUNNABLE["checkov"] = {"path": str(exe), "version": "1"}
        try:
            self.assertEqual(ch_tools.run_checkov(d)[0]["file"], "k8s/d.yaml")
        finally:
            ch_tools._RUNNABLE.clear()
            ch_tools._RUNNABLE.update(saved)

    def test_fleet_counts_env_file(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.scan.jsonl").write_text(json.dumps({"rule": "env-file-committed", "severity": "high", "file": "c",
                                                    "line": 1, "fingerprint": "f"}) + "\n")
        _, rows = report.fleet(d)
        self.assertEqual(rows[0]["secrets"], 1)


if __name__ == "__main__":
    unittest.main()
