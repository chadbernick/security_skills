"""report.py and surface.py: the deterministic P0-P3 matrix, exposure classes, triage evidence rules, the
scorecard, hop chains, SARIF and the fleet board. Inputs are written to temporary directories at run time."""
import csv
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
import report as RP  # noqa: E402
import scan  # noqa: E402
import surface as SF  # noqa: E402

REPORT = SKILL / "scripts" / "report.py"
PW = "hun" + "ter-" + "22-xyz"


def write(files):
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def scan_to(d):
    out = Path(tempfile.mkdtemp()) / "s.jsonl"
    fs = scan.check(scan.collect(str(d)))
    out.write_text("".join(json.dumps(f) + "\n" for f in fs))
    return out, fs


def jsonl(path, recs):
    Path(path).write_text("".join(json.dumps(r) + "\n" for r in recs))
    return path


def report(*args):
    return subprocess.run([sys.executable, str(REPORT), *map(str, args)], capture_output=True, text=True,
                          env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})


def F(rule, severity="high", bucket="key-exchange", **kw):
    return {"rule": rule, "severity": severity, "bucket": bucket, "file": kw.pop("file", "x.conf"), "line": 1,
            "fingerprint": kw.pop("fingerprint", rule), **kw}


class PriorityMatrix(unittest.TestCase):
    def test_key_exchange(self):
        f = F("tls-groups-pinned")
        self.assertEqual(SF.priority(f, "internet_long_lived"), "P0")
        self.assertEqual(SF.priority(f, "internal_network"), "P1")
        self.assertEqual(SF.priority(f, "dev_only"), "P3")
        self.assertEqual(SF.priority(F("base-image-classical", "medium"), "internet_long_lived"), "P1")
        self.assertIsNone(SF.priority(f, "loopback_only"))

    def test_keys_signatures_gate_and_cnsa(self):
        self.assertEqual(SF.priority(F("private-key-committed", "critical", "signing-root"), "internet_long_lived"), "P0")
        self.assertEqual(SF.priority(F("jwt-alg-pinned", "medium", "auth-cert"), "internet_ephemeral"), "P2")
        self.assertEqual(SF.priority(F("prompt-injection-text", "medium", "symmetric"), "internet_long_lived"), "P1")
        self.assertEqual(SF.priority(F("x", "medium", "symmetric"), "internet_long_lived"), "P3")
        self.assertEqual(SF.priority(F("x", "medium", "symmetric"), "internet_long_lived", cnsa=True), "P2")


class Exposure(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(SF.exposure(F("cleartext-db-connection", endpoint="10.2.3.4:5432"))[0], "internal_network")
        self.assertEqual(SF.exposure(F("cleartext-db-connection", endpoint="db.internal:5432"))[0], "internal_network")
        self.assertEqual(SF.exposure(F("cleartext-db-connection", endpoint="db.example.com:5432"))[:3:2],
                         ("internet_long_lived", True))
        self.assertEqual(SF.exposure(F("tls-groups-pinned", exposure_hint="dev_only"))[0], "dev_only")
        self.assertEqual(SF.exposure(F("sealed-secret-rsa"))[:3:2], ("internet_long_lived", False))
        self.assertEqual(SF.exposure(F("jwt-alg-pinned"))[0], "internet_ephemeral")

    def test_internal_load_balancer(self):
        d = write({"lb.tf": 'resource "aws_lb" "i" {\n  internal = true\n}\nresource "aws_lb_listener" "l" {\n'
                            '  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'})
        doc = SF.posture(str(d))
        self.assertEqual(doc["findings"][0]["exposure"], "internal_network")


class Triage(unittest.TestCase):
    def setUp(self):
        self.repo = write({"nginx/site.conf": "server {\n  ssl_ecdh_curve X25519;\n}\n",
                           "nginx/README.txt": "this server only listens on the VPN\n"})
        self.scan, self.fs = scan_to(self.repo)
        self.fp = self.fs[0]["fingerprint"]
        self.tmp = Path(tempfile.mkdtemp())

    def plan(self, triage, probes=()):
        t = jsonl(self.tmp / "t.jsonl", triage)
        p = jsonl(self.tmp / "p.jsonl", list(probes))
        r = report("--scan", self.scan, "--repo", self.repo, "--triage", t, "--probe", p, "--plan", self.tmp / "plan.json",
                   "--out", self.tmp / "r.md")
        return json.loads((self.tmp / "plan.json").read_text()), r.stderr, (self.tmp / "r.md").read_text()

    def test_downgrade_needs_evidence(self):
        plan, err, _ = self.plan([{"fingerprint": self.fp, "verdict": "confirmed", "exposure": "internal_network"}])
        self.assertIn("needs evidence", err)
        self.assertEqual(plan["items"][0]["priority"], "P0")
        plan, err, _ = self.plan([{"fingerprint": self.fp, "verdict": "confirmed", "exposure": "internal_network",
                                   "evidence": "nginx/README.txt:1"}])
        self.assertNotIn("rejected", err)
        self.assertEqual(plan["items"][0]["priority"], "P1")

    def test_evidence_must_be_inside_the_repo(self):
        for ev in ("../../etc/passwd:1", "/etc/hosts:1", "nginx/site.conf:99"):
            plan, err, _ = self.plan([{"fingerprint": self.fp, "verdict": "false_positive", "evidence": ev}])
            self.assertIn("rejected", err, ev)
            self.assertEqual(len(plan["items"]), 1, ev)

    def test_vendor_needs_probe_refusal(self):
        rec = {"fingerprint": self.fp, "verdict": "confirmed", "owner": "vendor", "probe": "cdn.example.com"}
        plan, err, _ = self.plan([rec])
        self.assertIn("owner vendor needs a probe.jsonl record", err)
        self.assertEqual(plan["items"][0]["owner"], "you")
        probe = {"kind": "wire", "host": "cdn.example.com", "port": 443, "protocol": "tls", "status": "classical",
                 "refusal_proof": True, "owner": "vendor", "problem": "X25519", "probed": True}
        plan, err, md = self.plan([rec], [probe])
        it = plan["items"][0]
        self.assertEqual((it["owner"], it["draft"], it["change_class"]), ("vendor", "none", "remote"))
        self.assertNotIn("fix", it)
        self.assertIn("🟡", md)

    def test_vendor_without_proof_in_probe_is_rejected(self):
        probe = {"kind": "wire", "host": "cdn.example.com", "status": "classical", "refusal_proof": False}
        _, err, _ = self.plan([{"fingerprint": self.fp, "owner": "vendor", "probe": "cdn.example.com"}], [probe])
        self.assertIn("owner vendor needs", err)

    def test_unknown_fingerprint_and_bad_verdict(self):
        _, err, _ = self.plan([{"fingerprint": "nope", "verdict": "confirmed"},
                               {"fingerprint": self.fp, "verdict": "fine"}])
        self.assertIn("not in the scan", err)
        self.assertIn("verdict must be one of", err)


class Scorecard(unittest.TestCase):
    def test_labels_and_order(self):
        fs = [{"technology": "nginx", "bucket": "key-exchange", "priority": "P0", "message": "pin", "owner": "you",
               "rule": "tls-groups-pinned"},
              {"technology": "aws", "bucket": "key-exchange", "priority": "P0", "message": "cf", "owner": "vendor",
               "rule": "lb-policy-classical"}]
        pi = RP.probe_items([
            {"kind": "wire", "host": "a.example", "port": 443, "protocol": "tls", "status": "pq", "probed": True},
            {"kind": "wire", "host": "b.example", "port": 5432, "protocol": "starttls-postgres", "status": "unknown",
             "blocked_by": "timeout", "probed": True},
            {"kind": "local", "item": "node", "status": "pq"}])
        rows = {r["technology"]: r for r in RP.scorecard(fs, pi)}
        self.assertEqual(rows["nginx"]["status"], "🔴")
        self.assertEqual(rows["aws"]["status"], "🟡")
        self.assertEqual(rows["openssl"]["status"], "🟢")
        self.assertEqual(rows["postgresql"]["status"], "🔴")  # unknown is never good news
        self.assertEqual(rows["nodejs"]["pq"], 1)
        order = [r["status"] for r in RP.scorecard(fs, pi)]
        self.assertEqual(order, sorted(order, key=lambda s: {"🔴": 0, "🟡": 1, "🟢": 2}[s]))

    def test_repo_finding_is_never_green(self):
        d = write({"nginx.conf": "ssl_ecdh_curve X25519;\n"})
        s, _ = scan_to(d)
        out = Path(tempfile.mkdtemp()) / "r.md"
        report("--scan", s, "--repo", d, "--out", out)
        text = out.read_text()
        self.assertIn("🔴 nginx", text)
        self.assertIn("not verified", text)


class Chains(unittest.TestCase):
    REPO = {"infra/lb.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
            "proxy/nginx.conf": "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n",
            "app/Dockerfile": "FROM node:20-slim\n",
            "app/db.js": 'const url = "postgres://db.example.com:5432/app?sslmode=prefer";\n'}

    def test_open_while_any_hop_is_classical(self):
        doc = SF.posture(str(write(self.REPO)))
        c = next(c for c in doc["chains"] if c["kind"] == "request")
        hops = {h["hop"]: h for h in c["hops"]}
        self.assertIn("viewer -> edge (load balancer / CDN)", hops)
        self.assertIn("edge -> origin proxy", hops)
        self.assertEqual(hops["app -> database"]["status"], "classical")
        self.assertEqual(c["open_steps"], 4)
        self.assertEqual(c["breaks_with"], [])
        self.assertEqual(c["priority"], "P0")

    def test_closing_hops_shrinks_then_closes_the_chain(self):
        fixed = dict(self.REPO, **{"infra/lb.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = '
                                                  '"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n',
                                   "proxy/nginx.conf": "server {\n  listen 443 ssl;\n}\n",
                                   "app/Dockerfile": "FROM node:24-slim\n"})
        c = next(c for c in SF.posture(str(write(fixed)))["chains"] if c["kind"] == "request")
        self.assertEqual(c["open_steps"], 1)
        self.assertEqual(c["breaks_with"], c["steps"])
        fixed["app/db.js"] = 'const url = "postgres://db.example.com:5432/app?sslmode=verify-full";\n'
        self.assertEqual([c for c in SF.posture(str(write(fixed)))["chains"] if c["kind"] == "request"], [])

    def test_probe_marks_the_far_side(self):
        probes = [{"kind": "wire", "host": "db.example.com", "port": 5432, "protocol": "starttls-postgres",
                   "status": "classical", "refusal_proof": True}]
        c = next(c for c in SF.posture(str(write(self.REPO)), probes=probes)["chains"] if c["kind"] == "request")
        far = next(h for h in c["hops"] if h["hop"] == "app -> database")["far_side"]
        self.assertEqual((far["status"], far["owner"]), ("classical", "vendor"))

    def test_stored_ciphertext_is_its_own_chain(self):
        doc = SF.posture(str(write({"k8s/s.yaml": "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\n"})))
        self.assertEqual([(c["kind"], c["priority"], len(c["breaks_with"])) for c in doc["chains"]],
                         [("stored", "P0", 1)])

    def test_loopback_is_not_a_chain(self):
        doc = SF.posture(str(write({"app.py": 'U = "http://127.0.0.1:11434"\n'})))
        self.assertEqual(doc["chains"], [])
        self.assertTrue(doc["not_in_use"])


class Outputs(unittest.TestCase):
    def test_sarif_and_no_secret(self):
        d = write({".env": f"DATABASE_URL=postgres://app:{PW}@db.example.com/app?sslmode=disable\n",
                   "nginx.conf": "ssl_ecdh_curve X25519;\n"})
        s, _ = scan_to(d)
        o = Path(tempfile.mkdtemp())
        r = report("--scan", s, "--repo", d, "--out", o / "r.md", "--sarif", o / "r.sarif", "--plan", o / "p.json",
                   "--incident-handoff", o / "h.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in ("r.md", "r.sarif", "p.json", "h.json"):
            self.assertNotIn(PW, (o / n).read_text(), n)
        doc = json.loads((o / "r.sarif").read_text())
        self.assertEqual(doc["version"], "2.1.0")
        props = [x["properties"] for x in doc["runs"][0]["results"]]
        self.assertTrue(all(p.get("priority") in ("P0", "P1", "P2", "P3") for p in props))

    def test_fail_on(self):
        d = write({"nginx.conf": "ssl_ecdh_curve X25519;\n"})
        s, _ = scan_to(d)
        self.assertEqual(report("--scan", s, "--repo", d, "--out", "/dev/null", "--fail-on", "P0").returncode, 2)
        d = write({"examples/nginx.conf": "ssl_ecdh_curve X25519;\n"})
        s, _ = scan_to(d)
        self.assertEqual(report("--scan", s, "--repo", d, "--out", "/dev/null", "--fail-on", "P1").returncode, 0)


class Fleet(unittest.TestCase):
    def test_board_order_and_csv_escaping(self):
        d = Path(tempfile.mkdtemp())
        red = write({"nginx.conf": "ssl_ecdh_curve X25519;\n"})
        green = write({"docs/x.md": "nothing\n"})
        jsonl(d / "=HYPERLINK(1).scan.jsonl", scan.check(scan.collect(str(red))))
        jsonl(d / "quiet.scan.jsonl", scan.check(scan.collect(str(green))))
        (d / "=HYPERLINK(1).surface.json").write_text(json.dumps(SF.posture(str(red))))
        r = report("--fleet", d, "--format", "csv")
        rows = list(csv.DictReader(io.StringIO(r.stdout)))
        self.assertEqual(rows[0]["repo"], "'=HYPERLINK(1)")
        self.assertEqual((rows[0]["status"], rows[1]["status"]), ("RED", "GREEN"))
        self.assertEqual(rows[0]["hndl_chains"], "1")
        self.assertEqual(rows[1]["hndl_chains"], "")
        j = json.loads(report("--fleet", d, "--format", "json").stdout)
        self.assertEqual(j["repos"][0]["classical_pins"], 1)
        self.assertEqual(report("--fleet", d, "--fail-on", "P0").returncode, 2)


class Tools(unittest.TestCase):
    def fake(self, name, out):
        d = Path(tempfile.mkdtemp())
        marker = d / "ran"
        p = d / name
        p.write_text(f"#!/bin/sh\ntouch '{marker}'\necho '{out}'\n")
        p.chmod(0o755)
        return p, marker

    def test_unmanaged_binary_is_located_not_run(self):
        import tools as T
        p, marker = self.fake("sops", "sops 3.12.0")
        v = T.vet("sops", {}, which=lambda n: str(p))
        self.assertFalse(v["ok"])
        self.assertEqual(v["channel"], "unmanaged")
        self.assertFalse(marker.exists())

    def test_known_bad_trivy_is_a_stop(self):
        import tools as T
        p, marker = self.fake("trivy", "Version: 0.69.4")
        state = {"trusted": {os.path.realpath(p): {"sha256": T.sha256(p)}}}
        v = T.vet("trivy", state, which=lambda n: str(p))
        self.assertTrue(marker.exists())
        self.assertTrue(v.get("compromised"))
        self.assertIn("KNOWN COMPROMISED", v["problems"][0])

    def test_pq_ready_facts(self):
        import tools as T
        self.assertEqual(T.pq_ready("ssh", "9.6", "")[0], False)
        self.assertEqual(T.pq_ready("ssh", "10.0", "")[0], True)
        self.assertEqual(T.pq_ready("openssl", "LibreSSL 3.3.6", "LibreSSL 3.3.6")[0], False)
        self.assertEqual(T.pq_ready("openssl", "3.5.1", "OpenSSL 3.5.1")[0], True)
        self.assertEqual(T.pq_ready("sops", "3.11.0", "")[0], False)
        self.assertEqual(T.pq_ready("docker", "29.10.1", "")[0], False)
        self.assertEqual(T.pq_ready("curl", "8.7.1", "curl 8.7.1 (x86_64) libcurl/8.7.1 (SecureTransport) "
                                                     "LibreSSL/3.3.6")[0], False)


if __name__ == "__main__":
    unittest.main()
