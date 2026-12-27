"""P0: secrets never leak, the taxonomy and the cited facts hold, signals.tsv is valid, the lanes are right, CI
behaviour is stable. Self-contained: inputs are written to a temporary directory at run time; fake secrets and keys
are assembled from pieces so no stored file looks like a credential."""
import base64
import datetime as dt
import hashlib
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
import pq_rules as R  # noqa: E402
import pq_signals  # noqa: E402
import scan  # noqa: E402

SCAN = SKILL / "scripts" / "scan.py"
PW = "pa55" + "word-" + "xyzzy-42"
TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
QSECRET = "tok" + "en-" + "q9q9q9q9"
BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
END = "-----END " + "RSA PRIVATE KEY-----"


def key_body():
    raw = b"".join(hashlib.sha256(f"k{i}".encode()).digest() for i in range(12))
    b = base64.b64encode(raw).decode()
    return [b[i:i + 64] for i in range(0, len(b), 64)]


def write(files, root=None):
    d = Path(root or tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def run(files):
    return scan.check(scan.collect(str(write(files))))


def rules(files):
    return sorted(f["rule"] for f in run(files))


def cli(*args, env=None):
    return subprocess.run([sys.executable, str(SCAN), *args], capture_output=True, text=True,
                          env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env or {})})


LEAKY = {
    ".env": f"DATABASE_URL=postgres://app:{PW}@db.example.com:5432/app?sslmode=disable&api_key={QSECRET}\n"
            f"GITHUB_TOKEN={TOKEN}\nGODEBUG=tlsmlkem=0\n",
    "deploy/server.key": "\n".join([BEGIN, *key_body(), END]) + "\n",
    "app/db.py": f"DSN = \"host=db.example.com password={PW} sslmode=prefer\"\n",
    "app/llm.py": f"BASE = \"http://ollama.example.com:11434/api?key={QSECRET}\"\n",
}
NEEDLES = (PW, TOKEN, QSECRET, *key_body()[:2])


class SecretsNeverLeak(unittest.TestCase):
    def test_jsonl_md_sarif_and_inventory(self):
        d = write(LEAKY)
        out = Path(tempfile.mkdtemp())
        for fmt in ("jsonl", "md", "sarif"):
            p = cli("--repo", str(d), "--format", fmt, "--out", str(out / f"s.{fmt}"),
                    "--inventory", str(out / "inv.jsonl"))
            self.assertEqual(p.returncode, 0, p.stderr)
            text = (out / f"s.{fmt}").read_text() + (out / "inv.jsonl").read_text() + p.stderr
            for n in NEEDLES:
                self.assertNotIn(n, text, f"{fmt} leaked a secret")
        fs = [json.loads(l) for l in (out / "s.jsonl").read_text().splitlines()]
        self.assertIn("private-key-committed", {f["rule"] for f in fs})
        self.assertIn("cleartext-db-connection", {f["rule"] for f in fs})

    def test_no_fix_copies_a_credential_line(self):
        fs = run(LEAKY)
        db = [f for f in fs if f["rule"] == "cleartext-db-connection"]
        self.assertTrue(db)
        for f in db:
            self.assertNotIn("fix", f)
            self.assertEqual((f["autonomy"], f["draft"]), ("human", "agent"))
        gd = next(f for f in fs if f["rule"] == "godebug-mlkem-off")
        self.assertEqual(gd["fix"]["new"], "GODEBUG=tlsmlkem=1")

    def test_redact_query_values_but_keep_sslmode(self):
        s = R.redact(f"postgres://u:{PW}@h/db?sslmode=disable&password={QSECRET}")
        self.assertIn("sslmode=disable", s)
        self.assertNotIn(PW, s)
        self.assertNotIn(QSECRET, s)
        self.assertNotIn("AGE-SECRET-KEY-1" + "Q" * 50, R.redact("AGE-SECRET-KEY-1" + "Q" * 50))

    def test_age_identity_is_located_not_printed(self):
        ident = "AGE-SECRET-KEY-" + "1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2
        fs = run({"keys.txt": f"# created: 2026-01-01\n{ident}\n"})
        self.assertEqual([f["rule"] for f in fs], ["private-key-committed"])
        self.assertNotIn(ident, json.dumps(fs))

    def test_pem_header_without_a_body_is_not_a_key(self):
        self.assertEqual(rules({"docs/keys.txt": f"Paste it like this:\n{BEGIN}\n...\n{END}\n"}), [])


class Taxonomy(unittest.TestCase):
    def test_rules_have_existing_cookbooks_cwes_and_buckets(self):
        cbs = {p.stem for p in (SKILL / "cookbook").glob("*.md")}
        for rid, m in R.RULES.items():
            self.assertIn(m["cookbook"], cbs, rid)
            self.assertIn(m["bucket"], R.BUCKET_ORDER, rid)
            if m["cwe"]:
                self.assertRegex(m["cwe"], r"^CWE-\d+$", rid)
            self.assertIn(rid, R.FIX, rid)
        self.assertEqual(R.RULES["private-key-committed"]["cwe"], "CWE-798")
        self.assertEqual(R.RULES["cleartext-db-connection"]["cwe"], "CWE-319")
        self.assertEqual(R.RULES["tls-groups-pinned"]["cwe"], "CWE-757")

    def test_every_cookbook_has_a_header(self):
        for p in (SKILL / "cookbook").glob("*.md"):
            if p.stem in ("watchlist", "INDEX"):
                continue  # upstream's watchlist has no As of line; it decides nothing
            h = R.cookbook_header(p.stem)
            self.assertTrue(h.get("as_of"), p.name)
            self.assertIn(h.get("bucket"), set(R.BUCKET_ORDER) | {"varies"}, p.name)

    def test_review_risks_and_lanes(self):
        auto = {r for r, v in R.FIX.items() if v[0] == "agent"}
        self.assertEqual(auto, {"hidden-unicode"}, "only Tag-character deletion is auto-safe")
        for k, v in R.REVIEW_RISK.items():
            self.assertGreater(len(v), 40, k)


class Facts(unittest.TestCase):
    def test_every_fact_quotes_its_cookbook_and_date(self):
        for k, f in R.FACTS.items():
            text = (SKILL / "cookbook" / f"{f['cookbook']}.md").read_text()
            self.assertIn(f["quote"], text, f"{k}: quote not in cookbook/{f['cookbook']}.md")
            self.assertEqual(R.cookbook_header(f["cookbook"])["as_of"], f["as_of"],
                             f"{k}: cookbook/{f['cookbook']}.md changed date; re-read the fact, then bump as_of")
            self.assertIn(f["value"].split(",")[0], f["quote"], f"{k}: value not in its quote")

    def test_facts_used_by_findings_exist(self):
        from pqc_fixture import write as fx
        fs = scan.check(scan.collect(str(fx(Path(tempfile.mkdtemp())))))
        for f in fs:
            for k in f["facts"]:
                self.assertIn(k, R.FACTS, f["rule"])

    def test_stale_after_60_days(self):
        old = os.environ.get("PQM_TODAY")
        try:
            os.environ["PQM_TODAY"] = (dt.date.fromisoformat(R.FACTS["go.pq_min"]["as_of"]) +
                                       dt.timedelta(days=R.STALE_AFTER_DAYS + 1)).isoformat()
            f = run({"go.mod": "module x\n\ngo 1.22\n"})[0]
            self.assertTrue(f["stale"])
            self.assertTrue(any("go.pq_min" in w for w in f["stale_why"]))
            os.environ["PQM_TODAY"] = R.FACTS["go.pq_min"]["as_of"]
            self.assertFalse(run({"go.mod": "module x\n\ngo 1.22\n"})[0]["stale"])
        finally:
            if old is None:
                os.environ.pop("PQM_TODAY", None)
            else:
                os.environ["PQM_TODAY"] = old


class Signals(unittest.TestCase):
    def test_rows_are_valid(self):
        cbs = {p.stem for p in (SKILL / "cookbook").glob("*.md")}
        rows = pq_signals.rows()
        self.assertGreater(len(rows), 500)
        for r in rows:
            self.assertIn(r["kind"], pq_signals.KINDS, r)
            self.assertIn(r["technology"], cbs | pq_signals.FINDING_TECH, r)
            self.assertEqual(r["value"], r["value"].strip(), f"line {r['line']}: whitespace at the edge of the value")
            if r["kind"] == "pattern":
                pq_signals.compile_row(r)

    def test_haproxy_bind_at_end_of_line(self):
        inv = pq_signals.inventory(Path("x"), {"h.cfg": "frontend f\n  bind :443 ssl\n"})
        self.assertIn("haproxy", {x["technology"] for x in inv})

    def test_pkcs8_header_is_key_material(self):
        inv = pq_signals.inventory(Path("x"), {"k.txt": "-----BEGIN " + "PRIVATE KEY-----\n"})
        self.assertIn("key-material", {x["technology"] for x in inv})


class FalsePositives(unittest.TestCase):
    def test_docs_quoting_crypto_names_are_not_findings(self):
        self.assertEqual(rules({"docs/guide.md": "Set `ssl_ecdh_curve X25519;` and RS256.\n",
                                "README.md": "Old: `KexAlgorithms curve25519-sha256`\n"}), [])

    def test_comments_are_not_config(self):
        self.assertEqual(rules({"nginx.conf": "# ssl_ecdh_curve X25519;\n# ssl_protocols TLSv1.2;\n",
                                "Dockerfile": "# FROM node:18\nFROM node:24\n",
                                "go.mod": "module x\n\n// go 1.20\ngo 1.24\n"}), [])

    def test_loopback_is_not_in_use(self):
        idx = scan.collect(str(write({"app.py": 'URL = "http://127.0.0.1:11434"\n',
                                      "db.py": 'DSN = "postgresql://localhost/app?sslmode=disable"\n'})))
        self.assertEqual(scan.check(idx), [])
        self.assertEqual({x["technology"] for x in idx.not_in_use}, {"ollama", "postgresql"})

    def test_ollama_in_a_container_listens_on_all_interfaces(self):
        self.assertEqual(rules({"Dockerfile": "FROM ollama/ollama\nENV OLLAMA_HOST=0.0.0.0\n"}), [])

    def test_floating_tags_and_ranges(self):
        self.assertEqual(rules({"Dockerfile": "FROM node:22-slim\nFROM golang:1\nFROM traefik:v3\n",
                                "package.json": json.dumps({"engines": {"node": ">=18"}})}), [])

    def test_hmac_and_config_driven_jwt(self):
        self.assertEqual(rules({"a.py": "import jwt\njwt.decode(t, k, algorithms=['HS256'])\n"
                                        "jwt.decode(t, k, algorithms=ALGS)\n"}), [])

    def test_vendored_and_test_dirs_are_skipped(self):
        d = write({"tests/Dockerfile": "FROM node:18\n", "node_modules/x/nginx.conf": "ssl_ecdh_curve X25519;\n"})
        self.assertEqual(scan.check(scan.collect(str(d))), [])
        p = cli("--repo", str(d), "--include-tests")
        self.assertIn("base-image-classical", p.stdout)
        self.assertNotIn("nginx", p.stdout)


class Lanes(unittest.TestCase):
    def test_fixture_lanes(self):
        from pqc_fixture import write as fx
        fs = scan.check(scan.collect(str(fx(Path(tempfile.mkdtemp())))))
        for f in fs:
            if f["autonomy"] == "agent":
                self.assertEqual(f["rule"], "hidden-unicode")
                self.assertIn("fix", f)
            if f.get("draft") == "deterministic" and f["autonomy"] == "human":
                self.assertTrue(f.get("review_risk"), f["rule"])
                self.assertRegex(f["fix"]["old_sha256"], r"^[0-9a-f]{64}$")
            if f["rule"] in ("private-key-committed", "ciphertext-classical-recipient", "sealed-secret-rsa"):
                self.assertEqual(f["draft"], "none")
                self.assertNotIn("fix", f)

    def test_deliberate_godebug_gets_no_exact_edit(self):
        f = run({"Dockerfile": "FROM golang:1.25\n# keep: middlebox at the partner drops the hybrid\n"
                               "ENV GODEBUG=tlsmlkem=0\n"})[0]
        self.assertEqual((f["rule"], f["draft"]), ("godebug-mlkem-off", "agent"))
        self.assertIn("deliberate", f["message"])

    def test_fix_hashes_the_current_line(self):
        f = run({"nginx/site.conf": "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"})[0]
        self.assertEqual(f["fix"]["old_sha256"], hashlib.sha256(b"  ssl_ecdh_curve X25519:prime256v1;").hexdigest())
        self.assertEqual(f["fix"]["new"], "  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;")

    def test_go_curves_edit_only_when_the_module_can_compile_it(self):
        src = "package a\nimport \"crypto/tls\"\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
        old = [f for f in run({"go.mod": "module a\n\ngo 1.23\n", "a.go": src}) if f["rule"] == "tls-groups-pinned"]
        new = [f for f in run({"go.mod": "module a\n\ngo 1.24\n", "a.go": src}) if f["rule"] == "tls-groups-pinned"]
        self.assertNotIn("fix", old[0])
        self.assertIn("tls.X25519MLKEM768, tls.X25519", new[0]["fix"]["new"])

    def test_go_line_edit_respects_toolchain(self):
        f = run({"go.mod": "module a\n\ngo 1.22\n\ntoolchain go1.22.5\n"})[0]
        self.assertNotIn("fix", f)

    def test_digest_pinned_image_gets_no_tag_swap(self):
        f = run({"Dockerfile": "FROM debian:bookworm@sha256:" + "a" * 64 + "\n"})[0]
        self.assertEqual(f["rule"], "base-image-classical")
        self.assertNotIn("fix", f)

    def test_tag_characters_are_auto_safe(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "do evil")
        f = run({"config.yaml": f"name: x{hidden}\n"})[0]
        self.assertEqual((f["rule"], f["autonomy"], f["fix"]["new"]), ("hidden-unicode", "agent", "name: x"))


class CI(unittest.TestCase):
    def test_fingerprint_stable_across_line_moves(self):
        a = run({"nginx.conf": "server {\n  ssl_ecdh_curve X25519;\n}\n"})[0]
        b = run({"nginx.conf": "# moved\n\n\nserver {\n  ssl_ecdh_curve X25519;\n}\n"})[0]
        self.assertNotEqual(a["line"], b["line"])
        self.assertEqual(a["fingerprint"], b["fingerprint"])

    def test_urgent_mode_and_fail_on(self):
        d = write({"Dockerfile": "FROM node:18\n", "nginx.conf": "ssl_ecdh_curve X25519;\n",
                   "examples/nginx.conf": "ssl_ecdh_curve X25519;\n"})
        p = cli("--repo", str(d), "--mode", "urgent")
        got = [json.loads(l) for l in p.stdout.splitlines()]
        self.assertEqual([(f["rule"], f["file"]) for f in got], [("tls-groups-pinned", "nginx.conf")])
        self.assertEqual(cli("--repo", str(d), "--fail-on", "high").returncode, 2)

    def test_sarif_shape(self):
        d = write({"nginx.conf": "ssl_ecdh_curve X25519;\n"})
        doc = json.loads(cli("--repo", str(d), "--format", "sarif").stdout)
        self.assertEqual(doc["version"], "2.1.0")
        res = doc["runs"][0]["results"][0]
        self.assertIn("pqMigrate/v1", res["partialFingerprints"])
        self.assertEqual(res["properties"]["bucket"], "key-exchange")
        tags = doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
        self.assertIn("external/cwe/cwe-757", tags)

    def test_suppression_and_baseline(self):
        d = write({"nginx.conf": "ssl_ecdh_curve X25519;\n"})
        s = Path(tempfile.mkdtemp()) / "s.jsonl"
        cli("--repo", str(d), "--out", str(s))
        fp = json.loads(s.read_text().splitlines()[0])["fingerprint"]
        until = (dt.date.today() + dt.timedelta(days=30)).isoformat()
        p = cli("suppress", "--scan", str(s), "--fingerprint", fp, "--status", "accepted", "--reason", "migrating",
                "--owner", "Dana", "--expires", until, "--ignore-file", str(d / ".pq-migrate-ignore.json"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(cli("--repo", str(d), "--fail-on", "high").returncode, 0)
        self.assertEqual(cli("--repo", str(d), "--fail-on", "high", "--ignore", "/nonexistent").returncode, 2)
        self.assertEqual(cli("--repo", str(d), "--baseline", str(s), "--fail-on", "high",
                             "--ignore", "/nonexistent").returncode, 0)

    def test_pr_mode_flags_a_changed_suppression_file(self):
        d = write({"nginx.conf": "server {}\n"})
        g = ["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", str(d)], check=True)
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-qm", "a"], check=True)
        (d / "nginx.conf").write_text("server {}\nssl_ecdh_curve X25519;\n")
        (d / ".pq-migrate-ignore.json").write_text('{"suppressions": []}\n')
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-qm", "b"], check=True)
        p = cli("--repo", str(d), "--mode", "pr", "--diff", "HEAD~1...HEAD")
        got = {json.loads(l)["rule"] for l in p.stdout.splitlines()}
        self.assertEqual(got, {"tls-groups-pinned", "suppression-file-changed"})
        self.assertEqual(p.returncode, 2)


class Bench(unittest.TestCase):
    def test_fixture_full_recall_no_twin_fp(self):
        import bench
        p = subprocess.run([sys.executable, str(SKILL / "scripts" / "bench.py"), "--format", "json"],
                           capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        s = json.loads(p.stdout)["summary"]
        self.assertEqual(s["found"], s["items"])
        self.assertEqual((s["twin_false_positives"], s["known_fp_regressions"], s["lane_wrong"]), (0, 0, 0))
        self.assertEqual(p.returncode, 0)
        self.assertTrue(bench)


if __name__ == "__main__":
    unittest.main()
