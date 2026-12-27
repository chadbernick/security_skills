"""ExplainerParity: the explainer's simulators use surface.py's tables, and their presets land where the real
scan, surface and report put them. Also the page's hardening: CSP, no referrer, no innerHTML, nothing loaded from
the network."""
import base64
import hashlib
import json
import re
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

PAGE = (SKILL / "explainer" / "index.html").read_text()


def const(name):
    m = re.search(rf"const {name} = (.*?);\n", PAGE)
    assert m, name
    return json.loads(m.group(1))


def write(files):
    d = Path(tempfile.mkdtemp()) / "app"
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def pem():
    raw = b"".join(hashlib.sha256(f"e{i}".encode()).digest() for i in range(12))
    b = base64.b64encode(raw).decode()
    return "\n".join(["-----BEGIN " + "PRIVATE KEY-----", *[b[i:i + 64] for i in range(0, len(b), 64)],
                      "-----END " + "PRIVATE KEY-----"]) + "\n"


def kind_files(kind, where):
    pre = "examples/" if where == "dev" else ""
    host = {"private": "10.0.0.5", "loopback": "localhost"}.get(where, "db.example.com")
    return {
        "pin": {f"{pre}nginx.conf": "server {\n  ssl_ecdh_curve X25519;\n}\n"},
        "alb": {f"{pre}lb.tf": ('resource "aws_lb" "a" {\n  internal = true\n}\n' if where == "internal_lb" else "") +
                'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'},
        "base": {f"{pre}Dockerfile": "FROM debian:bookworm\n"},
        "sslmode": {f"{pre}db.py": f'DSN = "postgresql://{host}:5432/x?sslmode=disable"\n'},
        "stored": {f"{pre}.sops.yaml": "creation_rules:\n  - age: age1" + "q" * 58 + "\n"},
        "key": {f"{pre}certs/k.pem": pem()},
        "jwt": {f"{pre}auth.py": "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n"},
        "tag": {f"{pre}app.yaml": "name: x" + "".join(chr(0xE0000 + ord(c)) for c in "hi") + "\n"},
    }[kind]


def python_priority(kind, where, tri, ev):
    files = kind_files(kind, where)
    files["NOTES.txt"] = "deployed inside the VPC only\n"
    d = write(files)
    fs = scan.check(scan.collect(str(d)))
    fs = [f for f in fs if f["file"] != "NOTES.txt"]
    if not fs:
        return None, None
    surf = SF.posture(str(d), [dict(f) for f in fs])
    for f in fs:
        f["exposure"] = next(x["exposure"] for x in surf["findings"] if x["fingerprint"] == f["fingerprint"])
    recs = []
    if tri:
        recs = [{"fingerprint": fs[0]["fingerprint"], "verdict": "confirmed", "exposure": "internal_network",
                 **({"evidence": "NOTES.txt:1"} if ev else {})}]
    RP.apply_triage(fs, recs, d, [])
    RP.compute(fs, surf)
    return fs[0]["exposure"], fs[0]["priority"]


class Tables(unittest.TestCase):
    def test_priority_tables_match_surface(self):
        self.assertEqual(const("PRIORITY"), {b: {e: list(v) for e, v in t.items()} for b, t in SF.PRIORITY.items()})
        self.assertEqual(const("GATE_PRIORITY"), SF.GATE_PRIORITY)
        self.assertEqual(const("EXPOSURES"), list(SF.EXPOSURES))
        names = {("agent", "deterministic"): "auto-safe", ("human", "deterministic"): "review",
                 ("human", "agent"): "human-draft", ("human", "none"): "human-none"}
        self.assertEqual(const("LANE_RANK"), {names[k]: v for k, v in SF.LANE_RANK.items()})


class Presets(unittest.TestCase):
    def test_priority_presets_match_scan_surface_and_report(self):
        for kind, where, tri, ev, exp, pri in const("SIM_EXPECT"):
            got = python_priority(kind, where, tri, ev)
            want = (exp, pri) if pri else (None, None)
            self.assertEqual(got, want, f"{kind}/{where}/{tri}/{ev}")

    def test_chain_presets_match_surface(self):
        base = {"infra/lb.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
                "proxy/nginx.conf": "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n",
                "app/Dockerfile": "FROM node:20-slim\n",
                "app/db.js": 'const url = "postgres://db.example.com:5432/app?sslmode=prefer";\n'}
        fixed = {"infra/lb.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = '
                                '"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n',
                 "proxy/nginx.conf": "server {\n  listen 443 ssl;\n}\n", "app/Dockerfile": "FROM node:24-slim\n",
                 "app/db.js": 'const url = "postgres://db.example.com:5432/app?sslmode=verify-full";\n'}
        keys = ["infra/lb.tf", "proxy/nginx.conf", "app/Dockerfile", "app/db.js"]
        for bits, n_open, first, breaks in const("CHAIN_EXPECT"):
            files = {k: (base if b else fixed)[k] for k, b in zip(keys, bits)}
            doc = SF.posture(str(write(files)))
            chains = [c for c in doc["chains"] if c["kind"] == "request"]
            rule = {x["fingerprint"]: x["rule"] for x in doc["findings"]}
            if not n_open:
                self.assertEqual(chains, [], bits)
                continue
            c = chains[0]
            self.assertEqual((c["open_steps"], rule[c["break_first"]],
                              rule[c["breaks_with"][0]] if c["breaks_with"] else None), (n_open, first, breaks), bits)


class Hardening(unittest.TestCase):
    def test_csp_referrer_and_no_html_strings(self):
        self.assertIn('http-equiv="Content-Security-Policy"', PAGE)
        self.assertIn("default-src 'none'", PAGE)
        self.assertIn('name="referrer" content="no-referrer"', PAGE)
        self.assertNotIn("innerHTML", PAGE)
        self.assertNotIn("outerHTML", PAGE)
        self.assertNotIn("insertAdjacentHTML", PAGE)
        self.assertNotIn("document.write", PAGE)

    def test_nothing_loads_from_the_network(self):
        for m in re.finditer(r'\b(src|href)="([^"]+)"', PAGE):
            attr, url = m.groups()
            if attr == "href" and PAGE[max(0, m.start() - 40):m.start()].rfind("<a ") != -1:
                continue  # a link the reader clicks, not a load
            self.assertFalse(re.match(r"(?i)(https?:)?//", url), url)
        for m in re.finditer(r"<a [^>]*href=\"https?://", PAGE):
            self.assertIn('rel="noopener noreferrer"', m.group(0))

    def test_read_only_wording(self):
        self.assertNotIn("Read-only until you approve a change", PAGE)


if __name__ == "__main__":
    unittest.main()
