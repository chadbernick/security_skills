#!/usr/bin/env python3
"""pq-migrate scan: find the classical cryptography a repo decides for itself.

Read-only static analysis. Standard library only (Python 3.11+). It opens no network connection: what a host
negotiates on the wire is probe.py's job, and a finding here is never `pq`. It reads Dockerfiles, compose and
Kubernetes YAML, Terraform and CloudFormation, server configs (nginx, HAProxy, Caddy, Traefik, Envoy, PostgreSQL,
Postfix, SSH), go.mod and Go source, Node version files, Python and Rust manifests, SOPS and age files, JWT and
WebAuthn code, and connection strings. Each finding carries its cookbook, the cited facts it used (pq_facts.json)
and whether any of them is stale. The signals.tsv rows also run (--inventory) to list which technologies the repo
uses, so the agent opens the right cookbooks.

Secret values, URL userinfo, query-string values and private-key contents never reach any output.

Usage
  scan.py --repo DIR [--format jsonl|md|sarif] [--out FILE] [--mode full|urgent|pr] [--diff REF]
          [--baseline SCAN.jsonl] [--ignore FILE] [--fail-on SEV] [--include-tests] [--inventory FILE]
  scan.py suppress --scan S.jsonl --fingerprint FP --status accepted --reason ... --owner NAME --expires DATE
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_rules as R  # noqa: E402
import pq_signals  # noqa: E402

VERSION = "0.3.0"
TEST_DIRS = {"tests", "test", "__tests__", "spec", "fixtures", "testdata", "integration_tests", "e2e", "test_data",
             "testing"}
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv", "env", "__pycache__",
             ".next", ".nuxt", ".svelte-kit", "obj", ".tox", ".mypy_cache", ".pytest_cache", "reports",
             "site-packages", ".cache", "coverage", ".turbo", ".terraform", "pq-migrate"} | TEST_DIRS
HIDDEN_OK = {".github", ".gitlab", ".circleci", ".cargo", ".ssh", ".cursor", ".kiro", ".devcontainer", ".gitea",
             ".forgejo", ".buildkite"}
SEV_ORDER = R.SEV_ORDER
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
MAX_BYTES = 1_500_000
BINARY_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z",
              ".jar", ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".bin", ".o", ".a", ".pyc", ".woff",
              ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".mov", ".wasm", ".age", ".gpg", ".der", ".p12",
              ".pfx", ".jks", ".keystore", ".sqlite", ".db", ".parquet", ".lock")
URGENT_RULES = {"private-key-committed", "ciphertext-classical-recipient", "sealed-secret-rsa", "jwe-classical",
                "lb-policy-classical", "lb-pq-deferred", "cdn-origin-classical", "tls-groups-pinned", "ssh-kex-pinned",
                "tls13-disabled", "godebug-mlkem-off", "go-mod-classical", "cleartext-db-connection",
                "cleartext-llm-endpoint", "hidden-unicode", "prompt-injection-text"}
SUPPRESSION_CHANGED = {"id": "suppression-file-changed", "cwe": "CWE-1188", "severity": "medium", "cookbook": "triage",
                       "bucket": None, "message": "the pull request changes the suppression file; check that it isn't "
                                                  "hiding its own findings"}


def fingerprint(rule: str, rel: str, key: str) -> str:
    """Stable across line moves: rule, file and the normalized target (never the line number)."""
    norm = re.sub(r"\s+", " ", str(key).strip())
    return hashlib.sha256(f"{rule}|{rel}|{norm}".encode()).hexdigest()[:16]


def number_repeats(findings):
    seen: dict = {}
    for f in sorted(findings, key=lambda f: (f["file"], f["line"])):
        k = f["fingerprint"]
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > 1:
            f["fingerprint"] = hashlib.sha256(f"{k}#{seen[k]}".encode()).hexdigest()[:16]
    return findings


def touched(f: dict, keep: set) -> bool:
    if f.get("scope") == "file":
        return bool(keep)
    lo, hi = f.get("span") or (f["line"], f["line"])
    return f["line"] in keep or any(lo <= n <= hi for n in keep)


# ============================================================ discovery

def iter_files(root: Path):
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in HIDDEN_OK))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if fn.lower().endswith(BINARY_EXT) or p.is_symlink():
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p, os.path.relpath(p, root).replace(os.sep, "/")


def collect(target: str) -> R.Index:
    p = Path(target).resolve()
    idx = R.Index(p if p.is_dir() else p.parent)
    for path, rel in iter_files(p):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        idx.add(rel, raw.decode("utf-8", "replace"))
    idx.finish()
    return idx


def check(idx: R.Index) -> list[dict]:
    out = R.analyze(idx)
    for f in out:
        f["fingerprint"] = fingerprint(f["rule"], f["file"], f.pop("_key", ""))
        f.update(R.finalize(idx, f))
    return number_repeats(out)


LOCK_PKGS = {  # (ecosystem, package) -> (fact, technology, cookbook)
    ("PyPI", "grpcio"): ("grpc.pq_min", "grpc", "grpc"),
    ("PyPI", "psycopg-binary"): ("python.psycopg_binary", "postgresql", "postgresql"),
    ("PyPI", "psycopg2-binary"): ("python.psycopg2_binary", "postgresql", "postgresql"),
    ("PyPI", "confluent-kafka"): ("python.confluent_kafka", "kafka", "kafka"),
    ("crates.io", "rustls"): ("rust.rustls_min", "rust", "rust"),
    ("Go", "golang.org/x/crypto"): ("go.xcrypto_ssh", "go", "go"),
}
IMAGE_TLS = {"openssl", "libssl3", "libssl3t64", "libssl1.1", "openssl-libs", "libcrypto3", "libssl"}


def from_cve_triage(idx: R.Index, path: str) -> tuple[list[dict], list[str]]:
    """Findings from cve-triage's records (its `inventory` or `scan --format jsonl` output) for this repo: the
    lockfile-resolved versions of the libraries that bundle their own TLS, which this scanner doesn't read from
    lockfiles itself, and the OpenSSL in container images cve-triage scanned with Trivy (as notes: an image isn't a
    file in the repo). Local files only, no network."""
    notes, out, seen = [], [], set()
    try:
        lines = Path(path).read_text().splitlines()
    except OSError as e:
        raise SystemExit(f"error: can't read the cve-triage file {path}: {type(e).__name__}")
    images = {}
    uses_ssh = any('"golang.org/x/crypto/ssh' in t for r, t in idx.files.items() if r.endswith(".go"))
    other = 0
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(r, dict) or not r.get("name") or not r.get("version"):
            continue
        eco, name, ver = str(r.get("ecosystem") or ""), str(r["name"]).lower().replace("_", "-"), str(r["version"])
        mans = r.get("manifests") or ([r["manifest"]] if r.get("manifest") else [])
        for m in map(str, mans):
            if m.startswith(("trivy:", "image:")) or ":" in m.split("/")[0]:
                if name in IMAGE_TLS and R.vtuple(ver) and R.vtuple(ver) < R.vtuple(R.fact("openssl.pq_min")):
                    images[m.split(":", 1)[1]] = f"{name} {ver}"
                continue
            repo_name, _, rel = m.partition("/")
            if repo_name != idx.root.name:
                other += 1
                continue
            key = (eco, "golang.org/x/crypto" if name == "golang.org/x/crypto" else name)
            meta = LOCK_PKGS.get(key)
            if not meta or (key[1] == "golang.org/x/crypto" and not uses_ssh) or (rel, name, ver) in seen:
                continue
            fp_ = (idx.root / rel).resolve()
            if ".." in Path(rel).parts or not fp_.is_relative_to(idx.root.resolve()) or not fp_.is_file() or \
                    fp_.is_symlink():
                continue
            fk, tech, cb = meta
            if not R.below_floor(R.vtuple(ver), R.fact_versions(fk)) and R.vtuple(ver) >= R.fact_versions(fk)[0]:
                continue
            seen.add((rel, name, ver))
            text = idx.files.get(rel) or fp_.read_text(errors="replace")[:2_000_000]
            mline = re.search(rf"(?im)^.*\b{re.escape(name)}\b", text)
            line = text.count("\n", 0, mline.start()) + 1 if mline else 1
            f = R.Finding("tls-library-classical", rel, line, f"{name} {ver} (resolved in {rel}, from cve-triage) "
                          f"bundles or decides its own TLS and stays classical below {R.fact(fk)}", snippet=f"{name} "
                          f"{ver}", technology=tech, cookbook=cb, facts=[fk], key=f"lock|{name}|{ver}")
            f["tag"] = "[cve-triage]"
            f["package"] = {"ecosystem": eco, "name": name, "version": ver}
            out.append(f)
    for img, what in sorted(images.items()):
        notes.append(f"cve-triage: image {img} ships {what}, below OpenSSL 3.5: everything in it that links the "
                     "system library is classical (cookbook/openssl.md#fix: move the base image)")
    if other:
        notes.append(f"cve-triage: {other} record(s) for other repos ignored")
    for f in out:
        f["fingerprint"] = fingerprint(f["rule"], f["file"], f.pop("_key", ""))
        f.update(R.finalize(idx, f))
    return out, notes


def scan(targets, only=None, cve_triage=None, notes=None):
    findings, n, idxs = [], 0, []
    for t in targets:
        idx = collect(t)
        idxs.append(idx)
        n += len(idx.files)
        fs = check(idx)
        if cve_triage and idx.root.is_dir():
            extra, nn = from_cve_triage(idx, cve_triage)
            own = {(f["technology"], f.get("message", "").split(" ")[0].lower()) for f in fs
                   if f["rule"] == "tls-library-classical"}
            fs += [f for f in extra if (f["technology"], f["package"]["name"]) not in own]
            if notes is not None:
                notes += nn
        if only is not None:
            fs = [f for f in fs if touched(f, only.get(str((idx.root / f["file"]).resolve()), set()))]
        findings += fs
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], R.BUCKET_ORDER.get(f["bucket"], 9), f["file"], f["line"]))
    return findings, n, idxs


# ============================================================ output

def to_md(findings, scanned, targets, notes=(), not_in_use=(), inventory=()) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ = [f for f in findings if not f.get("suppressed")]
    sup = [f for f in findings if f.get("suppressed")]
    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in SEV_ORDER}
    out = ["# pq-migrate scan", "",
           f"Generated {now} by pq-migrate {VERSION}. Read {scanned} file(s) in "
           f"{', '.join(Path(t).name for t in targets)}.",
           "Static analysis of the repo: each finding is what a file decides, not what the wire negotiates. Nothing "
           "was run and no host was contacted; secret values are redacted.", ""]
    out += [f"> {esc(n)}" for n in notes] + ([""] if notes else [])
    out += ["| Severity | Open |", "| --- | --- |"]
    out += [f"| {SEV_EMOJI[s]} {s} | {counts[s]} |" for s in reversed(list(SEV_ORDER)) if counts[s]]
    out += ["", "| Severity | Bucket | Rule | Technology | CWE | Location | Lane | Finding |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for f in open_:
        lane = "auto-safe" if f.get("autonomy") == "agent" else (
            "review" if f.get("draft") == "deterministic" else f"human, draft {f.get('draft')}")
        out.append(f"| {SEV_EMOJI[f['severity']]} {f['severity']} | {f['bucket']} | {f['rule']} | {f['technology']} | "
                   f"{f.get('cwe') or ''} | `{f['file']}:{f['line']}` | {lane} | "
                   f"{esc(f['message'] + (' **new**' if f.get('new') else '') + (' (stale facts)' if f.get('stale') else ''))} |")
    if not_in_use:
        out += ["", "## Not in use", ""] + [f"- {x['technology']}: {esc(x['why'])} (`{x['where']}`)" for x in not_in_use]
    if inventory:
        out += ["", "## Technologies seen (signals.tsv)", "", "| Technology | Evidence |", "| --- | --- |"]
        out += [f"| {x['technology']} | {esc(x['evidence'])} |" for x in inventory]
    if sup:
        out += ["", f"## Suppressed ({len(sup)})", "", "| Rule | Location | Status | Owner | Until | Reason |",
                "| --- | --- | --- | --- | --- | --- |"]
        for f in sup:
            s = f["suppressed"]
            out.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {s['status']} | {esc(s['owner'])} | "
                       f"{s['expires']} | {esc(str(s['reason']))} |")
    out += ["", "## Raw findings", "", "```jsonl"] + [json.dumps(f) for f in findings] + ["```", ""]
    return "\n".join(out)


def esc(s: str) -> str:
    return R.redact(str(s)).replace("|", "\\|").replace("\n", " ")


def breaches(findings, level):
    return [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[level] and not f.get("suppressed")
            and f.get("new", True)]


def all_rule_meta() -> list[dict]:
    meta = [{"id": k, "cwe": v["cwe"], "severity": v["severity"], "cookbook": v["cookbook"], "message": v["title"],
             "bucket": v["bucket"], "hndl": v["hndl"]} for k, v in R.RULES.items()]
    return meta + [SUPPRESSION_CHANGED]


def suppress_main(argv) -> int:
    import pq_ci
    ap = argparse.ArgumentParser(prog="scan.py suppress", description="record a reviewed finding in the suppression "
                                 "file, with a named owner and an expiry inside the policy limit")
    ap.add_argument("--scan", required=True)
    ap.add_argument("--fingerprint", required=True)
    ap.add_argument("--status", required=True, choices=pq_ci.STATUSES)
    ap.add_argument("--reason", required=True)
    ap.add_argument("--owner", required=True, help="the named person accountable for this, never a team alias")
    ap.add_argument("--expires", required=True, help="YYYY-MM-DD; critical 30, high 90, medium 180, low 365 days max")
    ap.add_argument("--evidence", help="file:line of the control (required for mitigated and false_positive)")
    ap.add_argument("--repo")
    ap.add_argument("--ignore-file", default=pq_ci.IGNORE_NAME)
    a = ap.parse_args(argv)
    e = pq_ci.add_suppression(a.ignore_file, a.scan, a.fingerprint, a.status, a.reason, a.owner, a.expires,
                              a.evidence, a.repo)
    print(f"recorded {e['status']} for {e['rule']} at {e['file']}:{e['line']} until {e['expires']} in {a.ignore_file}")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["suppress"]:
        return suppress_main(argv[1:])
    import pq_ci
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--format", choices=["jsonl", "md", "sarif"], default="jsonl")
    ap.add_argument("--out")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests/, fixtures/, testdata/ ...")
    ap.add_argument("--mode", choices=["full", "urgent", "pr"], default="full",
                    help="urgent: what is exposed today (stored ciphertext, committed keys, key exchange set in "
                         "server and load-balancer config, cleartext), high and critical, outside dev-only paths; "
                         "pr: changed lines only (needs --diff), fails on high by default")
    ap.add_argument("--diff", metavar="GIT_REF")
    ap.add_argument("--baseline", metavar="SCAN_JSONL")
    ap.add_argument("--ignore", metavar="FILE", help=f"suppression file (default: {pq_ci.IGNORE_NAME} in each repo)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER))
    ap.add_argument("--cve-triage", metavar="FILE", help="cve-triage's inventory or scan JSONL for the same repo: "
                    "lockfile-resolved versions of libraries with their own TLS, and image OpenSSL versions (local "
                    "file only)")
    ap.add_argument("--inventory", metavar="FILE", help="also write the signals.tsv inventory and the not-in-use "
                    "list as JSON lines")
    ap.add_argument("--version", action="version", version=f"pq-migrate {VERSION}")
    a = ap.parse_args(argv)
    targets = a.repo + a.file
    if not targets:
        ap.error("give --repo DIR or --file FILE")
    if a.mode == "pr" and not a.diff:
        ap.error("--mode pr needs --diff GIT_REF (for example --diff origin/main...HEAD)")
    if a.include_tests:
        SKIP_DIRS.difference_update(TEST_DIRS)
    notes, only = [], None
    if a.diff:
        only = {}
        for r in a.repo:
            only.update(pq_ci.changed_lines(r, a.diff))
        notes.append(f"Diff mode: only findings on lines changed in `{a.diff}` ({len(only)} file(s)).")
    findings, scanned, idxs = scan(targets, only, a.cve_triage, notes)
    not_in_use = [x for idx in idxs for x in idx.not_in_use]
    inv = []
    for idx in idxs:
        inv += pq_signals.inventory(idx.root, idx.files)
    stale = sorted({p for f in findings for p in f.get("stale_why", [])})
    if stale:
        notes.append("Stale facts (confirm against the cookbook's sources before acting): " + "; ".join(stale[:5]))
    if a.diff:
        for r in a.repo:
            ig = str((Path(r) / pq_ci.IGNORE_NAME).resolve())
            if ig in only:
                m = SUPPRESSION_CHANGED
                findings.insert(0, {"rule": m["id"], "severity": m["severity"], "cwe": m["cwe"],
                                    "file": pq_ci.IGNORE_NAME, "line": 1, "message": m["message"],
                                    "cookbook": "triage", "snippet": "", "tag": R.TAG, "technology": "triage",
                                    "bucket": "symmetric", "autonomy": "human", "draft": "none",
                                    "change_class": "local", "fingerprint": fingerprint(m["id"], pq_ci.IGNORE_NAME, "")})
    min_sev = a.min_severity
    if a.mode == "urgent":
        min_sev = "high" if SEV_ORDER[min_sev] < SEV_ORDER["high"] else min_sev
        findings = [f for f in findings if f["rule"] in URGENT_RULES | {"suppression-file-changed"}
                    and f.get("exposure_hint") != "dev_only"]
        notes.append("Urgent mode: what is exposed today (ciphertext and keys in git, key exchange set in server and "
                     "load-balancer config, cleartext), high and critical, outside dev-only paths.")
    findings = [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[min_sev]]
    entries = []
    if a.ignore:
        entries = pq_ci.load_ignore(a.ignore)
    else:
        for r in a.repo:
            entries += pq_ci.load_ignore(Path(r) / pq_ci.IGNORE_NAME)
    for w in pq_ci.apply_ignore(findings, entries):
        print(f"warn: {w}", file=sys.stderr)
    if a.baseline:
        c = pq_ci.apply_baseline(findings, a.baseline)
        notes.append(f"Against the baseline: {c['new']} new, {c['known']} already known, {c['resolved']} resolved.")
    findings.sort(key=lambda f: (f.get("suppressed") is not None, -SEV_ORDER[f["severity"]],
                                 R.BUCKET_ORDER.get(f["bucket"], 9), f["file"], f["line"]))
    if a.format == "md":
        text = to_md(findings, scanned, targets, notes, not_in_use, inv)
    elif a.format == "sarif":
        text = pq_ci.to_sarif(findings, all_rule_meta(), VERSION)
    else:
        text = "\n".join(json.dumps(f) for f in findings) + ("\n" if findings else "")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out} ({len(findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if a.inventory:
        Path(a.inventory).parent.mkdir(parents=True, exist_ok=True)
        Path(a.inventory).write_text("".join(json.dumps({"kind": "signal", **x}) + "\n" for x in inv) +
                                     "".join(json.dumps({"kind": "not_in_use", **x}) + "\n" for x in not_in_use))
    for n in notes:
        print(f"info: {n}", file=sys.stderr)
    print(f"info: {len(findings)} findings in {scanned} file(s); {len(inv)} technologies seen; "
          f"{len(not_in_use)} not in use", file=sys.stderr)
    fail_on = a.fail_on or ("high" if a.mode == "pr" else None)
    if fail_on:
        b = breaches(findings, fail_on)
        if b:
            print(f"FAIL: {len(b)} open finding(s) at or above {fail_on}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
