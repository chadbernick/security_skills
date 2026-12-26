"""container-hardening CI helpers: git diff scoping, baselines, suppressions and SARIF 2.1.0. Standard library only.

Diff mode runs git read-only and with the repo's own config neutralized where it could run code: no external diff
drivers, no textconv filters, no fsmonitor hook, no pager.

Suppressions live in a JSON file (default `.container-hardening-ignore.json` at the repo root). Each entry names the
finding by fingerprint and carries a status, a reason, a named owner and an expiry inside the policy limit. The
repo controls that file, so a pull request can try to suppress its own finding: in diff mode, a changed
suppression file is reported as a finding of its own, and CI should pass `--ignore` pointing at the base branch's
copy.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
from pathlib import Path

IGNORE_NAME = ".container-hardening-ignore.json"
STATUSES = ("accepted", "mitigated", "false_positive")
MAX_DAYS = {"critical": 30, "high": 90, "medium": 180, "low": 365}
FILE_LINE = re.compile(r"(?<![\w./@+-])([\w./@+-]+):(\d+)(?!\d)")
BARE_FILES = {"Dockerfile", "Containerfile", "Makefile", "Procfile", "Gemfile", "Rakefile", "Jenkinsfile",
              "Vagrantfile", "Caddyfile", "Brewfile"}


def evidence_refs(evidence) -> list[tuple[str, int]]:
    """The file:line references in evidence text. A token counts when it looks like a path: it has a slash or
    a dot, or it's a known extensionless file (Dockerfile:12). Bare words and IPs (localhost:8080) don't."""
    text = " ".join(map(str, evidence)) if isinstance(evidence, list) else str(evidence or "")
    out = []
    for f, ln in FILE_LINE.findall(text):
        f = f.rstrip(".")
        if f and not re.fullmatch(r"[\d.]+", f) and ("/" in f or "." in f or f in BARE_FILES):
            out.append((f, int(ln)))
    return out


def check_refs(refs, repo) -> str | None:
    """Why the references don't hold up, or None. Absolute paths and '..' are refused even without a repo,
    because evidence can come from an untrusted pull request and must point inside the scanned repo."""
    root = Path(repo).resolve() if repo else None
    for f, ln in refs:
        if f.startswith("/") or ".." in Path(f).parts:
            return f"evidence {f}:{ln} points outside the repo"
        if root is None:
            continue
        p = (root / f).resolve()
        if not p.is_relative_to(root):
            return f"evidence {f}:{ln} points outside the repo"
        try:
            n = len(p.read_text(errors="ignore").splitlines())
        except OSError:
            return f"evidence {f}:{ln} doesn't exist"
        if not 1 <= ln <= n:
            return f"evidence {f}:{ln} is past the end of the file ({n} lines)"
    return None
SAFE_REF = re.compile(r"^[\w./@{}^~:+-]+$")
GIT_SAFE = ["-c", "core.fsmonitor=", "-c", "core.pager=cat", "-c", "diff.external=", "-c", "core.hooksPath=/dev/null"]


def today() -> dt.date:
    v = os.environ.get("CH_TODAY")
    return dt.date.fromisoformat(v) if v else dt.date.today()


# ---------------------------------------------------------------- diff


def changed_lines(repo: str, ref: str) -> dict[str, set[int]]:
    """{resolved file path: {changed line numbers}} for `git diff <ref>` in repo (working tree included).
    `ref` can be a range such as origin/main...HEAD."""
    if ref.startswith("-") or not SAFE_REF.match(ref):
        raise SystemExit(f"error: --diff {ref!r} doesn't look like a git ref or range")
    root = Path(repo).resolve()
    try:
        p = subprocess.run(["git", *GIT_SAFE, "-C", str(root), "diff", "--no-color", "--no-ext-diff", "--no-textconv",
                            "--unified=0", "--diff-filter=ACMR", ref, "--"],
                           capture_output=True, text=True, timeout=120,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SystemExit(f"error: git diff failed: {e}")
    if p.returncode != 0:
        raise SystemExit(f"error: git diff {ref} failed in {repo}: {p.stderr.strip()[:300]}")
    top = subprocess.run(["git", *GIT_SAFE, "-C", str(root), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, timeout=30).stdout.strip() or str(root)
    out: dict[str, set[int]] = {}
    cur = None
    for line in p.stdout.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            cur = None if path == "/dev/null" else str((Path(top) / path[2:] if path.startswith("b/") else
                                                       Path(top) / path).resolve())
            if cur:
                out.setdefault(cur, set())
        elif line.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                # a pure deletion (+N,0) touches the lines on either side of the gap, so removing a check
                # next to a sink, or inside a multi-line call, still counts as a change there
                out[cur].update(range(start, start + count) if count else (start, start + 1))
    return out


# ---------------------------------------------------------------- baseline and suppressions


def load_jsonl(path) -> list[dict]:
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def apply_baseline(findings: list[dict], baseline_path) -> dict:
    """Mark each finding new or known. Returns counts, including findings in the baseline that are now gone."""
    base = {f.get("fingerprint") for f in load_jsonl(baseline_path) if f.get("fingerprint")}
    now = set()
    for f in findings:
        f["new"] = f["fingerprint"] not in base
        now.add(f["fingerprint"])
    return {"new": sum(1 for f in findings if f["new"]), "known": sum(1 for f in findings if not f["new"]),
            "resolved": len(base - now)}


def load_ignore(path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text())
    except ValueError as e:
        raise SystemExit(f"error: {path} isn't valid JSON: {e}")
    return data.get("suppressions", []) if isinstance(data, dict) else data


def apply_ignore(findings: list[dict], entries: list[dict]) -> list[str]:
    """Attach active suppressions to findings. Returns warnings (expired, malformed, unmatched)."""
    warns, by_fp = [], {}
    for e in entries:
        problem = validate_entry(e)
        if problem:
            warns.append(f"suppression {e.get('fingerprint', '?')} ignored: {problem}")
            continue
        if dt.date.fromisoformat(e["expires"]) < today():
            warns.append(f"suppression {e['fingerprint']} ({e.get('rule')}, {e.get('file')}) expired on {e['expires']}"
                         f"; the finding is open again")
            continue
        by_fp[e["fingerprint"]] = e
    seen = set()
    for f in findings:
        e = by_fp.get(f["fingerprint"])
        if e:
            f["suppressed"] = {k: e.get(k) for k in ("status", "reason", "owner", "expires", "evidence")}
            seen.add(f["fingerprint"])
    for fp, e in by_fp.items():
        if fp not in seen:
            warns.append(f"suppression {fp} ({e.get('rule')}, {e.get('file')}) matches nothing now; remove it")
    return warns


def validate_entry(e: dict) -> str | None:
    for k in ("fingerprint", "status", "reason", "owner", "expires"):
        if not e.get(k):
            return f"missing {k}"
    if e["status"] not in STATUSES:
        return f"status must be one of {', '.join(STATUSES)}"
    try:
        dt.date.fromisoformat(e["expires"])
    except ValueError:
        return "expires must be YYYY-MM-DD"
    if e["status"] in ("mitigated", "false_positive") and not evidence_refs(e.get("evidence")):
        return f"{e['status']} needs evidence with a file:line"
    if e.get("evidence"):
        problem = check_refs(evidence_refs(e["evidence"]), None)
        if problem:
            return problem
    return None


def add_suppression(ignore_path, scan_path, fp, status, reason, owner, expires, evidence=None, repo=None) -> dict:
    """Append one suppression after checking it against the policy. Never invents an owner."""
    match = next((f for f in load_jsonl(scan_path) if f.get("fingerprint") == fp), None)
    if not match:
        raise SystemExit(f"error: fingerprint {fp} isn't in {scan_path}; rescan and use a current fingerprint")
    entry = {"fingerprint": fp, "rule": match["rule"], "file": match["file"], "line": match["line"],
             "severity": match["severity"], "status": status, "reason": reason, "owner": owner,
             "expires": expires, "evidence": evidence, "added": today().isoformat()}
    problem = validate_entry(entry)
    if problem:
        raise SystemExit(f"refused: {problem}")
    limit = MAX_DAYS[match["severity"]]
    if (dt.date.fromisoformat(expires) - today()).days > limit:
        raise SystemExit(f"refused: longer than the {limit}-day limit for a {match['severity']} finding; pick an "
                         f"earlier date and review it then")
    if evidence and repo:
        problem = check_refs(evidence_refs(evidence), repo)
        if problem:
            raise SystemExit(f"refused: {problem}")
    p = Path(ignore_path)
    data = json.loads(p.read_text()) if p.exists() else {"suppressions": []}
    entries = data["suppressions"] if isinstance(data, dict) else data
    entries[:] = [e for e in entries if e.get("fingerprint") != fp] + [entry]
    p.write_text(json.dumps({"suppressions": entries} if isinstance(data, dict) else entries, indent=2) + "\n")
    return entry


# ---------------------------------------------------------------- SARIF

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def to_sarif(findings: list[dict], rules_meta: list[dict], version: str) -> str:
    meta = {}
    for r in rules_meta:
        meta.setdefault(r["id"], r)
    used = sorted({f["rule"] for f in findings})
    rules = []
    for rid in used:
        r = meta.get(rid) or {"id": rid, "message": rid, "severity": "medium", "cwe": None, "cookbook": "triage"}
        sev = max((f["severity"] for f in findings if f["rule"] == rid),
                  key=lambda s: list(LEVEL).index(s) * -1)
        tags = ["security"]
        if r.get("cwe"):
            tags.append(f"external/cwe/{r['cwe'].lower()}")
        tags += [c.lower() for c in r.get("cis") or []]
        if r.get("nsa"):
            tags.append("nsa-cisa-k8s-hardening")
        rules.append({"id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", rid.title()),
                      "shortDescription": {"text": r["message"][:200]},
                      "fullDescription": {"text": r["message"]},
                      "help": {"text": f"See cookbook/{r.get('cookbook')}.md in the container-hardening skill."},
                      "defaultConfiguration": {"level": LEVEL[sev]},
                      "properties": {"tags": tags, "cis": r.get("cis") or [], "nsa": r.get("nsa"), "security-severity": SECURITY_SEVERITY[sev],
                                     "precision": "medium" if any(f.get("tag") == "[ch]" for f in findings
                                                                  if f["rule"] == rid) else "high"}})
    results = []
    for f in findings:
        res = {"ruleId": f["rule"], "level": LEVEL[f["severity"]],
               "message": {"text": f["message"]},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"].replace("\\", "/")},
                                                   "region": {"startLine": int(f["line"])}}}],
               "partialFingerprints": {"containerHardening/v1": f["fingerprint"]},
               "properties": {"tag": f.get("tag"), "exposureHint": f.get("exposure_hint"),
                              "workload": f.get("workload"), "cis": f.get("cis"), "nsa": f.get("nsa"),
                              **{k: v for k, v in {
                                  "priority": f.get("priority"), "exposure": f.get("exposure"),
                                  "verdict": f.get("verdict"), "autonomy": f.get("autonomy"),
                                  "draft": f.get("draft"), "changeClass": f.get("change_class")}.items()
                                 if v is not None}}}
        if f.get("suppressed"):
            s = f["suppressed"]
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": f"{s['status']} by {s['owner']} until {s['expires']}: "
                                                     f"{s['reason']}"[:500]}]
        results.append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "container-hardening", "version": version,
                                         "informationUri": "https://www.cisecurity.org/benchmark/kubernetes", "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
