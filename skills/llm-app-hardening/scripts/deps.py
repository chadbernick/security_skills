#!/usr/bin/env python3
"""llm-app-hardening deps: known-vulnerable dependencies (OWASP LLM03:2025 supply chain) from a repo's lockfiles, checked against
OSV.dev, with CISA's Known Exploited Vulnerabilities list marking what attackers already use. Standard library.

Automated attackers fingerprint the framework and its version first, then fire public exploits for it, so an
unpatched 1-day in a dependency is often the fastest way in.

Network: this is the only stage that sends anything. It sends package names and versions (never source) to
api.osv.dev, and downloads the public KEV list from cisa.gov. Private package names are sent too unless they
match LAH_OSV_SKIP (a regex, e.g. '^@acme/'). --offline lists what would be checked and sends nothing.

Lockfiles: package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, requirements*.txt (== pins),
Pipfile.lock, poetry.lock, uv.lock, go.mod, composer.lock, Gemfile.lock, Cargo.lock, pom.xml and build.gradle
(literal versions only).

Usage
  deps.py --repo DIR [--format jsonl|md] [--out FILE] [--offline] [--max-vulns 2000]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan as S  # noqa: E402

CACHE = Path(os.environ.get("LAH_CACHE") or Path.home() / ".cache" / "llm-app-hardening")
OSV = "https://api.osv.dev/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"Content-Type": "application/json", "User-Agent": "llm-app-hardening"}
LOCKFILES = re.compile(r"^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements.*\.txt|"
                       r"Pipfile\.lock|poetry\.lock|uv\.lock|go\.mod|composer\.lock|Gemfile\.lock|Cargo\.lock|pom\.xml|"
                       r"build\.gradle(\.kts)?)$")
SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
RULE = S.DEPS_RULE


# ---------------------------------------------------------------- lockfile parsers
# Each returns [(ecosystem, name, version, line, dev)]; line is 1-based, dev is True for dev-only packages.

_KEY = re.compile(r'^\s*("[^"]+")\s*:|^\s*"name"\s*:\s*"([^"]+)"|^\s*name\s*=\s*"([^"]+)"')
_INDEX: list = [None, {}]  # [the lines list it was built from, the index]; one file at a time


def _index(lines: list[str]) -> dict[str, int]:
    """needle -> first line, built in one pass: a JSON key ("node_modules/x"), "name": "x", or name = "x".
    A large package-lock.json has tens of thousands of lines and thousands of packages, so a scan per package is
    quadratic; this is one pass per file."""
    if _INDEX[0] is not lines:  # identity, not id(): a freed list's id can be reused by the next file
        idx: dict[str, int] = {}
        for i, line in enumerate(lines, 1):
            m = _KEY.match(line)
            if not m:
                continue
            for needle in (m.group(1), m.group(2) and f'"name": "{m.group(2)}"', m.group(3) and f'name = "{m.group(3)}"'):
                if needle:
                    idx.setdefault(needle, i)
        _INDEX[:] = [lines, idx]
    return _INDEX[1]


def _line_of(lines: list[str], needle: str) -> int:
    hit = _index(lines).get(needle)
    if hit is None:  # spacing the index doesn't cover ("name":"x"): fall back to a scan
        hit = next((i for i, line in enumerate(lines, 1) if needle in line), 1)
    return hit


def _version_line(lines: list[str], start: int, limit: int = 80) -> int:
    """The "version" line of the npm lockfile stanza that starts at `start`, so diff mode sees a version bump."""
    for i in range(start, min(len(lines), start + limit)):
        if re.match(r'^\s*"version"\s*:', lines[i]):
            return i + 1
        if i > start - 1 and re.match(r'^\s*\}', lines[i]):
            break
    return start + 3


def _npm_lock(text, lines):
    d = json.loads(text)
    out = []
    if "packages" in d:
        for key, p in d["packages"].items():
            if not key or "version" not in p or p.get("link"):
                continue
            name = p.get("name") or key.rsplit("node_modules/", 1)[-1]
            at = _line_of(lines, f'"{key}"')
            out.append(("npm", name, p["version"], at, bool(p.get("dev")), _version_line(lines, at)))
    else:  # lockfile v1
        def walk(deps):
            for name, p in (deps or {}).items():
                if "version" in p and not str(p["version"]).startswith(("file:", "git", "http")):
                    out.append(("npm", name, p["version"], _line_of(lines, f'"{name}"'), bool(p.get("dev"))))
                walk(p.get("dependencies"))
        walk(d.get("dependencies"))
    return out


def _yarn_lock(text, lines):
    out, names, start = [], None, 0
    for i, line in enumerate(lines, 1):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            first = line.strip().rstrip(":").split(",")[0].strip().strip('"')
            names, start = first.rsplit("@", 1)[0] if first.count("@") > (1 if first.startswith("@") else 0) else first, i
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and names and start:
            out.append(("npm", names, m.group(1), start, False))
            names = None
    return out


def _pnpm_lock(text, lines):
    out, in_pkgs = [], False
    for i, line in enumerate(lines, 1):
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pkgs = line.startswith("packages")
            continue
        if re.match(r"^\S", line):
            in_pkgs = False
        if not in_pkgs:
            continue
        m = re.match(r"^  ['\"]?/?((?:@[^/@\s]+/)?[^/@\s(]+)[@/](\d[^()'\":\s]*)", line)
        if m:
            out.append(("npm", m.group(1), m.group(2), i, False))
    return out


def _requirements(text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([\w.!+-]+)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(3), i, False))
    return out


def _pipfile_lock(text, lines):
    d, out = json.loads(text), []
    for sect, dev in (("default", False), ("develop", True)):
        for name, p in (d.get(sect) or {}).items():
            v = str(p.get("version", "")).lstrip("=")
            if v:
                out.append(("PyPI", name, v, _line_of(lines, f'"{name}"'), dev))
    return out


def _toml_packages(eco):
    def parse(text, lines):
        import tomllib
        out = []
        for p in tomllib.loads(text).get("package", []):
            if p.get("name") and p.get("version") and (p.get("source") or {}).get("virtual") is None:
                dev = p.get("category") == "dev"
                out.append((eco, p["name"], str(p["version"]), _line_of(lines, f'name = "{p["name"]}"'), dev))
        return out
    return parse


def _go_mod(text, lines):
    out, block = [], False
    for i, line in enumerate(lines, 1):
        s = line.split("//")[0].strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?([\w.-]+\.[\w.-]+/\S+)\s+(v\S+)$", s) if (block or s.startswith("require ")) \
            else None
        if m:
            out.append(("Go", m.group(1), m.group(2).removeprefix("v"), i, False))  # OSV records Go without v
    return out


def _composer_lock(text, lines):
    d, out = json.loads(text), []
    for sect, dev in (("packages", False), ("packages-dev", True)):
        for p in d.get(sect) or []:
            if p.get("name") and p.get("version"):
                out.append(("Packagist", p["name"], str(p["version"]).lstrip("v"),
                            _line_of(lines, f'"name": "{p["name"]}"'), dev))
    return out


def _gemfile_lock(text, lines):
    out, in_specs = [], False
    for i, line in enumerate(lines, 1):
        if line.strip() == "specs:":
            in_specs = True
            continue
        if not line.startswith(" "):
            in_specs = False
        m = re.match(r"^    ([\w.-]+) \(([\w.]+)(?:-[\w-]+)?\)$", line) if in_specs else None
        if m:
            out.append(("RubyGems", m.group(1), m.group(2), i, False))
    return out


def _pom(text, lines):
    out = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        body = m.group(1)
        g, a, v = (re.search(rf"<{k}>\s*([^<\s]+)\s*</{k}>", body) for k in ("groupId", "artifactId", "version"))
        if g and a and v and "${" not in v.group(1):
            scope = re.search(r"<scope>\s*test\s*</scope>", body)
            line = text.count("\n", 0, m.start()) + 1
            out.append(("Maven", f"{g.group(1)}:{a.group(1)}", v.group(1), line, bool(scope)))
    return out


def _gradle(text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        for m in re.finditer(r"[\"']([\w.-]+):([\w.-]+):(\d[\w.-]*)[\"']", line):
            dev = bool(re.match(r"\s*test", line))
            out.append(("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), i, dev))
    return out


PARSERS = {"package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
           "pnpm-lock.yaml": _pnpm_lock, "Pipfile.lock": _pipfile_lock, "poetry.lock": _toml_packages("PyPI"),
           "uv.lock": _toml_packages("PyPI"), "go.mod": _go_mod, "composer.lock": _composer_lock,
           "Gemfile.lock": _gemfile_lock, "Cargo.lock": _toml_packages("crates.io"), "pom.xml": _pom,
           "build.gradle": _gradle, "build.gradle.kts": _gradle}


def packages(root: Path) -> tuple[list[dict], list[str]]:
    """Every pinned package in the repo's lockfiles, and the lockfiles that couldn't be parsed."""
    root = root.resolve()
    pkgs, bad = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in S.SKIP_DIRS)
        for fn in sorted(filenames):
            if not LOCKFILES.match(fn):
                continue
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            parse = _requirements if fn.endswith(".txt") else PARSERS[fn]
            try:
                text = p.read_text(errors="ignore")
                rows = parse(text, text.split("\n"))
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                bad.append(f"{rel}: {type(e).__name__}")
                continue
            seen = set()
            for row in rows:
                eco, name, version, line, dev = row[:5]
                end = row[5] if len(row) > 5 else line + 3
                if (eco, name, version) in seen:
                    continue
                seen.add((eco, name, version))
                pkgs.append({"ecosystem": eco, "name": name, "version": version, "file": rel, "line": line,
                             "end_line": max(end, line), "dev": dev})
    return pkgs, bad


# ---------------------------------------------------------------- OSV and KEV

def _post(url, body, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _cached(name: str, max_age: int, fetch):
    p = CACHE / name
    try:
        if p.exists() and dt.datetime.now().timestamp() - p.stat().st_mtime < max_age:
            return json.loads(p.read_text())
    except (OSError, ValueError):
        pass
    data = fetch()
    CACHE.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data))
    return data


def osv_ids(pkgs: list[dict]) -> list[list[str]]:
    """OSV ids per package, in order (querybatch, 1000 per request)."""
    out = []
    for k in range(0, len(pkgs), 1000):
        chunk = pkgs[k:k + 1000]
        res = _post(f"{OSV}/querybatch", {"queries": [{"package": {"ecosystem": p["ecosystem"], "name": p["name"]},
                                                        "version": p["version"]} for p in chunk]})
        out += [[v["id"] for v in (r.get("vulns") or [])] for r in res.get("results", [{}] * len(chunk))]
    return out


def osv_vuln(vid: str) -> dict:
    def fetch():
        with urllib.request.urlopen(urllib.request.Request(f"{OSV}/vulns/{vid}", headers=UA), timeout=30) as r:
            v = json.loads(r.read())
        return {"id": v.get("id"), "summary": (v.get("summary") or v.get("details") or "")[:300],
                "aliases": v.get("aliases") or [], "severity": (v.get("database_specific") or {}).get("severity"),
                "cvss": [s.get("score") for s in v.get("severity") or []],
                "fixed": sorted({e["fixed"] for a in v.get("affected") or [] for r in a.get("ranges") or []
                                 for e in r.get("events") or [] if "fixed" in e})}
    return _cached(f"osv-vuln-{re.sub(r'[^A-Za-z0-9._-]', '_', vid)}.json", 7 * 86400, fetch)


def _safe_vuln(vid: str) -> dict | None:
    try:
        return osv_vuln(vid)
    except (OSError, ValueError):
        return None


def kev_cves() -> set[str]:
    def fetch():
        with urllib.request.urlopen(urllib.request.Request(KEV_URL, headers=UA), timeout=60) as r:
            return sorted({v["cveID"] for v in json.loads(r.read()).get("vulnerabilities", [])})
    return set(_cached("kev.json", 86400, fetch))


def _severity(v: dict, kev: bool) -> str:
    if kev or v["id"].startswith("MAL-"):
        return "critical"
    if v.get("severity") in SEV:
        return SEV[v["severity"]]
    for s in v.get("cvss") or []:  # a CVSS vector with no GHSA label: rate by its impact metrics
        if s and "/C:H" in s and "/I:H" in s and "/AV:N" in s:
            return "critical" if "/PR:N" in s else "high"
        if s and ("/C:H" in s or "/I:H" in s):
            return "high"
    return "medium"


def check(root: Path, max_vulns: int = 2000) -> tuple[list[dict], list[str]]:
    """Findings in scan.py's shape, one per advisory per package version, and notes for the report."""
    pkgs, bad = packages(root)
    notes = [f"lockfile not parsed: {b}" for b in bad]
    skip = os.environ.get("LAH_OSV_SKIP")
    if skip:
        rx = re.compile(skip)
        kept = [p for p in pkgs if not rx.search(p["name"])]
        notes.append(f"{len(pkgs) - len(kept)} package(s) matching LAH_OSV_SKIP not sent to OSV")
        pkgs = kept
    if not pkgs:
        return [], notes + ["no pinned dependencies found in lockfiles"]
    ids = osv_ids(pkgs)
    try:
        kev = kev_cves()
    except OSError as e:
        kev = set()
        notes.append(f"CISA KEV list unavailable ({type(e).__name__}); exploited-in-the-wild isn't marked")
    details, findings = {}, []
    wanted = sorted({v for vids in ids for v in vids})
    if len(wanted) > max_vulns:
        notes.append(f"{len(wanted)} advisories; details fetched for the first {max_vulns} only (--max-vulns)")
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as pool:
        for vid, v in zip(wanted[:max_vulns], pool.map(_safe_vuln, wanted[:max_vulns])):
            if v:
                details[vid] = v
    for p, vids in zip(pkgs, ids):
        done = set()  # one finding per vulnerability even when OSV lists it under several ids (GHSA, GO-, PYSEC)
        for vid in vids:
            if vid in done:
                continue
            v = details.get(vid) or {"id": vid, "summary": "(details not fetched)", "aliases": [],
                                     "severity": None, "cvss": [], "fixed": []}
            same = {vid, *v["aliases"]}
            done |= same
            cves = sorted(a for a in same if a.startswith("CVE-"))
            in_kev = bool(kev & set(cves))
            sev = _severity(v, in_kev)
            fixed = ", ".join(v["fixed"][:3]) or "no fixed version listed"
            label = vid + (f" ({', '.join(cves[:2])})" if cves else "")
            f = {"rule": RULE["id"], "owasp_llm": ["LLM03:2025"], "owasp_agentic": ["ASI04:2026"], "cwe": "CWE-1395",
                 "severity": sev,
                 "file": p["file"], "line": p["line"], "end_line": p["end_line"],
                 "message": f"{p['name']} {p['version']}: {label}{' [CISA KEV: exploited in the wild]' if in_kev else ''}"
                            f": {v['summary']} Fixed in: {fixed}.",
                 "cookbook": "dependencies", "snippet": f"{p['name']} {p['version']}", "tag": "[osv]",
                 "fingerprint": S.fingerprint(RULE["id"], p["file"], f"{p['ecosystem']}:{p['name']}@{p['version']}:"
                                                                      f"{min(same)}"),
                 "exposure_hint": "dev_only" if p["dev"] else None, "package": p["name"], "version": p["version"],
                 "ecosystem": p["ecosystem"], "advisory": vid, "aliases": sorted(same - {vid}), "kev": in_kev,
                 "fixed": v["fixed"][:5], **PLAN_FIELDS}
            findings.append(f)
    findings.sort(key=lambda f: (-S.SEV_ORDER[f["severity"]], not f["kev"], f["file"], f["line"]))
    notes.insert(0, f"OSV: {len(pkgs)} pinned package(s) checked, {len(findings)} advisory finding(s), "
                    f"{sum(f['kev'] for f in findings)} on the CISA KEV list")
    return findings, notes


# remediation-plan/v1 fields: a version change needs a person (upgrade risk, lockfile, tests). This skill computes
# no pin edit; cve-triage's own plan does, and its auto-remediation path is the one to use for the upgrade
PLAN_FIELDS = {"autonomy": "human", "draft": "agent", "change_class": "dependency",
               "autonomy_reason": "a package upgrade: run cve-triage for the exact pin edit or package-manager command"}


def from_cve_triage(root: Path, path: str | Path) -> tuple[list[dict], list[str]]:
    """Dependency findings from a cve-triage scan (its JSONL records) instead of this skill's own OSV call: the same
    finding shape and fingerprint as check(), with cve-triage's priority, KEV, EPSS and fixed versions. Reads local
    files only. Severity follows cve-triage's decision tier (its threat priority when the scan wasn't profiled):
    P0 critical, P1 high, P2 medium, P3 low, so REPORT's computed priority equals cve-triage's (report.py ranks these
    as reachable by anyone, cve-triage having already weighed exploitation and exposure)."""
    root = root.resolve()
    notes, out, skipped = [], [], {"other": 0, "image": 0, "missing": 0}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError as e:
        raise SystemExit(f"error: can't read the cve-triage scan {path}: {type(e).__name__}")
    recs = []
    for i, ln in enumerate(lines, 1):
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
        except ValueError:
            raise SystemExit(f"error: {path}:{i} is not a JSON line (cve-triage scan --format jsonl --out FILE)")
        if isinstance(r, dict) and r.get("name") and r.get("vuln_id"):
            recs.append(r)
    pkgs, _ = packages(root)
    at = {(p["file"], p["ecosystem"], p["name"].lower(), p["version"]): p for p in pkgs}
    sev_of = {"P0": "critical", "P1": "high", "P2": "medium", "P3": "low"}
    for r in recs:
        mans = r.get("manifests") or ([r["manifest"]] if r.get("manifest") else [])
        for m in mans:
            m = str(m)
            if ":" in m.split("/")[0] or "/" not in m:  # trivy:<image>, sbom:<file>, host:...
                skipped["image"] += 1
                continue
            repo_name, rel = m.split("/", 1)
            if repo_name != root.name:
                skipped["other"] += 1
                continue
            if not (root / rel).is_file() or ".." in Path(rel).parts:
                skipped["missing"] += 1
                continue
            eco, name, version = str(r.get("ecosystem") or ""), str(r["name"]), str(r.get("version") or "")
            p = at.get((rel, eco, name.lower(), version))
            vid = str(r["vuln_id"])
            same = {vid, *[str(a) for a in r.get("aliases") or []]} | ({str(r["cve"])} if r.get("cve") else set())
            cves = sorted(a for a in same if a.startswith("CVE-"))
            tier = r.get("decision_tier") or r.get("priority") or "P3"
            sev = "critical" if r.get("malicious") else sev_of.get(tier, "medium")
            kev = bool(r.get("kev"))
            fixed = [str(x) for x in r.get("fixed") or []][:5]
            epss = r.get("epss")
            label = vid + (f" ({', '.join(c for c in cves[:2] if c != vid)})" if [c for c in cves if c != vid] else "")
            scope = (r.get("scopes") or {}).get(m) or r.get("scope")
            out.append({
                "rule": RULE["id"], "owasp_llm": ["LLM03:2025"], "owasp_agentic": ["ASI04:2026"], "cwe": "CWE-1395",
                "severity": sev, "file": rel, "line": p["line"] if p else 1, "end_line": p["end_line"] if p else 1,
                "message": f"{name} {version}: {label}{' [CISA KEV: exploited in the wild]' if kev else ''}"
                           f"{' [malicious package]' if r.get('malicious') else ''}: cve-triage {tier}"
                           + (f" (threat {r.get('priority')})" if r.get("decision_tier") else "")
                           + (f", EPSS {float(epss):.2f}" if isinstance(epss, (int, float)) else "")
                           + f". Fixed in: {r.get('fix_version') or ', '.join(fixed[:3]) or 'no fixed version listed'}.",
                "cookbook": "dependencies", "snippet": f"{name} {version}", "tag": "[cve-triage]",
                "fingerprint": S.fingerprint(RULE["id"], rel, f"{eco}:{name}@{version}:{min(same)}"),
                "exposure_hint": "dev_only" if scope == "dev" else None, "package": name, "version": version,
                "ecosystem": eco, "advisory": vid, "aliases": sorted(same - {vid}), "kev": kev, "fixed": fixed,
                **PLAN_FIELDS,
                "cve_triage": {k: r.get(k) for k in ("priority", "decision_tier", "epss", "epss_percentile", "kev_due",
                                                     "kev_ransomware", "fix_version", "malicious", "due", "overdue",
                                                     "sla_days", "decision_sla_days") if r.get(k) is not None}})
    S.number_repeats(out)  # two records with the same package, file and id stay apart
    out.sort(key=lambda f: (-S.SEV_ORDER[f["severity"]], not f["kev"], f["file"], f["line"]))
    notes.append(f"cve-triage: {len(recs)} record(s) read from {Path(path).name}, {len(out)} dependency finding(s) "
                 f"in {root.name}, {sum(f['kev'] for f in out)} on the CISA KEV list; OSV not queried")
    if skipped["other"] or skipped["image"] or skipped["missing"]:
        notes.append(f"cve-triage records left out: {skipped['other']} for other repos, {skipped['image']} for "
                     f"images, SBOMs or the host, {skipped['missing']} whose manifest isn't in this checkout")
    return out, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--format", choices=["jsonl", "md"], default="jsonl")
    ap.add_argument("--out")
    ap.add_argument("--offline", action="store_true", help="list the packages that would be checked; send nothing")
    ap.add_argument("--max-vulns", type=int, default=2000, help="cap on advisory detail lookups")
    a = ap.parse_args(argv)
    root = Path(a.repo)
    if a.offline:
        pkgs, bad = packages(root)
        by = {}
        for p in pkgs:
            by.setdefault(p["file"], []).append(p)
        text = "".join(f"{f}: {len(ps)} package(s) ({sum(p['dev'] for p in ps)} dev)\n" for f, ps in by.items())
        text += "".join(f"not parsed: {b}\n" for b in bad)
        sys.stdout.write(text or "no lockfiles found\n")
        return 0
    try:
        findings, notes = check(root, a.max_vulns)
    except OSError as e:
        print(f"error: OSV.dev unreachable ({e}); rerun online, or use --offline to list packages", file=sys.stderr)
        return 1
    if a.format == "md":
        text = "# Vulnerable dependencies\n\n" + "".join(f"- {n}\n" for n in notes) + "\n" + "".join(
            f"- **{f['severity']}** `{f['file']}:{f['line']}` {f['message']}\n" for f in findings)
    else:
        text = "".join(json.dumps(f) + "\n" for f in findings)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out} ({len(findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for n in notes:
        print(f"info: {n}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
