#!/usr/bin/env python3
"""container-hardening tools: vet, install with consent, and run companion scanners. Standard library only.

scan.py is the zero-dependency baseline. These add depth: hadolint (Dockerfile AST rules and shellcheck on RUN),
checkov (hundreds of Kubernetes, Helm, Kustomize and Dockerfile policies) and grype (known CVEs in a built
image's OS and language packages, opt-in per image). All are optional, and a scanner is itself a supply-chain
risk: Trivy's release channel shipped a credential stealer in March 2026 (GHSA-69fq-xp46-6x23: trivy 0.69.4,
trivy-action before 0.35.0, setup-trivy before 0.2.6), so a tool runs only when it passes vetting:

  * installed from Homebrew's homebrew/core (built from source on Homebrew's CI), or a binary the user verified
    and pinned by SHA-256 with `tools.py doctor --trust PATH`, or listed in the pipeline's tools lock;
  * no third-party Homebrew formula with the same name installed (it could shadow the real one);
  * not a known-compromised version (KNOWN_BAD);
  * no OSV advisory against its own version (checked online, cached for a day; skipped with --offline).

doctor also vets Trivy when it's installed, even though this skill doesn't run it: a compromised Trivy on the
machine is a STOP whatever scanner you use.

Installing is never automatic: `tools.py doctor --install` runs `brew install --formula homebrew/core/<name>` for
the missing tools after the user has said yes. It never pipes a script into a shell or adds a tap.

What each tool sends off the machine is in NETWORK and printed by doctor. Source never leaves: hadolint is
local, checkov runs with --skip-download (no policy download, no platform API), grype downloads its
vulnerability database from grype.anchore.io and reads the image from the local Docker daemon.

Linux CI and containers (no Homebrew): pin the binaries baked into the CI image in a tools lock file, written
once on the image build with `tools.py lock --out tools-lock.json` after verifying each download against the
vendor's signature or checksums, and point CH_TOOLS_LOCK at it. CH_TRUSTED_SHA256="hadolint=<hex>,grype=<hex>"
does the same inline. The lock must come from the pipeline, never from the repo being scanned. For checkov (pip)
the hash covers the entry script only, so install it with `pip install --require-hashes` into a dedicated venv.

Usage
  tools.py doctor [--install] [--trust PATH] [--offline]
  tools.py lock --out FILE
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

CACHE = Path(os.environ.get("CH_CACHE") or Path.home() / ".cache" / "container-hardening")
STATE = CACHE / "tools.json"
OFFLINE = False

TOOLS = {
    "hadolint": {"formula": "hadolint", "osv": ("Hackage", "hadolint"), "version_args": ["--version"],
                 "why": "Dockerfile AST rules plus shellcheck on every RUN"},
    "checkov": {"formula": "checkov", "osv": ("PyPI", "checkov"), "version_args": ["--version"],
                "why": "Kubernetes, Helm, Kustomize and Dockerfile policies (CKV_K8S_*, CKV_DOCKER_*)"},
    "grype": {"formula": "grype", "osv": ("Go", "github.com/anchore/grype"), "version_args": ["version"],
              "why": "known CVEs in a built image's OS and language packages (only with --image)"},
    "trivy": {"formula": "trivy", "osv": ("Go", "github.com/aquasecurity/trivy"), "version_args": ["--version"],
              "why": "vetted only (not run): a compromised Trivy on this machine is a STOP", "vet_only": True},
}
KNOWN_BAD: dict[str, dict[str, str]] = {
    "trivy": {"0.69.4": "GHSA-69fq-xp46-6x23, the March 2026 release-channel compromise (credential stealer)"},
}
NETWORK = {
    "hadolint": "none",
    "checkov": "none (run with --skip-download; no Prisma Cloud API key is ever passed)",
    "grype": "downloads its vulnerability database from grype.anchore.io (about once a day); reads images from "
             "the local Docker daemon, or pulls from the registry if the image isn't local",
    "trivy": "not run by this skill",
}
BREW_ENV = {"HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1"}
QUIET_ENV = {**BREW_ENV, "BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false",
             "GRYPE_CHECK_FOR_APP_UPDATE": "false", "LOG_LEVEL": "ERROR"}

def _run(argv, timeout=600, cwd=None, env=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                           env={**os.environ, **(QUIET_ENV if env is None else env)})
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def load_lock() -> dict[str, set[str]]:
    """tool name -> trusted SHA-256 digests, from CH_TOOLS_LOCK (a file) and CH_TRUSTED_SHA256 (inline)."""
    out: dict[str, set[str]] = {}
    path = os.environ.get("CH_TOOLS_LOCK")
    if path:
        try:
            for name, t in (json.loads(Path(path).read_text()).get("tools") or {}).items():
                digests = t.get("sha256") or []
                out.setdefault(name, set()).update([digests] if isinstance(digests, str) else digests)
        except (OSError, ValueError, AttributeError) as e:
            raise SystemExit(f"error: CH_TOOLS_LOCK={path} unreadable ({type(e).__name__}); fix it or unset it")
    for item in filter(None, (os.environ.get("CH_TRUSTED_SHA256") or "").split(",")):
        name, _, digest = item.strip().partition("=")
        if re.fullmatch(r"[0-9a-f]{64}", digest.strip().lower()):
            out.setdefault(name.strip(), set()).add(digest.strip().lower())
    return {k: {d.lower() for d in v} for k, v in out.items() if k in TOOLS}


def save_state(d: dict):
    CACHE.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(d, indent=2))


def sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- Homebrew

def brew() -> str | None:
    return shutil.which("brew")


_BREW: dict = {}


def brew_info(formula: str) -> dict | None:
    b = brew()
    if not b:
        return None
    if formula not in _BREW:
        code, out, _ = _run([b, "info", "--json=v2", "--formula", formula], timeout=60)
        info = None
        if code == 0:
            try:
                f = json.loads(out)["formulae"][0]
                inst = f.get("installed") or []
                info = {"tap": f.get("tap"), "installed": inst[-1]["version"] if inst else None,
                        "prefix": _run([b, "--prefix"], 10)[1].strip()}
            except (ValueError, KeyError, IndexError):
                info = None
        _BREW[formula] = info
    return _BREW[formula]


def shadowing(name: str) -> list[str]:
    b = brew()
    if not b:
        return []
    code, out, _ = _run([b, "list", "--formula", "--full-name"], timeout=30)
    return [x for x in out.split() if x.endswith("/" + name) and not x.startswith("homebrew/")] if code == 0 else []


# ---------------------------------------------------------------- vetting

def osv_self_check(name: str, version: str) -> list[str]:
    """OSV advisories against this tool's own version. Cached for a day."""
    eco, pkg = TOOLS[name]["osv"]
    key = CACHE / f"osv-{name}-{version}.json"
    try:
        if key.exists() and (dt.datetime.now().timestamp() - key.stat().st_mtime) < 86400:
            return json.loads(key.read_text())
    except (OSError, ValueError):
        pass
    body = json.dumps({"package": {"ecosystem": eco, "name": pkg}, "version": version}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                 headers={"Content-Type": "application/json", "User-Agent": "container-hardening"})
    with urllib.request.urlopen(req, timeout=20) as r:
        ids = sorted(v["id"] for v in json.loads(r.read()).get("vulns", []))
    CACHE.mkdir(parents=True, exist_ok=True)
    key.write_text(json.dumps(ids))
    return ids


def _version(out: str) -> str | None:
    m = re.search(r"v?(\d+\.\d+\.\d+)", out or "")
    return m.group(1) if m else None


def vet(name: str, state: dict | None = None, check_osv: bool = True) -> dict:
    """Whether `name` may run. Never executes a binary that isn't from a trusted channel."""
    state = state if state is not None else load_state()
    path = shutil.which(name)
    r = {"tool": name, "path": path, "version": None, "channel": None, "ok": False, "problems": [], "notes": []}
    if not path:
        r["problems"].append("not installed")
        return r
    real = os.path.realpath(path)
    bi = brew_info(TOOLS[name]["formula"])
    prefix = os.path.realpath((bi or {}).get("prefix") or "/nonexistent")
    if bi and bi.get("installed") and real.startswith(prefix + os.sep):
        r["version"], r["channel"] = bi["installed"].split("_")[0], f"homebrew ({bi.get('tap')})"
        if bi.get("tap") != "homebrew/core":
            r["problems"].append(f"installed from tap {bi.get('tap')}, not homebrew/core")
    else:
        pinned = (state.get("trusted") or {}).get(real)
        locked = load_lock().get(name, set())
        digest = sha256(real) if pinned or locked else None
        if (pinned and pinned.get("sha256") == digest) or digest in locked:
            r["channel"] = "pinned by tools.py doctor --trust" if pinned and pinned.get("sha256") == digest else \
                "pinned by the tools lock (CH_TOOLS_LOCK / CH_TRUSTED_SHA256)"
            code, out, err = _run([real, *TOOLS[name]["version_args"]], timeout=30)
            r["version"] = _version(out or err) if code == 0 else None
        else:
            r["channel"] = "unmanaged"
            r["problems"].append("not from a trusted channel: install it with `tools.py doctor --install` "
                                 "(homebrew/core), or verify the download and pin it with `tools.py doctor --trust "
                                 f"{real}`" + (" (its SHA-256 changed since it was pinned)" if pinned else "") +
                                 (" (its SHA-256 isn't in the tools lock)" if locked else ""))
    for sh in shadowing(TOOLS[name]["formula"]):
        r["problems"].append(f"a third-party formula with the same name is installed: {sh}")
    bad = KNOWN_BAD.get(name, {}).get(r["version"] or "")
    if bad:
        r["problems"].insert(0, f"KNOWN COMPROMISED VERSION {r['version']}: {bad}. Don't run it")
        r["compromised"] = True
    if check_osv and not OFFLINE and r["version"]:
        try:
            adv = osv_self_check(name, r["version"])
        except Exception as e:  # network or API trouble: say so, don't block
            r["notes"].append(f"OSV self-check failed ({type(e).__name__}); rerun doctor online")
            adv = []
        mal = [a for a in adv if a.startswith("MAL-")]
        if mal:
            r["problems"].insert(0, f"OSV lists {name} {r['version']} as malicious: {', '.join(mal)}")
            r["compromised"] = True
        elif adv:
            r["notes"].append(f"OSV advisories against {name} {r['version']}: {', '.join(adv[:6])}; upgrade it")
    r["ok"] = not r["problems"]
    return r


_RUNNABLE: dict = {}


def runnable(name: str) -> dict | None:
    if name not in _RUNNABLE:
        v = vet(name)
        _RUNNABLE[name] = v if v["ok"] else None
    return _RUNNABLE[name]


# ---------------------------------------------------------------- running and normalizing

SEV_MAP = {"ERROR": "medium", "WARNING": "low", "INFO": "low", "STYLE": "low", "CRITICAL": "critical", "HIGH": "high",
           "MEDIUM": "medium", "LOW": "low", "NEGLIGIBLE": "low", "UNKNOWN": "low"}
CWE_RX = re.compile(r"CWE-(\d+)")
# the overlap with scan.py's rules, so a weakness two scanners agree on is reported once (also_found_by)
HADOLINT_CWE = {"DL3002": ("CWE-250", "high"), "DL3006": ("CWE-1357", "medium"), "DL3007": ("CWE-1357", "medium"),
                "DL3004": ("CWE-250", "medium"), "DL3020": (None, "low"), "DL4006": (None, "low")}
CHECKOV_CWE = {"CKV_K8S_16": ("CWE-250", "critical"), "CKV_K8S_17": ("CWE-653", "high"),
               "CKV_K8S_18": ("CWE-653", "high"), "CKV_K8S_19": ("CWE-653", "high"),
               "CKV_K8S_20": ("CWE-269", "medium"), "CKV_K8S_22": ("CWE-732", "low"), "CKV_K8S_23": ("CWE-250", "medium"),
               "CKV_K8S_25": ("CWE-250", "high"), "CKV_K8S_27": ("CWE-668", "critical"),
               "CKV_K8S_28": ("CWE-250", "medium"), "CKV_K8S_31": ("CWE-693", "medium"),
               "CKV_K8S_37": ("CWE-250", "medium"), "CKV_K8S_38": ("CWE-522", "medium"),
               "CKV_K8S_39": ("CWE-250", "high"), "CKV_K8S_14": ("CWE-1357", "medium"),
               "CKV_K8S_43": ("CWE-1357", "low"), "CKV_K8S_13": ("CWE-770", "low"), "CKV_K8S_35": ("CWE-798", "medium"),
               "CKV_K8S_155": ("CWE-269", "high"), "CKV_K8S_156": ("CWE-269", "high"), "CKV_K8S_157": ("CWE-269", "high"),
               "CKV_K8S_49": ("CWE-269", "high"), "CKV2_K8S_5": ("CWE-269", "high"),
               "CKV_DOCKER_3": ("CWE-250", "high"), "CKV_DOCKER_7": ("CWE-1357", "medium"),
               "CKV_DOCKER_8": ("CWE-250", "high")}
RULE_META = [{"id": "image-vulnerability", "cwe": "CWE-1395", "severity": "high", "cookbook": "images", "cis": [],
              "nsa": "NSA-K8s: Building secure container images",
              "message": "a package in the built image has a known vulnerability (grype); CISA KEV entries are "
                         "exploited in the wild"}]


def _finding(tool, rule, severity, rel, line, message, cwe=None, span=None, **extra):
    import scan as S
    import ch_rules as R
    f = {"rule": f"{tool}:{rule}"[:120], "severity": severity, "cwe": cwe, "cis": [], "nsa": None, "file": rel,
         "line": int(line or 1), "subject": rule, "message": R.redact(message)[:400], "cookbook": "triage",
         "snippet": "", "tag": f"[{tool}]", "kind": "tool",
         "fingerprint": S.fingerprint(f"{tool}:{rule}", rel, message)}
    hint = R.path_hint(rel)
    if hint:
        f["exposure_hint"] = hint
    if span:
        f["span"] = [int(span[0]), int(span[1])]
    f.update(extra)
    return f


def fingerprint_by_source(root: Path, fs: list[dict]) -> list[dict]:
    """Tools repeat one message per hit, so fingerprint on the flagged line's code and number repeats."""
    import scan as S
    root = Path(root).resolve()
    cache: dict = {}
    for f in fs:
        if f.get("kind") == "image":
            continue
        if f["file"] not in cache:
            p = (root / f["file"]).resolve()
            try:
                cache[f["file"]] = p.read_text(errors="ignore").splitlines() if p.is_relative_to(root) else []
            except OSError:
                cache[f["file"]] = []
        lines = cache[f["file"]]
        code = lines[f["line"] - 1] if 0 < f["line"] <= len(lines) else f["message"]
        f["fingerprint"] = S.fingerprint(f["rule"], f["file"], code)
    return S.number_repeats(fs)


def run_hadolint(repo: Path, files: list[Path] | None = None, dockerfiles=()) -> list[dict]:
    t = runnable("hadolint")
    if not t:
        return []
    targets = [Path(f) for f in files] if files is not None else [repo / d for d in dockerfiles]
    targets = [p for p in targets if p.is_file()]
    res = []
    for p in targets:
        code, out, err = _run([t["path"], "--no-color", "-f", "json", "--", str(p)], timeout=120, cwd=str(repo))
        try:
            data = json.loads(out or "[]")
        except ValueError:
            raise RuntimeError(f"hadolint produced no JSON for {p.name} (exit {code}): {err.strip()[:200]}")
        rel = os.path.relpath(p, repo).replace(os.sep, "/")
        for r in data:
            cid = str(r.get("code") or "rule")
            cwe, sev = HADOLINT_CWE.get(cid, (None, SEV_MAP.get(str(r.get("level", "")).upper(), "low")))
            res.append(_finding("hadolint", cid, sev, rel, r.get("line"), f"{cid}: {r.get('message', '')}", cwe))
    return res


def run_checkov(repo: Path, files: list[Path] | None = None) -> list[dict]:
    t = runnable("checkov")
    if not t:
        return []
    args = [t["path"], "--framework", "kubernetes", "dockerfile", "--skip-download", "--quiet", "--compact",
            "-o", "json", "--soft-fail", "--skip-results-upload"]
    if files is not None:
        files = [f for f in files if Path(f).is_file()]
        if not files:
            return []
        for f in files:
            args += ["-f", os.path.relpath(f, repo)]
    else:
        args += ["-d", "."]
    code, out, err = _run(args, timeout=1800, cwd=str(repo))
    try:
        data = json.loads(out or "[]")
    except ValueError:
        raise RuntimeError(f"checkov produced no JSON (exit {code}): {err.strip()[:200]}")
    reports = data if isinstance(data, list) else [data]
    res = []
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for r in (rep.get("results") or {}).get("failed_checks") or []:
            cid = str(r.get("check_id") or "rule")
            cwe, sev = CHECKOV_CWE.get(cid, (None, SEV_MAP.get(str(r.get("severity") or "").upper(), "medium")))
            rng = r.get("file_line_range") or [1, 1]
            rel = os.path.normpath(str(r.get("file_path") or "").lstrip("/")).replace(os.sep, "/")
            res.append(_finding("checkov", cid, sev, rel, rng[0], f"{cid}: {r.get('check_name', '')} "
                                f"({r.get('resource', '')})", cwe, span=rng))
    return res


# ---------------------------------------------------------------- images (grype + CISA KEV)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def kev_ids() -> set[str]:
    """CVE IDs on CISA's Known Exploited Vulnerabilities list, cached for a day. Empty when offline."""
    key = CACHE / "kev.json"
    try:
        if key.exists() and (dt.datetime.now().timestamp() - key.stat().st_mtime) < 86400:
            return set(json.loads(key.read_text()))
    except (OSError, ValueError):
        pass
    if OFFLINE:
        return set()
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "container-hardening"})
    with urllib.request.urlopen(req, timeout=30) as r:
        ids = sorted({v["cveID"] for v in json.loads(r.read()).get("vulnerabilities", [])})
    CACHE.mkdir(parents=True, exist_ok=True)
    key.write_text(json.dumps(ids))
    return set(ids)


SAFE_IMAGE = re.compile(r"^(docker:|docker-archive:|oci-archive:|oci-dir:|registry:|podman:)?[\w./:@+-]+$")


def image_location(ref: str, invs) -> tuple[str, int]:
    """Where the repo refers to this image (a Compose image: or a Kubernetes container image), else the ref."""
    base = re.sub(r"^(docker|registry|podman):", "", ref)
    for inv in invs or []:
        for cs in inv.services:
            if str(cs.svc.get("image") or "") == base:
                return cs.file, cs.svc.lc.get("image", cs.line)
        import ch_rules as R
        for o in inv.k8s:
            spec = R.pod_spec(o)
            for _, c in R.containers(spec) if isinstance(spec, dict) else []:
                if str(c.get("image") or "") == base:
                    return o.file, c.lc.get("image", o.line)
    return f"image:{base}", 1


def run_grype(ref: str, invs=None) -> tuple[list[dict], str]:
    t = runnable("grype")
    if not t:
        return [], "grype: not run (not installed or not vetted; see tools.py doctor)"
    if ref.startswith("-") or not SAFE_IMAGE.match(ref) or ref.startswith(("dir:", "file:", "sbom:")):
        return [], f"grype: refused image reference {ref!r} (give an image name, digest or archive)"
    code, out, err = _run([t["path"], ref, "-o", "json", "-q"], timeout=1800)
    try:
        data = json.loads(out or "{}")
    except ValueError:
        return [], f"grype failed on {ref} (exit {code}): {err.strip()[:200]}"
    try:
        kev = kev_ids()
    except Exception as e:  # network trouble: say so, keep going
        kev = set()
        err_note = f" (CISA KEV list unavailable: {type(e).__name__})"
    else:
        err_note = ""
    rel, line = image_location(ref, invs)
    res, low = [], 0
    for m in data.get("matches") or []:
        v = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        ids = {v.get("id")} | {x.get("id") for x in m.get("relatedVulnerabilities") or []}
        cves = sorted(i for i in ids if i and i.startswith("CVE-"))
        is_kev = any(c in kev for c in cves)
        sev = SEV_MAP.get(str(v.get("severity") or "").upper(), "low")
        if sev in ("low", "medium") and not is_kev:
            low += 1
            continue
        fixed = ", ".join((v.get("fix") or {}).get("versions") or []) or None
        msg = (f"{art.get('name')} {art.get('version')} ({art.get('type')}) in {ref}: {v.get('id')}"
               + (f" ({', '.join(cves)})" if cves and v.get("id") not in cves else "")
               + (" — on CISA's KEV list, exploited in the wild" if is_kev else "")
               + (f"; fixed in {fixed}" if fixed else "; no fix released"))
        res.append({"rule": "image-vulnerability", "severity": "critical" if is_kev and sev == "high" else sev,
                    "cwe": "CWE-1395", "cis": [], "nsa": RULE_META[0]["nsa"], "file": rel, "line": line,
                    "subject": f"{art.get('name')}@{art.get('version')}", "message": msg, "cookbook": "images",
                    "snippet": "", "tag": "[grype]", "kind": "image", "image": ref, "package": art.get("name"),
                    "version": art.get("version"), "advisory": v.get("id"), "aliases": cves, "kev": is_kev,
                    "fixed": fixed, "fingerprint": __import__("scan").fingerprint(
                        "image-vulnerability", ref, f"{art.get('name')}|{v.get('id')}")})
    note = (f"grype {t['version']}: {len(res)} high/critical or KEV finding(s) in {ref}, {low} lower-severity "
            f"not listed{err_note}")
    return res, note


# ---------------------------------------------------------------- merge and run

def _cwe_num(c):
    m = CWE_RX.search(str(c or ""))
    return int(m.group(1)) if m else None


def _source(f: dict) -> str:
    return "scan.py" if f.get("tag") == "[ch]" else str(f.get("tag", "")).strip("[]")


def _near(a: dict, b: dict, window: int) -> bool:
    if abs(a["line"] - b["line"]) <= window:
        return True
    for x, y in ((a, b), (b, a)):
        sp = x.get("span")
        if sp and x.get("tag") != "[ch]" and sp[0] <= y["line"] <= sp[1]:
            return True
    return False


def merge_duplicates(findings: list[dict], window: int = 2) -> list[dict]:
    """One finding per weakness: the same CWE in the same file within `window` lines (or inside the tool's
    reported resource span) from different scanners is one cluster. scan.py's finding leads (it has the
    cookbook, the CIS mapping and the workload); the others go into `also_found_by`. No CWE, no merge."""
    import scan as S
    order = sorted(range(len(findings)), key=lambda k: (findings[k].get("tag") != "[ch]",
                                                        -S.SEV_ORDER[findings[k]["severity"]]))
    leads: dict = {}
    dropped = set()
    for k in order:
        f = findings[k]
        cwe = _cwe_num(f.get("cwe"))
        if cwe is None:
            continue
        key = (f["file"], cwe)
        who = _source(f)
        lead = next((g for g in leads.get(key, []) if _near(g, f, window) and who != _source(g)
                     and who not in g.get("also_found_by", [])), None)
        if lead is None:
            leads.setdefault(key, []).append(f)
            continue
        lead.setdefault("also_found_by", [])
        if who not in lead["also_found_by"]:
            lead["also_found_by"].append(who)
        dropped.add(k)
    return [f for k, f in enumerate(findings) if k not in dropped]


MAX_SCOPED_FILES = 500


def changed_files(root: Path, only: dict, kinds=("dockerfile", "yaml")) -> list[Path]:
    """Changed container files under root that still exist, minus what SCAN skips."""
    import scan as S
    out = []
    for f in only:
        p = Path(f)
        if not p.is_relative_to(root) or not p.is_file():
            continue
        if set(p.relative_to(root).parts[:-1]) & S.SKIP_DIRS:
            continue
        if ("dockerfile" in kinds and S.DOCKERFILE_RE.search(p.name)) or ("yaml" in kinds and S.YAML_RE.search(p.name)):
            out.append(p)
    return sorted(out)


def run_all(repos, only=None, tools=True, images=(), invs=None) -> tuple[list[dict], list[str]]:
    findings, notes = [], []
    if tools:
        for name in ("hadolint", "checkov"):
            if not runnable(name):
                notes.append(f"{name}: not run ({'; '.join(vet(name, check_osv=False)['problems'])})")
                continue
            for i, repo in enumerate(repos):
                root = Path(repo).resolve()
                inv = invs[i] if invs and i < len(invs) else None
                kinds = ("dockerfile",) if name == "hadolint" else ("dockerfile", "yaml")
                files = changed_files(root, only, kinds) if only is not None else None
                if files is not None and not files:
                    notes.append(f"{name}: nothing changed in {root.name}")
                    continue
                if files is not None and len(files) > MAX_SCOPED_FILES:
                    files = None
                try:
                    if name == "hadolint":
                        fs = run_hadolint(root, files, list(inv.dockerfiles) if inv else [])
                    else:
                        fs = run_checkov(root, files)
                except RuntimeError as e:
                    notes.append(f"{name}: failed on {root.name}: {e}")
                    continue
                fs = fingerprint_by_source(root, fs)
                if only is not None:
                    import scan as S
                    fs = [f for f in fs if S.touched(f, only.get(str((root / f["file"]).resolve()), set()))]
                findings += fs
                notes.append(f"{name} {runnable(name)['version']}: {len(fs)} finding(s) in {root.name}")
    for ref in images:
        fs, note = run_grype(ref, invs)
        findings += fs
        notes.append(note)
    return findings, notes


# ---------------------------------------------------------------- doctor

def install(names) -> list[tuple[str, int, str]]:
    b = brew()
    if not b:
        raise SystemExit("error: Homebrew isn't installed, so nothing is installed automatically. Install the tool "
                         "from its vendor's signed release, verify it, then pin it with --trust.")
    out = []
    for n in names:
        argv = [b, "install", "--formula", f"homebrew/core/{TOOLS[n]['formula']}"]
        print(f"$ {' '.join(argv)}", file=sys.stderr, flush=True)
        code, o, e = _run(argv, timeout=1800, env=BREW_ENV)
        out.append((n, code, (e or o)[-300:]))
        _BREW.pop(TOOLS[n]["formula"], None)
    return out


def doctor(do_install=False, trust=None) -> int:
    state = load_state()
    if trust:
        real = os.path.realpath(trust)
        name = Path(real).name
        if name not in TOOLS or not Path(real).is_file():
            raise SystemExit(f"error: {trust} isn't one of {', '.join(TOOLS)}")
        state.setdefault("trusted", {})[real] = {"sha256": sha256(real), "at": dt.date.today().isoformat()}
        save_state(state)
        print(f"pinned {real} (sha256 {state['trusted'][real]['sha256'][:16]}…). Only do this for a binary you "
              "verified against the vendor's signature.")
    if do_install:
        missing = [n for n, m in TOOLS.items() if not shutil.which(n) and not m.get("vet_only")]
        for n, code, tail in install(missing):
            print(f"installed {n}" if code == 0 else f"FAILED to install {n}: {tail}")
    lines, worst = [f"container-hardening tools doctor ({'offline' if OFFLINE else 'online'})", ""], 0
    for n, meta in TOOLS.items():
        v = vet(n, state)
        if not v["path"]:
            if not meta.get("vet_only"):
                lines.append(f"  --  {n}: not installed. {meta['why']}")
            continue
        mark = "ok " if v["ok"] else ("STOP" if v.get("compromised") else "BAD")
        lines.append(f"  {mark} {n} {v['version'] or '?'} via {v['channel']}: {meta['why']}")
        lines += [f"       ! {p}" for p in v["problems"]] + [f"       · {x}" for x in v["notes"]]
        lines.append(f"       network: {NETWORK[n]}")
        worst = max(worst, 3 if v.get("compromised") else (1 if not v["ok"] else 0))
    missing = [n for n, m in TOOLS.items() if not shutil.which(n) and not m.get("vet_only")]
    if missing:
        lines += ["", "Missing tools are optional; scan.py works without them. With the user's consent:",
                  "  tools.py doctor --install   (runs: brew install --formula "
                  + " ".join(f"homebrew/core/{TOOLS[n]['formula']}" for n in missing) + ")"]
    lines += ["", {0: "Result: OK", 1: "Result: some tools won't run (see !)", 3: "Result: STOP, a compromised "
                   "scanner is installed: remove it and treat this machine's credentials as exposed"}[worst]]
    state["last_check"] = dt.date.today().isoformat()
    save_state(state)
    print("\n".join(lines))
    return {0: 0, 1: 0, 3: 3}[worst]


def write_lock(out: str) -> int:
    tools = {}
    for n, meta in TOOLS.items():
        if meta.get("vet_only"):
            continue
        v = vet(n)
        if v["ok"]:
            tools[n] = {"sha256": [sha256(os.path.realpath(v["path"]))], "version": v["version"],
                        "path": v["path"], "channel": v["channel"]}
        else:
            print(f"skipped {n}: {'; '.join(v['problems'])}", file=sys.stderr)
    doc = {"_about": "container-hardening tools lock: SHA-256 of vetted scanner binaries. Keep it with the CI "
                     "pipeline, never in a repo being scanned. Regenerate when the CI image changes.",
           "generated": dt.date.today().isoformat(), "platform": sys.platform, "tools": tools}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {out}: " + (", ".join(f"{k} {t['version']}" for k, t in tools.items()) or "no tools passed vetting"))
    return 0


def main(argv=None):
    global OFFLINE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor", help="vet the companion scanners; --install adds missing ones from homebrew/core")
    d.add_argument("--install", action="store_true", help="install missing tools (ask the user first)")
    d.add_argument("--trust", metavar="PATH", help="pin a verified non-Homebrew binary by SHA-256")
    d.add_argument("--offline", action="store_true", help="skip the OSV self-check")
    k = sub.add_parser("lock", help="write a tools lock file pinning the vetted tools on this machine")
    k.add_argument("--out", required=True)
    k.add_argument("--offline", action="store_true")
    a = ap.parse_args(argv)
    OFFLINE = a.offline
    if a.cmd == "lock":
        return write_lock(a.out)
    return doctor(a.install, a.trust)


if __name__ == "__main__":
    sys.exit(main())
