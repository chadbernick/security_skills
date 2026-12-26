#!/usr/bin/env python3
"""llm-app-hardening tools: vet, install with consent, and run companion scanners. Standard library only.

scan.py is the zero-dependency baseline. These tools add what a line scanner can't do: Semgrep's AST and taint
rules, Gitleaks' secret rules (with git history), Bandit for Python and gosec for Go. They are optional, and a
scanner is itself a supply-chain risk (Trivy's release channel shipped a credential stealer in March 2026,
GHSA-69fq-xp46-6x23), so a tool runs only when it passes vetting:

  * installed from Homebrew's homebrew/core (built from source on Homebrew's CI), or a binary the user verified
    and pinned by SHA-256 with `tools.py doctor --trust PATH`;
  * no third-party Homebrew formula with the same name installed (it could shadow the real one);
  * not a known-compromised version (KNOWN_BAD);
  * no OSV advisory against its own version (checked online, cached for a day; skipped with --offline).

doctor also vets Trivy when it's installed, even though this skill doesn't run it: a compromised Trivy on the
machine is a STOP whatever scanner you use.

Installing is never automatic: `tools.py doctor --install` runs `brew install --formula homebrew/core/<name>` for
the missing tools after the user has said yes. It never pipes a script into a shell or adds a tap.

What each tool sends off the machine is listed in NETWORK and printed by doctor. Source code never leaves: Semgrep
downloads its rule pack from semgrep.dev (metrics are turned off), the others are fully local.

Linux CI and containers (no Homebrew): pin the binaries baked into the CI image in a tools lock file, written
once on the image build with `tools.py lock --out tools-lock.json` after verifying each download against the
vendor's signature or checksums, and point LAH_TOOLS_LOCK at it. LAH_TRUSTED_SHA256="gitleaks=<hex>,gosec=<hex>"
does the same inline. The lock must come from the pipeline, never from the repo being scanned: a pull request
could otherwise trust its own binary. For pip-installed tools (Semgrep, Bandit) the hash covers the entry script
only, so install them with `pip install --require-hashes` into a dedicated venv.

Usage
  tools.py doctor [--install] [--trust PATH] [--offline]
  tools.py lock --out FILE     (pins every tool that passes vetting here, for use on another machine)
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

CACHE = Path(os.environ.get("LAH_CACHE") or Path.home() / ".cache" / "llm-app-hardening")
STATE = CACHE / "tools.json"
OFFLINE = False

TOOLS = {
    "semgrep": {"formula": "semgrep", "osv": ("PyPI", "semgrep"), "version_args": ["--version"],
                "why": "AST and taint rules for 30+ languages (the OWASP rule pack), closes the multi-line and "
                       "cross-function gaps"},
    "gitleaks": {"formula": "gitleaks", "osv": ("Go", "github.com/zricethezav/gitleaks/v8"),
                 "version_args": ["version"], "why": "secret detection with 150+ provider rules"},
    "bandit": {"formula": "bandit", "osv": ("PyPI", "bandit"), "version_args": ["--version"],
               "why": "Python-specific security checks", "when": "py"},
    "gosec": {"formula": "gosec", "osv": ("Go", "github.com/securego/gosec/v2"), "version_args": ["-version"],
              "why": "deeper Go checks than SCAN's own Go rules (crypto, file permissions, unsafe, integer overflow)",
              "when": "go"},
    "trivy": {"formula": "trivy", "osv": ("Go", "github.com/aquasecurity/trivy"), "version_args": ["--version"],
              "why": "vetted only (not run): a compromised Trivy on this machine is a STOP", "vet_only": True},
}
KNOWN_BAD: dict[str, dict[str, str]] = {
    "trivy": {"0.69.4": "GHSA-69fq-xp46-6x23, the March 2026 release-channel compromise (credential stealer)"},
}
NETWORK = {
    "semgrep": "downloads the p/default rule pack from semgrep.dev each run (--metrics off: no usage data, no "
               "code); set LAH_SEMGREP_CONFIG to a local rules folder to stay offline",
    "gitleaks": "none",
    "bandit": "none",
    "gosec": "none at scan time (run with GOPROXY=off and GOFLAGS=-mod=readonly, so it can't fetch modules)",
    "trivy": "not run by this skill",
}
BREW_ENV = {"HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1"}
QUIET_ENV = {**BREW_ENV, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "GOPROXY": "off",
             "GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"}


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
    """tool name -> trusted SHA-256 digests, from LAH_TOOLS_LOCK (a file) and LAH_TRUSTED_SHA256 (inline)."""
    out: dict[str, set[str]] = {}
    path = os.environ.get("LAH_TOOLS_LOCK")
    if path:
        try:
            for name, t in (json.loads(Path(path).read_text()).get("tools") or {}).items():
                digests = t.get("sha256") or []
                out.setdefault(name, set()).update([digests] if isinstance(digests, str) else digests)
        except (OSError, ValueError, AttributeError) as e:
            raise SystemExit(f"error: LAH_TOOLS_LOCK={path} unreadable ({type(e).__name__}); fix it or unset it")
    for item in filter(None, (os.environ.get("LAH_TRUSTED_SHA256") or "").split(",")):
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
                                 headers={"Content-Type": "application/json", "User-Agent": "llm-app-hardening"})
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
                "pinned by the tools lock (LAH_TOOLS_LOCK / LAH_TRUSTED_SHA256)"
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

SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
           "CRITICAL": "critical"}
CWE_RX = re.compile(r"CWE-(\d+)")


def _finding(tool, rule, severity, rel, line, message, cwe=None, owasp=None):
    import scan as S
    f = {"rule": f"{tool}:{rule}"[:120], "owasp_llm": [], "owasp_agentic": [], "cwe": cwe,
         "severity": severity, "file": rel, "line": int(line or 1), "message": message[:400],
         "cookbook": "triage", "snippet": "", "tag": f"[{tool}]",
         "fingerprint": S.fingerprint(f"{tool}:{rule}", rel, message), "exposure_hint": S.exposure_hint(rel, "")}
    if not f["exposure_hint"]:
        f.pop("exposure_hint")
    return f


def fingerprint_by_source(root: Path, fs: list[dict]) -> list[dict]:
    """Tools repeat one message for every hit of a rule, so fingerprint on the code of the flagged line (as
    scan.py does) and number identical repeats. Falls back to the message when the line can't be read."""
    import scan as S
    root = Path(root).resolve()
    cache: dict = {}
    for f in fs:
        if f["file"] not in cache:
            p = (root / f["file"]).resolve()
            try:
                cache[f["file"]] = p.read_text(errors="ignore").splitlines() if p.is_relative_to(root) else []
            except OSError:
                cache[f["file"]] = []
        lines = cache[f["file"]]
        if f.get("commit"):  # history: the line number is in that commit, not in the working tree
            code = f"{f['commit']}:{f['line']}"
        else:
            code = lines[f["line"] - 1] if 0 < f["line"] <= len(lines) else f["message"]
        f["fingerprint"] = S.fingerprint(f["rule"], f["file"], code)
    return S.number_repeats(fs)


def run_semgrep(repo: Path, files: list[Path] | None = None) -> list[dict]:
    """`files`: in diff mode, only these (each file is analyzed on its own, which is how Semgrep's default rules
    work anyway; its cross-file taint needs the Pro engine)."""
    t = runnable("semgrep")
    if not t:
        return []
    config = os.environ.get("LAH_SEMGREP_CONFIG") or "p/default"
    # relative to the repo, run from it: Semgrep's default ignores (vendor/, node_modules/) are matched against
    # the target path, so an absolute path under any "vendor" directory would silently skip the file
    if files is not None:
        files = [f for f in files if Path(f).is_file()]  # one missing target makes Semgrep abort the whole run
        if not files:
            return []
    targets = [os.path.relpath(f, repo) for f in files] if files else ["."]
    code, out, err = _run([t["path"], "scan", "--config", config, "--metrics", "off", "--json", "--quiet",
                           "--disable-version-check", "--timeout", "30", "--", *targets], timeout=1800, cwd=str(repo))
    try:
        data = json.loads(out)
    except ValueError:
        raise RuntimeError(f"semgrep produced no JSON (exit {code}): {err.strip()[:200]}")
    fatal = [e for e in data.get("errors") or [] if str(e.get("level", "")).lower() in ("error", "fatal")
             and not data.get("results")]
    if fatal:
        raise RuntimeError(f"semgrep: {str(fatal[0].get('message', 'error'))[:200]}")
    res = []
    for r in data.get("results", []):
        meta = (r.get("extra") or {}).get("metadata") or {}
        cwe = CWE_RX.search(" ".join(meta.get("cwe") or []) if isinstance(meta.get("cwe"), list) else str(meta.get("cwe")))
        owasp = re.search(r"A\d\d", " ".join(meta.get("owasp") or []) if isinstance(meta.get("owasp"), list)
                          else str(meta.get("owasp") or ""))
        sev = SEV_MAP.get(str((r.get("extra") or {}).get("severity")).upper(), "medium")
        if str(meta.get("impact", "")).upper() == "HIGH" and sev == "high" and str(meta.get("likelihood", "")).upper() == "HIGH":
            sev = "critical"
        rel = os.path.relpath(os.path.join(repo, r.get("path", "")), repo)
        res.append(_finding("semgrep", r.get("check_id", "rule").split(".")[-1], sev, rel,
                            (r.get("start") or {}).get("line"), (r.get("extra") or {}).get("message", ""),
                            f"CWE-{cwe.group(1)}" if cwe else None, owasp.group(0) if owasp else None))
    return res


# git run by a tool inside an untrusted repo must not pick up the repo's own config: an external diff driver,
# textconv filter, fsmonitor or pager there is a command the repo author chose. Override them (git 2.31+).
GIT_LOCKDOWN = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "4",
                "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "",
                "GIT_CONFIG_KEY_1": "core.pager", "GIT_CONFIG_VALUE_1": "cat",
                "GIT_CONFIG_KEY_2": "diff.external", "GIT_CONFIG_VALUE_2": "",
                "GIT_CONFIG_KEY_3": "core.hooksPath", "GIT_CONFIG_VALUE_3": "/dev/null"}


def _gitleaks(t, mode, repo, d, extra=()):
    report = Path(d) / f"gitleaks-{mode}.json"
    code, out, err = _run([t["path"], mode, str(repo), "--report-format", "json", "--report-path", str(report),
                           "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error", *extra],
                          timeout=1800, env={**QUIET_ENV, **GIT_LOCKDOWN})
    try:
        return json.loads(report.read_text() or "[]")
    except (OSError, ValueError):
        raise RuntimeError(f"gitleaks {mode} produced no report (exit {code}): {err.strip()[:200]}")


def run_gitleaks(repo: Path, history: bool = True) -> list[dict]:
    """The working tree, then the last LAH_GITLEAKS_DEPTH commits (default 500; 0 skips history). A secret that
    was committed and later deleted is still in the history and still has to be rotated. history=False in diff
    mode: a history hit's line number belongs to an old commit, so matching it to a changed line is meaningless."""
    t = runnable("gitleaks")
    if not t:
        return []
    depth = int(os.environ.get("LAH_GITLEAKS_DEPTH", "500") or 0) if history else 0
    with tempfile.TemporaryDirectory() as d:
        tree = _gitleaks(t, "dir", repo, d)
        hist = _gitleaks(t, "git", repo, d, ["--log-opts", f"-n {depth} --no-textconv --no-ext-diff"]) if depth > 0 and (repo / ".git").exists() \
            else []

    def rel_of(r):
        f = r.get("File", "")
        return os.path.relpath(f, repo) if os.path.isabs(f) else f

    res, live = [], set()
    for r in tree:
        rel = rel_of(r)
        live.add((r.get("RuleID"), rel))
        # never carry Secret, Match or Line: they hold the value (redacted by --redact, dropped here anyway)
        res.append(_finding("gitleaks", r.get("RuleID", "secret"), "high", rel, r.get("StartLine"),
                            f"{r.get('Description', 'secret')} (value withheld; rotate it)", "CWE-798", "A02"))
    for r in hist:
        rel = rel_of(r)
        if (r.get("RuleID"), rel) in live:
            continue  # still in the working tree; reported once, above
        commit = str(r.get("Commit", ""))[:12]
        f = _finding("gitleaks-history", r.get("RuleID", "secret"), "high", rel, r.get("StartLine"),
                     f"{r.get('Description', 'secret')} in git history (commit {commit}); deleting the file doesn't "
                     f"remove it: rotate the secret, then purge the history if the repo is shared", "CWE-798", "A02")
        f["commit"] = commit
        res.append(f)
    return res


def run_bandit(repo: Path, files: list[Path] | None = None) -> list[dict]:
    t = runnable("bandit")
    if not t:
        return []
    if files is not None:
        files = [f for f in files if f.suffix == ".py"]
        if not files:
            return []
    targets = [str(f) for f in files] if files else ["-r", str(repo)]
    code, out, err = _run([t["path"], "-f", "json", "-q", "--exit-zero",
                           "-x", ",".join(f"{repo}/{d}" for d in ("tests", "test", ".venv", "venv", "node_modules")),
                           *targets])
    try:
        data = json.loads(out)
    except ValueError:
        raise RuntimeError(f"bandit produced no JSON (exit {code}): {err.strip()[:200]}")
    return [_finding("bandit", r.get("test_id", "B000"), SEV_MAP.get(r.get("issue_severity", "MEDIUM"), "medium"),
                     os.path.relpath(r.get("filename", ""), repo), r.get("line_number"), r.get("issue_text", ""),
                     f"CWE-{(r.get('issue_cwe') or {}).get('id')}" if (r.get("issue_cwe") or {}).get("id") else None)
            for r in data.get("results", [])]


def run_gosec(repo: Path, files: list[Path] | None = None) -> list[dict]:
    """One run per Go module (each directory with a go.mod), since gosec ./... only sees the module it runs in.
    `files`: in diff mode, only the modules that contain a changed .go file."""
    t = runnable("gosec")
    if not t:
        return []
    import scan as S
    mods = sorted({p.parent for p in repo.rglob("go.mod")
                   if not set(p.relative_to(repo).parts[:-1]) & (S.SKIP_DIRS | {"testdata"})})
    if files is not None:
        changed = [f for f in files if f.suffix == ".go"]
        # the deepest module holding each changed file
        mods = sorted({max((m for m in mods if f.is_relative_to(m)), key=lambda m: len(m.parts), default=None)
                       for f in changed} - {None})
    res, errors = [], []
    for mod in mods:
        code, out, err = _run([t["path"], "-fmt=json", "-quiet", "-no-fail", "./..."], cwd=str(mod), timeout=1800)
        try:
            data = json.loads(out or "{}")
        except ValueError:
            errors.append(f"{mod.relative_to(repo) or '.'} (exit {code}): {err.strip()[:160]}")
            continue
        for r in data.get("Issues", []):
            f = r.get("file", "")
            rel = os.path.relpath(f if os.path.isabs(f) else mod / f, repo)
            res.append(_finding("gosec", r.get("rule_id", "G000"), SEV_MAP.get(r.get("severity", "MEDIUM"), "medium"),
                                rel, str(r.get("line", "1")).split("-")[0], r.get("details", ""),
                                f"CWE-{(r.get('cwe') or {}).get('id')}" if (r.get("cwe") or {}).get("id") else None))
    if errors and not res and len(errors) == len(mods):
        raise RuntimeError("; ".join(errors))
    return res


RUNNERS = {"semgrep": run_semgrep, "gitleaks": run_gitleaks, "bandit": run_bandit, "gosec": run_gosec}


def _cwe_num(c):
    m = CWE_RX.search(str(c or ""))
    return int(m.group(1)) if m else None


def _source(f: dict) -> str:
    return "scan.py" if f.get("tag") == "[lah]" else str(f.get("tag", "")).strip("[]")


def merge_duplicates(findings: list[dict], window: int = 2) -> list[dict]:
    """One finding per weakness: findings with the same CWE in the same file within `window` lines of each other
    are one cluster. The scanner's own finding leads when there is one (it carries the cookbook, the taint flow
    and the redacted snippet); the others are listed in `also_found_by`, and the cluster keeps the highest
    severity. Findings without a CWE are never merged."""
    import scan as S
    order = sorted(range(len(findings)), key=lambda k: (findings[k].get("tag") != "[lah]",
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
        # only across scanners: two hits from one scanner on nearby lines are two findings
        lead = next((g for g in leads.get(key, []) if abs(g["line"] - f["line"]) <= window and
                     who != _source(g) and who not in g.get("also_found_by", [])), None)
        if lead is None:
            leads.setdefault(key, []).append(f)
            continue
        lead.setdefault("also_found_by", [])
        if who not in lead["also_found_by"]:
            lead["also_found_by"].append(who)
        if S.SEV_ORDER[f["severity"]] > S.SEV_ORDER[lead["severity"]]:
            lead["severity"] = f["severity"]
        dropped.add(k)
    out = [f for k, f in enumerate(findings) if k not in dropped]
    return out


MAX_SCOPED_FILES = 500  # past this, one full run is cheaper than a very long argument list


def changed_files(root: Path, only: dict) -> list[Path]:
    """Changed files under root that still exist, from diff mode's {resolved path: lines}, minus what SCAN skips
    (tests and fixtures unless --include-tests, node_modules, vendor, build output, vendored libraries). Naming a
    file to Semgrep or Bandit overrides their own excludes, so a PR that edits a test fixture would otherwise fail
    the gate on its dummy passwords."""
    import scan as S
    out = []
    for f in only:
        p = Path(f)
        if not p.is_relative_to(root) or not p.is_file():
            continue
        if set(p.relative_to(root).parts[:-1]) & S.SKIP_DIRS:
            continue
        if p.name.endswith("_test.go") and "tests" in S.SKIP_DIRS:
            continue
        out.append(p)
    return sorted(out)


def run_all(repos, only=None) -> tuple[list[dict], list[str]]:
    """Findings from every vetted tool, filtered to changed lines in diff mode, plus notes for the report."""
    findings, notes = [], []
    for name, fn in RUNNERS.items():
        if not runnable(name):
            notes.append(f"{name}: not run ({'; '.join(vet(name, check_osv=False)['problems'])})")
            continue
        for repo in repos:
            root = Path(repo).resolve()
            files = changed_files(root, only) if only is not None else None
            if files is not None and not files:
                notes.append(f"{name}: nothing changed in {root.name}")
                continue
            try:
                if name == "gitleaks":
                    # diff mode: the working tree only (history line numbers are from old commits)
                    fs = fn(root, history=False) if only is not None else fn(root)
                elif files is not None and len(files) <= MAX_SCOPED_FILES:
                    fs = fn(root, files=files)  # PR mode: only what changed, so a monorepo gate takes seconds
                else:
                    fs = fn(root)
            except RuntimeError as e:
                notes.append(f"{name}: failed on {root.name}: {e}")
                continue
            fs = fingerprint_by_source(root, fs)
            if only is not None:
                fs = [f for f in fs if f["line"] in only.get(str((root / f["file"]).resolve()), set())]
            findings += fs
            notes.append(f"{name} {runnable(name)['version']}: {len(fs)} finding(s) in {root.name}")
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


def doctor(do_install=False, trust=None, repos=()) -> int:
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
    lines, worst = [f"llm-app-hardening tools doctor ({'offline' if OFFLINE else 'online'})", ""], 0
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
    """Pin every tool that passes vetting on this machine, for LAH_TOOLS_LOCK elsewhere."""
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
    doc = {"_about": "llm-app-hardening tools lock: SHA-256 of vetted scanner binaries. Keep it with the CI "
                     "pipeline, never in a repo being scanned. Regenerate when the CI image changes.",
           "generated": dt.date.today().isoformat(), "platform": sys.platform, "tools": tools}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(doc, indent=2) + "\n")
    pinned = ", ".join(f"{k} {t['version']}" for k, t in tools.items()) or "no tools passed vetting"
    print(f"wrote {out}: {pinned}")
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
    k.add_argument("--offline", action="store_true", help="skip the OSV self-check")
    a = ap.parse_args(argv)
    OFFLINE = a.offline
    if a.cmd == "lock":
        return write_lock(a.out)
    return doctor(a.install, a.trust)


if __name__ == "__main__":
    sys.exit(main())
