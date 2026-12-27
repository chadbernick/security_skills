#!/usr/bin/env python3
"""container-hardening scan: find container and Kubernetes security weaknesses in Dockerfiles, Compose files and
Kubernetes manifests.

Read-only static analysis: it reads files and reports; it builds, pulls and runs nothing, and opens no network
connection unless you ask for the companion tools (--tools) or an image scan (--image). Standard library only
(Python 3.11+), with its own YAML reader (ch_yaml.py: anchors, merge keys, multi-document, block scalars).

What it reads
  Dockerfiles (Dockerfile*, *.dockerfile, Containerfile*), Compose files (compose*.yaml, docker-compose*.yml, or
  any YAML with a top-level services: map), and Kubernetes manifests (any YAML document with apiVersion and kind:
  workloads, Services, RBAC, NetworkPolicies, Secrets, ConfigMaps). Helm templates with {{ }} are skipped and
  counted: render them with `helm template` and scan the output. A Compose service that builds a Dockerfile in
  the repo is checked together with it (a Compose user: root over a non-root USER, the build context's
  .dockerignore).

Usage
  scan.py --repo DIR [--format jsonl|md|sarif] [--out FILE] [--mode full|incident|pr] [--diff REF]
          [--baseline SCAN.jsonl] [--ignore FILE] [--fail-on SEV] [--include-tests] [--tools] [--image REF]
  scan.py --file Dockerfile --file k8s/deploy.yaml
  scan.py suppress --scan S.jsonl --fingerprint FP --status accepted --reason ... --owner NAME --expires DATE
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ch_fix as FX  # noqa: E402
import ch_rules as R  # noqa: E402
import ch_yaml as Y  # noqa: E402

VERSION = "0.8.0"
TEST_DIRS = {"tests", "test", "__tests__", "spec", "fixtures", "testdata"}
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv", "__pycache__", ".next",
             "bin", "obj", ".tox", "reports", "runs", "logs", ".terraform", ".cache"} | TEST_DIRS
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
DOCKERFILE_RE = re.compile(r"(?i)^(docker|container)file([.-][\w.-]+)?$|\.(docker|container)file$")
YAML_RE = re.compile(r"(?i)\.ya?ml$")
MAX_BYTES = 2_000_000
HIDDEN_OK = {".devcontainer", ".docker", ".deploy", ".k8s", ".kube", ".helm"}

# the classes an attacker who already has code execution in a container uses to escape, steal credentials and
# move laterally; incident mode reports only these, high and critical
INCIDENT_RULES = {"privileged", "runtime-socket-mount", "sensitive-host-mount", "host-device", "host-network",
                  "host-pid", "host-ipc", "proc-unmasked", "dangerous-capability", "security-profile-disabled",
                  "runs-as-root", "secret-in-image", "secret-file-in-image", "secret-in-env", "env-file-committed",
                  "secret-manifest-committed", "secret-in-configmap", "dockerignore-missing", "rbac-wildcard",
                  "rbac-secrets-read", "rbac-privilege-escalation", "rbac-cluster-admin-binding",
                  "rbac-anonymous-binding", "port-exposed-all-interfaces", "image-vulnerability"}


def fingerprint(rule: str, rel: str, key: str) -> str:
    """Stable across line moves: rule, file and the finding's identity (service and setting, workload and
    container, Dockerfile instruction), never its line number."""
    norm = re.sub(r"\s+", " ", str(key).strip())
    return hashlib.sha256(f"{rule}|{rel}|{norm}".encode()).hexdigest()[:16]


def number_repeats(findings: list[dict]) -> list[dict]:
    """Repeated fingerprints (the same rule on identical code in one file) get an occurrence index, in line
    order. Run before diff filtering so numbering matches the baseline's."""
    seen: dict = {}
    for f in sorted(findings, key=lambda f: (f["file"], f["line"])):
        k = f["fingerprint"]
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > 1:
            f["fingerprint"] = hashlib.sha256(f"{k}#{seen[k]}".encode()).hexdigest()[:16]
    return findings


def touched(f: dict, keep: set) -> bool:
    """Diff mode: whether the change touches the finding: its line, any line of its span (the container or
    service block, for a setting that is missing), or any change in the file for file-scoped findings."""
    if f.get("scope") == "file":
        return bool(keep)
    lo, hi = f.get("span") or (f["line"], f["line"])
    return f["line"] in keep or any(lo <= n <= hi for n in keep)


# ============================================================ inventory

GIT_SAFE = ["-c", "core.fsmonitor=", "-c", "core.pager=cat", "-c", "diff.external=", "-c", "core.hooksPath=/dev/null"]


def git_tracked(root: Path) -> set[str] | None:
    """Repo-relative paths committed to git under root, or None when root isn't in a git work tree."""
    try:
        p = subprocess.run(["git", *GIT_SAFE, "-C", str(root), "ls-files", "-z", "--full-name", "."],
                           capture_output=True, text=True, timeout=60,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
        top = subprocess.run(["git", *GIT_SAFE, "-C", str(root), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0 or not top:
        return None
    out = set()
    for f in p.stdout.split("\0"):
        if f:
            full = (Path(top) / f).resolve()
            if full.is_relative_to(root):
                out.add(os.path.relpath(full, root).replace(os.sep, "/"))
    return out


@dataclass
class Inventory:
    root: Path
    dockerfiles: dict = field(default_factory=dict)   # rel -> DockerInfo
    compose: list = field(default_factory=list)       # [(rel, path, doc)]
    services: list = field(default_factory=list)      # [ComposeService]
    k8s: list = field(default_factory=list)           # [K8sObj]
    helm_skipped: list = field(default_factory=list)
    errors: list = field(default_factory=list)        # [(rel, message)]
    tracked: set | None = None
    files: int = 0


def kustomize_namespace(d: Path, cache: dict) -> str | None:
    if d in cache:
        return cache[d]
    ns = None
    for name in ("kustomization.yaml", "kustomization.yml", "Kustomization"):
        p = d / name
        if p.is_file():
            try:
                doc = Y.load(p.read_text(errors="ignore"))
                ns = doc.get("namespace") if isinstance(doc, dict) else None
            except Exception:
                ns = None
            break
    cache[d] = ns
    return ns


def walk(root: Path, files_only: list[Path] | None = None):
    if files_only is not None:
        yield from files_only
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and
                             (not d.startswith(".") or d in HIDDEN_OK))
        for fn in sorted(filenames):
            yield Path(dirpath) / fn


def collect(target: str) -> Inventory:
    """Read every container file under a repo (or one file) into an inventory the checks and surface.py share."""
    p = Path(target).resolve()
    root = p if p.is_dir() else p.parent
    inv = Inventory(root=root)
    inv.tracked = git_tracked(root)
    kcache: dict = {}
    for fp in walk(root, None if p.is_dir() else [p]):
        if fp.is_symlink() or not fp.is_file():
            continue
        name = fp.name
        is_docker = bool(DOCKERFILE_RE.search(name))
        is_yaml = bool(YAML_RE.search(name))
        if not (is_docker or is_yaml) and p.is_dir():
            continue
        try:
            if fp.stat().st_size > MAX_BYTES:
                continue
            text = fp.read_text(errors="ignore")
        except OSError:
            continue
        rel = os.path.relpath(fp, root).replace(os.sep, "/") if p.is_dir() else fp.name
        if is_docker or (not is_yaml and not p.is_dir()):
            inv.dockerfiles[rel] = R.docker_info(rel, fp, text)
            inv.files += 1
            continue
        if "{{" in text and ("templates" in fp.parts or re.search(r"\{\{-?\s*(\.Values|include|template|if|range)",
                                                                   text)):
            inv.helm_skipped.append(rel)
            continue
        try:
            docs = Y.load_all(text)
        except Exception as e:  # the reader is lenient; anything left is a real surprise
            inv.errors.append((rel, f"{type(e).__name__}: {e}"))
            continue
        k8s_docs = [d for d in docs if isinstance(d, dict) and d.get("apiVersion") and d.get("kind")]
        if k8s_docs:
            inv.k8s += R.k8s_objects(rel, k8s_docs, kustomize_namespace(fp.parent, kcache))
            inv.files += 1
            continue
        doc = docs[0] if docs else None
        is_compose = R.COMPOSE_NAME.match(name) or (
            isinstance(doc, dict) and isinstance(doc.get("services"), dict) and doc["services"] and
            all(isinstance(s, dict) for s in doc["services"].values()) and
            any(("image" in s or "build" in s) for s in doc["services"].values()))
        if is_compose and isinstance(doc, dict):
            inv.compose.append((rel, fp, doc))
            inv.services += R.compose_services(rel, fp, doc, root)
            inv.files += 1
    return inv


def check(inv: Inventory) -> list[dict]:
    out = []
    root = inv.root
    for rel, err in inv.errors:
        out.append(R.Finding("parse-error", rel, 1, rel, f"could not parse: {err}", key="parse"))
    for info in inv.dockerfiles.values():
        out += R.check_dockerfile(info)
    # build contexts: the ones Compose names for a Dockerfile, else the Dockerfile's own directory
    ctx_for: dict = {}
    for cs in inv.services:
        if cs.dockerfile and cs.context:
            ctx_for.setdefault(cs.dockerfile, {}).setdefault(cs.context, f", via compose service '{cs.name}'")
    for rel, info in inv.dockerfiles.items():
        for ctx, via in (ctx_for.get(rel) or {info.path.parent: ""}).items():
            if ctx.is_relative_to(root):
                out += R.check_build_context(info, ctx, root, via)

    def tracked(base: Path):
        def t(p: str):
            if inv.tracked is None:
                return False
            full = (base / p).resolve()
            return full.is_relative_to(root) and os.path.relpath(full, root).replace(os.sep, "/") in inv.tracked
        return t

    for cs in inv.services:
        base = (root / cs.file).parent
        out += R.check_compose_service(cs, inv.dockerfiles, tracked(base))
    sa = R.sa_automount_map(inv.k8s)
    cloud = R.cloud_identities(inv.k8s)
    for o in inv.k8s:
        if o.kind in R.WORKLOAD_KINDS:
            out += R.check_k8s_workload(o, sa, cloud)
        elif o.kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
            out += R.check_rbac(o)
        else:
            out += R.check_k8s_config(o)
    out += R.check_network_policies(inv.k8s)
    for f in out:
        f["fingerprint"] = fingerprint(f["rule"], f["file"], f.pop("_key", ""))
    out = number_repeats(out)
    # remediation handoff: autonomy, draft, change class, the exact edit where the skill has one (ch_fix.py)
    ctx = FX.Context(inv, out)
    for f in out:
        f.update(FX.remediation(ctx, f))
    return out


def scan(targets, only=None) -> tuple[list[dict], int, list[Inventory]]:
    findings, n, invs = [], 0, []
    for t in targets:
        inv = collect(t)
        invs.append(inv)
        n += inv.files
        fs = check(inv)
        if only is not None:
            fs = [f for f in fs if touched(f, only.get(str((inv.root / f["file"]).resolve()), set()))]
        findings += fs
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return findings, n, invs


# ============================================================ output

def to_md(findings, scanned, targets, notes=()) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ = [f for f in findings if not f.get("suppressed")]
    sup = [f for f in findings if f.get("suppressed")]
    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in SEV_ORDER}
    out = ["# Container hardening scan", "",
           f"Generated {now} by container-hardening {VERSION}. Scanned {scanned} container file(s) in "
           f"{', '.join(Path(t).name for t in targets)}.",
           "Static analysis: each finding is a lead to confirm in context. Nothing was built, pulled or run, and "
           "secret values are redacted.", ""]
    out += [f"> {n}" for n in notes] + ([""] if notes else [])
    out += ["| Severity | Open |", "| --- | --- |"]
    out += [f"| {SEV_EMOJI[s]} {s} | {counts[s]} |" for s in reversed(list(SEV_ORDER)) if counts[s]]
    out += ["", "| Severity | Rule | CWE | CIS | Location | Finding |", "| --- | --- | --- | --- | --- | --- |"]
    for f in open_:
        extra = " **new**" if f.get("new") else ""
        out.append(f"| {SEV_EMOJI[f['severity']]} {f['severity']} | {f['rule']} | {f.get('cwe') or ''} | "
                   f"{', '.join(f.get('cis') or [])} | `{f['file']}:{f['line']}` | "
                   f"{(f['message'] + extra).replace('|', chr(92) + '|')} |")
    if sup:
        out += ["", f"## Suppressed ({len(sup)})", "", "| Rule | Location | Status | Owner | Until | Reason |",
                "| --- | --- | --- | --- | --- | --- |"]
        for f in sup:
            s = f["suppressed"]
            out.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {s['status']} | {s['owner']} | {s['expires']} | "
                       f"{str(s['reason']).replace('|', '/')} |")
    out += ["", "## Raw findings", "", "```jsonl"] + [json.dumps(f) for f in findings] + ["```", ""]
    return "\n".join(out)


def breaches(findings, level) -> list[dict]:
    """Open findings at or above `level` (new ones only, when a baseline marked them)."""
    return [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[level] and not f.get("suppressed")
            and f.get("new", True)]


def suppress_main(argv) -> int:
    import ch_ci
    ap = argparse.ArgumentParser(prog="scan.py suppress", description="record a reviewed finding in the suppression "
                                 "file, with a named owner and an expiry inside the policy limit")
    ap.add_argument("--scan", required=True, help="the scan JSONL the fingerprint comes from")
    ap.add_argument("--fingerprint", required=True)
    ap.add_argument("--status", required=True, choices=ch_ci.STATUSES)
    ap.add_argument("--reason", required=True)
    ap.add_argument("--owner", required=True, help="the named person accountable for this, never a team alias")
    ap.add_argument("--expires", required=True, help="YYYY-MM-DD; critical 30, high 90, medium 180, low 365 days max")
    ap.add_argument("--evidence", help="file:line of the control (required for mitigated and false_positive)")
    ap.add_argument("--repo", help="check that the evidence file:line exists in this repo")
    ap.add_argument("--ignore-file", default=ch_ci.IGNORE_NAME)
    a = ap.parse_args(argv)
    e = ch_ci.add_suppression(a.ignore_file, a.scan, a.fingerprint, a.status, a.reason, a.owner, a.expires,
                              a.evidence, a.repo)
    print(f"recorded {e['status']} for {e['rule']} at {e['file']}:{e['line']} until {e['expires']} in {a.ignore_file}")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["suppress"]:
        return suppress_main(argv[1:])
    import ch_ci
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--format", choices=["jsonl", "md", "sarif"], default="jsonl")
    ap.add_argument("--out")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests/, fixtures/, testdata/ ...")
    ap.add_argument("--mode", choices=["full", "incident", "pr"], default="full",
                    help="incident: escape, credential and lateral-movement classes only, high and critical; "
                         "pr: changed lines only (needs --diff), fails on high by default")
    ap.add_argument("--diff", metavar="GIT_REF", help="only findings on lines changed since this ref or range")
    ap.add_argument("--baseline", metavar="SCAN_JSONL", help="mark findings already in this earlier scan as known; "
                                                             "--fail-on then counts new ones only")
    ap.add_argument("--ignore", metavar="FILE", help=f"suppression file (default: {ch_ci.IGNORE_NAME} in each repo)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 2 if an open finding is at or above this level")
    ap.add_argument("--tools", action="store_true", help="also run the vetted companion scanners (tools.py doctor)")
    ap.add_argument("--image", action="append", default=[], metavar="REF",
                    help="scan this locally built image for known CVEs with grype (vetted; downloads grype's "
                         "vulnerability database)")
    ap.add_argument("--version", action="version", version=f"container-hardening {VERSION}")
    a = ap.parse_args(argv)
    targets = a.repo + a.file
    if not targets and not a.image:
        ap.error("give --repo DIR, --file FILE or --image REF")
    if a.mode == "pr" and not a.diff:
        ap.error("--mode pr needs --diff GIT_REF (for example --diff origin/main...HEAD)")
    if a.include_tests:
        SKIP_DIRS.difference_update(TEST_DIRS)
    notes, only = [], None
    if a.diff:
        only = {}
        for r in a.repo:
            only.update(ch_ci.changed_lines(r, a.diff))
        notes.append(f"Diff mode: only findings on lines changed in `{a.diff}` ({len(only)} file(s)).")
    findings, scanned, invs = scan(targets, only)
    for inv in invs:
        if inv.helm_skipped:
            notes.append(f"{len(inv.helm_skipped)} Helm template(s) skipped in {inv.root.name} (e.g. "
                         f"{', '.join(inv.helm_skipped[:3])}): render them with `helm template <chart> -f "
                         "<values>` and scan the output with --file.")
    if a.diff:
        for r in a.repo:
            ig = str((Path(r) / ch_ci.IGNORE_NAME).resolve())
            if ig in only:
                m = R.SUPPRESSION_CHANGED
                findings.insert(0, {"rule": m["id"], "severity": m["severity"], "cwe": m["cwe"], "cis": [],
                                    "nsa": None, "file": ch_ci.IGNORE_NAME, "line": 1, "subject": ch_ci.IGNORE_NAME,
                                    "message": m["message"], "cookbook": "triage", "snippet": "", "tag": "[ch]",
                                    "kind": "meta", "fingerprint": fingerprint(m["id"], ch_ci.IGNORE_NAME, "")})
    if a.tools and not a.repo:
        ap.error("--tools needs --repo")
    if a.tools or a.image:
        import ch_tools
        extra, tool_notes = ch_tools.run_all(a.repo, only, tools=a.tools, images=a.image, invs=invs)
        before = len(findings) + len(extra)
        findings = ch_tools.merge_duplicates(findings + extra)
        notes += tool_notes
        if before > len(findings):
            notes.append(f"{before - len(findings)} duplicate finding(s) merged: the same CWE within 2 lines in one "
                         "file from more than one scanner (see also_found_by)")
    min_sev = "high" if a.mode == "incident" and SEV_ORDER[a.min_severity] < SEV_ORDER["high"] else a.min_severity
    if a.mode == "incident":
        findings = [f for f in findings if f["rule"] in INCIDENT_RULES or f.get("tag") not in ("[ch]",)]
        notes.append("Incident mode: only host-escape, credential and lateral-movement classes, high and critical. "
                     "For containment, see cookbook/under-attack.md.")
    findings = [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[min_sev]]
    entries = []
    if a.ignore:
        entries = ch_ci.load_ignore(a.ignore)
    else:
        for r in a.repo:
            entries += ch_ci.load_ignore(Path(r) / ch_ci.IGNORE_NAME)
    for w in ch_ci.apply_ignore(findings, entries):
        print(f"warn: {w}", file=sys.stderr)
    if a.baseline:
        c = ch_ci.apply_baseline(findings, a.baseline)
        notes.append(f"Against the baseline: {c['new']} new, {c['known']} already known, {c['resolved']} resolved.")
    findings.sort(key=lambda f: (f.get("suppressed") is not None, -SEV_ORDER[f["severity"]], f["file"], f["line"]))
    if a.format == "md":
        text = to_md(findings, scanned, targets, notes)
    elif a.format == "sarif":
        text = ch_ci.to_sarif(findings, all_rule_meta(), VERSION)
    else:
        text = "\n".join(json.dumps(f) for f in findings) + ("\n" if findings else "")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out} ({len(findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for n in notes:
        print(f"info: {n}", file=sys.stderr)
    print(f"info: {len(findings)} findings in {scanned} container file(s)", file=sys.stderr)
    fail_on = a.fail_on or ("high" if a.mode == "pr" else None)
    if fail_on:
        b = breaches(findings, fail_on)
        if b:
            print(f"FAIL: {len(b)} open finding(s) at or above {fail_on}", file=sys.stderr)
            return 2
    return 0


def all_rule_meta() -> list[dict]:
    meta = R.rule_meta()
    try:
        import ch_tools
        meta += ch_tools.RULE_META
    except ImportError:
        pass
    return meta


if __name__ == "__main__":
    sys.exit(main())
