#!/usr/bin/env python3
"""container-hardening mkpatch: turn structured edits into a unified diff, check it with `git apply --check`, and
write it to a .patch file. Never changes the repo. Standard library only.

Hand-written hunk headers (@@ -l,n +l,n @@) are easy to get wrong; here the agent gives the exact old text and its
replacement, and difflib computes the diff.

Edits file (JSON list, or JSONL):
  {"file": "routes/orders.js", "old": "<exact text, must occur once>", "new": "<replacement>", "why": "BOLA fix"}
  {"file": "test/orders.authz.test.js", "create": true, "new": "<whole new file>"}

Suggested fixes: `--suggest SCAN.jsonl` writes the mechanical fixes for the findings in a scan as edits (and
`--edits-out` saves them for review), then builds the same checked patch. They are a starting point for review,
never applied:
  * Dockerfile with no non-root USER: `USER 10001` before the final stage's CMD/ENTRYPOINT
  * no .dockerignore for a COPY . context: a new .dockerignore; an incomplete one: the missing patterns appended
  * Compose services without the baseline: an `x-hardening` anchor (no-new-privileges, cap_drop ALL) merged into
    each, read_only left as a commented line to turn on once writable paths have a tmpfs
  * database/admin ports published on every interface: bound to 127.0.0.1
  * Kubernetes containers with no securityContext: the restricted-profile block after `image:`
  * pods that mount the service account token: automountServiceAccountToken: false
Privileged and host-namespace services, RBAC and NetworkPolicy changes need a person who knows the workload; the
cookbooks give those fixes for the agent to write as edits.

Usage
  mkpatch.py --repo DIR --edits edits.json --out reports/container-hardening-<date>.patch
  mkpatch.py --repo DIR --suggest reports/scan.jsonl [--edits edits.json] [--edits-out E.json] --out X.patch
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ch_ci as wah_ci  # noqa: E402


def load_edits(path: str) -> list[dict]:
    text = Path(path).read_text()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except ValueError:
        return [json.loads(x) for x in text.splitlines() if x.strip()]


def _git(root: Path, *args, timeout=60):
    return subprocess.run(["git", *wah_ci.GIT_SAFE, "-C", str(root), *args], capture_output=True, text=True,
                          timeout=timeout, env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat"})


def build(repo: str, edits: list[dict]) -> tuple[str, list[str], Path]:
    """(patch text, problems, directory to apply it from). Paths in the patch are relative to the git top level
    when the repo is in git, so `git apply` works from there."""
    root = Path(repo).resolve()
    top = root
    try:
        r = _git(root, "rev-parse", "--show-toplevel")
        if r.returncode == 0 and r.stdout.strip():
            top = Path(r.stdout.strip()).resolve()
    except (OSError, subprocess.TimeoutExpired):
        pass
    problems, files = [], {}
    for k, e in enumerate(edits, 1):
        f = str(e.get("file") or "")
        p = (root / f).resolve()
        if not f or f.startswith("/") or ".." in Path(f).parts or not p.is_relative_to(root):
            problems.append(f"edit {k}: file {f!r} must be a path inside the repo")
            continue
        if f not in files:
            if p.exists():
                files[f] = {"path": p, "before": p.read_text(errors="surrogateescape"), "create": False}
            elif e.get("create"):
                files[f] = {"path": p, "before": None, "create": True}
            else:
                problems.append(f"edit {k}: {f} doesn't exist (set \"create\": true for a new file)")
                continue
            files[f]["after"] = files[f]["before"]
        cur = files[f]
        new = str(e.get("new") if e.get("new") is not None else "")
        if e.get("create"):
            if cur["before"] is not None:
                problems.append(f"edit {k}: {f} already exists; edit it with old/new instead of create")
                continue
            cur["after"] = new if new.endswith("\n") or not new else new + "\n"
            continue
        old = str(e.get("old") or "")
        n = cur["after"].count(old) if old else 0
        if n != 1:
            problems.append(f"edit {k}: the old text occurs {n} times in {f}; it must occur exactly once (add "
                            "surrounding lines to make it unique)")
            continue
        cur["after"] = cur["after"].replace(old, new, 1)
    out = []
    for f, cur in files.items():
        if cur["after"] == cur["before"]:
            continue
        rel = os.path.relpath(cur["path"], top).replace(os.sep, "/")
        a = (cur["before"] or "").splitlines(keepends=True)
        b = (cur["after"] or "").splitlines(keepends=True)
        for lines in (a, b):
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n\\ No newline at end of file\n"
        if cur["create"]:
            out.append(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n")
        else:
            out.append(f"diff --git a/{rel} b/{rel}\n")
        out += difflib.unified_diff(a, b, "/dev/null" if cur["create"] else f"a/{rel}", f"b/{rel}", n=3)
    return "".join(out), problems, top


DOCKERIGNORE = """# written by container-hardening mkpatch: keep secrets and history out of the build context
.git
.gitignore
**/.env
**/.env.*
!**/.env.example
**/*.pem
**/*.key
**/*.p12
**/*.pfx
**/id_rsa*
**/id_ed25519*
**/.npmrc
**/.pypirc
**/.netrc
**/.aws
**/.ssh
**/.kube
**/.docker
**/secrets
**/credentials*
**/*.tfstate*
**/node_modules
**/__pycache__
reports
"""
HARDENING_ANCHOR = """x-hardening: &hardening
  security_opt: ["no-new-privileges:true"]
  cap_drop: [ALL]
  # read_only: true   # turn on once every writable path has a tmpfs or volume (cookbook/filesystem.md)

"""
K8S_SC = ["securityContext:", "  allowPrivilegeEscalation: false", "  runAsNonRoot: true",
          "  readOnlyRootFilesystem: true", "  capabilities:", "    drop: [ALL]", "  seccompProfile:",
          "    type: RuntimeDefault"]
SKIP_BASELINE = ("privileged", "host-network", "host-pid", "runtime-socket-mount")


def suggest(repo: str, findings: list[dict]) -> tuple[list[dict], list[str]]:
    """Whole-file edits for the mechanical fixes, one per file, plus notes on what was left for a person."""
    import ch_rules as R
    import ch_yaml as Y
    root = Path(repo).resolve()
    after: dict[str, str] = {}
    created: dict[str, str] = {}
    notes = []

    def text_of(rel):
        if rel not in after:
            after[rel] = (root / rel).read_text(errors="surrogateescape")
        return after[rel]

    by_file: dict = {}
    for f in findings:
        if f.get("suppressed") or f.get("tag") != "[ch]":
            continue
        by_file.setdefault(f["file"], []).append(f)
    for rel, fs in sorted(by_file.items()):
        rules = {f["rule"] for f in fs}
        p = (root / rel)
        if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(root):
            continue
        kind = fs[0].get("kind")
        if kind == "dockerfile":
            for f in fs:
                if f["rule"] == "dockerignore-missing":
                    ctx = f["subject"].rstrip("/")
                    target = ".dockerignore" if ctx in ("the repo root", ".", "") else f"{ctx}/.dockerignore"
                    if not (root / target).exists():
                        created[target] = DOCKERIGNORE
                elif f["rule"] == "dockerignore-incomplete" and f.get("dockerignore"):
                    ig = f["dockerignore"]
                    leaks = [x.strip() for x in f["subject"].split(",") if x.strip()]
                    cur = text_of(ig)
                    add = [x if "/" not in x else x for x in leaks if x not in cur.splitlines()]
                    if add:
                        after[ig] = cur + ("" if cur.endswith("\n") or not cur else "\n") + \
                            "# added by container-hardening mkpatch\n" + "\n".join(add) + "\n"
            if "runs-as-root" in rules:
                f = next(x for x in fs if x["rule"] == "runs-as-root")
                if f.get("snippet", "").startswith("FROM"):
                    lines = text_of(rel).splitlines(keepends=True)
                    last_from = max((i for i, ln in enumerate(lines) if re.match(r"(?i)^\s*FROM\s", ln)), default=-1)
                    at = next((i for i in range(last_from + 1, len(lines))
                               if re.match(r"(?i)^\s*(CMD|ENTRYPOINT)\b", lines[i])), len(lines))
                    ins = "# non-root runtime user (cookbook/non-root.md); create it above if the base has no uid " \
                          "10001\nUSER 10001\n"
                    if at == len(lines) and lines and not lines[-1].endswith("\n"):
                        lines[-1] += "\n"
                    lines.insert(at, ins)
                    after[rel] = "".join(lines)
            continue
        if kind == "compose":
            text = text_of(rel)
            lines = text.splitlines(keepends=True)
            for f in fs:
                if f["rule"] == "port-exposed-all-interfaces":
                    i = f["line"] - 1
                    pub = f["subject"].rsplit(":", 1)[-1]
                    if 0 <= i < len(lines):
                        lines[i] = re.sub(r"(?<![\d.])(0\.0\.0\.0|\[::\]|::):(" + re.escape(pub) + r":)",
                                          r"127.0.0.1:\2", lines[i], count=1)
                        new = re.sub(r"([\"'\s\[,-])(" + re.escape(pub) + r":\d+)", r"\g<1>127.0.0.1:\2", lines[i], count=1)
                        if new != lines[i] and "127.0.0.1:127.0.0.1" not in new:
                            lines[i] = new
            names = {f["workload"].split(":", 1)[1] for f in fs if f["rule"] in
                     ("no-new-privileges-missing", "cap-drop-missing")}
            skip = {f["workload"].split(":", 1)[1] for f in fs if f["rule"] in SKIP_BASELINE}
            if names - skip and "x-hardening" not in text and "&hardening" not in text:
                doc = Y.load(text)
                svcs = doc.get("services") or {}
                inserts = []
                for n in sorted(names - skip):
                    svc = svcs.get(n)
                    if not isinstance(svc, dict) or not svc.lc:
                        continue
                    first = min(svc.lc.values())
                    raw = lines[first - 1]
                    ind = len(raw) - len(raw.lstrip(" "))
                    if svc.line != first or "{" in lines[svcs.lc[n] - 1]:
                        continue
                    inserts.append((first - 1, " " * ind + "<<: *hardening\n"))
                for i, ins in sorted(inserts, reverse=True):
                    lines.insert(i, ins)
                if inserts:
                    top = next((i for i, ln in enumerate(lines) if re.match(r"^services\s*:", ln)), 0)
                    lines.insert(top, HARDENING_ANCHOR)
                skipped = sorted(skip & names)
                if skipped:
                    notes.append(f"{rel}: left {', '.join(skipped)} without the baseline anchor: they run "
                                 "privileged or in host namespaces, which needs a person who knows the workload")
            after[rel] = "".join(lines)
            continue
        if kind == "k8s":
            text = text_of(rel)
            lines = text.splitlines(keepends=True)
            inserts = []
            for d in Y.load_all(text):
                if not isinstance(d, dict):
                    continue
                for o in R.k8s_objects(rel, [d]):
                    spec = R.pod_spec(o)
                    if not isinstance(spec, dict):
                        continue
                    flagged = {x["subject"] for x in fs if x.get("workload") == o.ident}
                    if any(x.get("workload") == o.ident and x["rule"] == "sa-token-automount" for x in fs) and \
                            "automountServiceAccountToken" not in spec and "containers" in spec.lc:
                        ln = spec.lc["containers"]
                        ind = len(lines[ln - 1]) - len(lines[ln - 1].lstrip(" "))
                        inserts.append((ln - 1, " " * ind + "automountServiceAccountToken: false\n"))
                    for _, c in R.containers(spec):
                        who = f"{o.ident} container '{c.get('name') or '?'}'"
                        if who not in flagged or "securityContext" in c or "image" not in c.lc:
                            continue
                        ln = c.lc["image"]
                        raw = lines[ln - 1]
                        if "{" in raw:
                            notes.append(f"{rel}: {who} is written in flow style; add its securityContext by hand")
                            continue
                        body = raw.lstrip(" ")
                        ind = len(raw) - len(body)
                        if body.startswith("- "):
                            ind += 2
                        inserts.append((ln, "".join(" " * ind + s + "\n" for s in K8S_SC)))
            for i, ins in sorted(inserts, key=lambda x: -x[0]):
                if i == len(lines) and lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.insert(i, ins)
            after[rel] = "".join(lines)
    edits = [{"file": f, "old": (root / f).read_text(errors="surrogateescape"), "new": t,
              "why": "container-hardening suggested fix"} for f, t in after.items()
             if t != (root / f).read_text(errors="surrogateescape")]
    edits += [{"file": f, "create": True, "new": t, "why": "container-hardening suggested .dockerignore"}
              for f, t in created.items()]
    return edits, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--edits", help="the agent's structured edits (JSON list or JSONL)")
    ap.add_argument("--suggest", metavar="SCAN_JSONL", help="add the mechanical fixes for this scan's findings")
    ap.add_argument("--edits-out", help="also write the combined edits here, for review")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not a.edits and not a.suggest:
        ap.error("give --edits FILE and/or --suggest SCAN_JSONL")
    edits = load_edits(a.edits) if a.edits else []
    if a.suggest:
        sugg, notes = suggest(a.repo, wah_ci.load_jsonl(a.suggest))
        touched = {e.get("file") for e in edits}
        edits += [e for e in sugg if e["file"] not in touched]
        for n in notes:
            print(f"info: {n}", file=sys.stderr)
    if a.edits_out:
        Path(a.edits_out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.edits_out).write_text(json.dumps(edits, indent=2) + "\n")
    text, problems, top = build(a.repo, edits)
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    if problems:
        return 1
    if not text:
        print("error: the edits change nothing", file=sys.stderr)
        return 1
    out = Path(a.out).resolve()
    if out.is_relative_to(Path(a.repo).resolve()) and not out.is_relative_to(Path(a.repo).resolve() / "reports"):
        print("error: write the patch to the reports directory, not into the repo's source", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, errors="surrogateescape")
    chk = subprocess.run(["git", *wah_ci.GIT_SAFE, "apply", "--check", "--verbose", str(out)], cwd=str(top),
                         capture_output=True, text=True, timeout=60)
    if chk.returncode != 0:
        print(f"error: git apply --check failed: {chk.stderr.strip()[:500]}", file=sys.stderr)
        return 1
    print(f"wrote {a.out}; git apply --check passed from {top}. Nothing was applied: review it, then run "
          f"`git apply {a.out}` there.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
