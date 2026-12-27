#!/usr/bin/env python3
"""container-hardening mkpatch: turn structured edits into a unified diff, check it with `git apply --check`, and
write it to a .patch file. Never changes the repo. Standard library only.

Hand-written hunk headers (@@ -l,n +l,n @@) are easy to get wrong; here the agent gives the exact old text and its
replacement, and difflib computes the diff.

Edits file (JSON list, or JSONL):
  {"file": "compose.yaml", "old": "<exact text, must occur once>", "new": "<replacement>", "why": "drop the socket",
   "fingerprints": ["<scan fingerprint this fixes>"], "autonomy": "agent"|"human", "breaking_change": false}
  {"file": "k8s/netpol.yaml", "create": true, "new": "<whole new file>"}

An edit that says "autonomy": "agent" must only fix findings whose autonomy is agent in a fresh scan: a drafting
agent can't widen its own scope. Make one patch per tier (the auto-safe fixes, then each review-gated change).

Auto-safe patch: `--from-plan PLAN` builds the patch from the remediation plan's auto-safe items (report.py --plan):
the skill's own exact edits (ch_fix.py), each line rechecked against its hash, so a file that changed since the
scan is skipped, not forced.

Suggested fixes: `--suggest SCAN.jsonl` writes the mechanical fixes for the findings in a scan as edits (and
`--edits-out` saves them for review), then builds the same checked patch. They are a starting point for review,
never applied:
  * the auto-safe fixes, exactly as the scan's `fix` gives them (one source of truth, ch_fix.py): Compose
    no-new-privileges:true and cap_drop: [ALL] written into each block-style service, Kubernetes
    allowPrivilegeEscalation: false into a container's existing securityContext
  * Dockerfile with no non-root USER: `USER 10001` before the final stage's CMD/ENTRYPOINT
  * no .dockerignore for a COPY . context: a new .dockerignore; an incomplete one: the missing patterns appended
  * database/admin ports published on every interface: bound to 127.0.0.1
  * Kubernetes containers with no securityContext: the restricted-profile block after `image:` (it includes
    allowPrivilegeEscalation: false, so that container's own auto-safe fix is left out)
  * pods that mount the service account token: automountServiceAccountToken: false
Privileged and host-namespace services, RBAC and NetworkPolicy changes need a person who knows the workload; the
cookbooks give those fixes for the agent to write as edits.

--verify applies the patch to a temporary copy of the repo (the repo itself is never touched) and checks: it
applies; changed YAML files still parse with the skill's reader, Dockerfiles still parse, JSON still loads; every
target fingerprint is gone with nothing of the same rule, file and workload in its place; no new finding appears;
and the escape or pivot chains the targets were steps of are broken or still open. It writes a JSON verdict
(--verify-out) and exits 1 on any failure. It never builds, pulls or runs anything.

Usage
  mkpatch.py --repo DIR --edits edits.json --out reports/container-hardening-<date>.patch [--verify [--verify-out F]]
  mkpatch.py --repo DIR --from-plan reports/remediation-plan.json --out reports/X-auto.patch --verify
  mkpatch.py --repo DIR --suggest reports/scan.jsonl [--edits edits.json] [--edits-out E.json] --out X.patch
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ch_ci as wah_ci  # noqa: E402
import ch_fix as FX  # noqa: E402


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
K8S_SC = FX.K8S_RESTRICTED
# the findings the restricted securityContext block closes for its container
RESTRICTED_CLOSES = ("allow-privilege-escalation", "run-as-non-root-missing", "writable-rootfs", "cap-drop-missing",
                     "seccomp-missing")
SKIP_BASELINE = FX.SKIP_BASELINE


def _fresh_fixes(repo: str, findings: list[dict]) -> dict:
    """file -> the auto-safe fixes (each with its fingerprint) for the scan's findings, from a fresh scan so the
    hashes match the files on disk."""
    import scan as S
    want = {f["fingerprint"] for f in findings if not f.get("suppressed") and f.get("tag") == "[ch]"}
    out: dict = {}
    for f in S.check(S.collect(repo)):
        if f["fingerprint"] in want and f.get("autonomy") == "agent" and f.get("fix"):
            out.setdefault(f["file"], []).append({**f["fix"], "fingerprint": f["fingerprint"]})
    return out


def suggest(repo: str, findings: list[dict]) -> tuple[list[dict], list[str]]:
    """Whole-file edits for the mechanical fixes, one per file, plus notes on what was left for a person. The
    auto-safe rules use the scan's own deterministic fixes (ch_fix.py), so --suggest and --from-plan never write
    two different edits for one finding."""
    import ch_rules as R
    import ch_yaml as Y
    root = Path(repo).resolve()
    after: dict[str, str] = {}
    created: dict[str, str] = {}
    fps: dict[str, list] = {}
    notes = []
    fixes = _fresh_fixes(str(root), findings)

    def text_of(rel):
        if rel not in after:
            after[rel] = (root / rel).read_text(errors="surrogateescape")
        return after[rel]

    def apply_fixes(rel, lines, skip_lines=()):
        todo = [fx for fx in fixes.get(rel, []) if fx["line"] not in skip_lines]
        applied, skipped = FX.apply_to_lines(lines, todo)
        fps.setdefault(rel, []).extend(fx["fingerprint"] for fx in applied)
        notes.extend(skipped)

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
                        fps.setdefault(target, []).append(f["fingerprint"])
                elif f["rule"] == "dockerignore-incomplete" and f.get("dockerignore"):
                    ig = f["dockerignore"]
                    leaks = [x.strip() for x in f["subject"].split(",") if x.strip()]
                    cur = text_of(ig)
                    add = [x if "/" not in x else x for x in leaks if x not in cur.splitlines()]
                    if add:
                        after[ig] = cur + ("" if cur.endswith("\n") or not cur else "\n") + \
                            "# added by container-hardening mkpatch\n" + "\n".join(add) + "\n"
                        fps.setdefault(ig, []).append(f["fingerprint"])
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
                    fps.setdefault(rel, []).append(f["fingerprint"])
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
                        if "127.0.0.1:" in lines[i]:
                            fps.setdefault(rel, []).append(f["fingerprint"])
            # no-new-privileges and cap_drop: the scan's deterministic fixes (ch_fix.py), in place
            apply_fixes(rel, lines)
            names = {f["workload"].split(":", 1)[1] for f in fs if f["rule"] in
                     ("no-new-privileges-missing", "cap-drop-missing")}
            skip = {f["workload"].split(":", 1)[1] for f in fs if f["rule"] in SKIP_BASELINE}
            skipped = sorted(skip & names)
            if skipped:
                notes.append(f"{rel}: left {', '.join(skipped)} without no-new-privileges and cap_drop: they run "
                             "privileged or in host namespaces, which needs a person who knows the workload")
            fixed = set(fps.get(rel, []))
            left = sorted({f["workload"].split(":", 1)[1] for f in fs if f["rule"] in
                           ("no-new-privileges-missing", "cap-drop-missing") and f["fingerprint"] not in fixed}
                          - skip)
            if left:
                notes.append(f"{rel}: no-new-privileges / cap_drop left for a person on {', '.join(left)} (flow "
                             "style, a shared anchor, cap_add, or an explicit opt-out: see each finding's "
                             "autonomy_reason)")
            after[rel] = "".join(lines)
            continue
        if kind == "k8s":
            text = text_of(rel)
            lines = text.splitlines(keepends=True)
            inserts = []
            full_block_at = set()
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
                        fps.setdefault(rel, []).extend(x["fingerprint"] for x in fs if x.get("workload") == o.ident
                                                       and x["rule"] == "sa-token-automount")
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
                        full_block_at.add(ln)
                        fps.setdefault(rel, []).extend(x["fingerprint"] for x in fs if x.get("subject") == who and
                                                       x["rule"] in RESTRICTED_CLOSES)
            # allowPrivilegeEscalation: false from the scan's fixes, except where the restricted block goes in
            # (it carries the same line); fixes replace lines in place, so the insert positions still hold
            apply_fixes(rel, lines, skip_lines=full_block_at)
            for i, ins in sorted(inserts, key=lambda x: -x[0]):
                if i == len(lines) and lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.insert(i, ins)
            after[rel] = "".join(lines)
    edits = [{"file": f, "old": (root / f).read_text(errors="surrogateescape"), "new": t,
              "why": "container-hardening suggested fix", **({"fingerprints": fps[f]} if fps.get(f) else {})}
             for f, t in after.items() if t != (root / f).read_text(errors="surrogateescape")]
    edits += [{"file": f, "create": True, "new": t, "why": "container-hardening suggested .dockerignore",
               **({"fingerprints": fps[f]} if fps.get(f) else {})} for f, t in created.items()]
    return edits, notes


def edits_from_plan(repo: str, plan_path: str) -> tuple[list[dict], list[str]]:
    """One whole-file edit per file for the plan's auto-safe items (autonomy agent, with the skill's deterministic
    fix). Each line is read from disk and must hash to fix.old_sha256: if the file changed since the scan, the
    item is skipped."""
    plan = json.loads(Path(plan_path).read_text())
    root = Path(repo).resolve()
    by_file: dict = {}
    skipped = []
    for it in plan.get("items", []):
        fx = it.get("fix")
        if it.get("autonomy") != "agent" or not fx:
            continue
        if FX.file_text(root, str(fx.get("file") or "")) is None:
            skipped.append(f"{fx.get('file')}: not a file in the repo")
            continue
        if FX.hidden_new(fx):
            skipped.append(f"{fx['file']}:{fx['line']}: the replacement holds hidden characters")
            continue
        by_file.setdefault(fx["file"], []).append({**fx, "fingerprint": it["fingerprint"], "rule": it["rule"]})
    edits = []
    for rel, fixes in by_file.items():
        text = FX.file_text(root, rel)
        new, applied, sk = FX.apply_fixes(text, fixes)
        skipped += sk
        if applied:
            edits.append({"file": rel, "old": text, "new": new,
                          "why": ", ".join(sorted({fx["rule"] for fx in applied})) + " (deterministic fix)",
                          "fingerprints": [fx["fingerprint"] for fx in applied], "autonomy": "agent",
                          "breaking_change": False})
    return edits, skipped


def _scan(repo: str, tracked_from: str | None = None) -> list[dict]:
    import scan as S
    inv = S.collect(repo)
    if tracked_from is not None:  # a copy without .git: use the real repo's committed-file list
        inv.tracked = S.git_tracked(Path(tracked_from).resolve())
    return S.check(inv)


def scope_problems(repo: str, edits: list[dict], findings: list[dict] | None = None) -> list[str]:
    """An edit marked autonomy agent may only fix agent-autonomy findings, and must name them."""
    claimed = [e for e in edits if e.get("autonomy") == "agent"]
    if not claimed:
        return []
    by_fp = {f["fingerprint"]: f for f in (findings if findings is not None else _scan(repo))}
    out = []
    for k, e in enumerate(edits, 1):
        if e.get("autonomy") != "agent":
            continue
        fps = e.get("fingerprints") or []
        if not fps:
            out.append(f"edit {k}: autonomy agent needs the fingerprints it fixes")
        for fp in fps:
            f = by_fp.get(fp)
            if f is None:
                out.append(f"edit {k}: fingerprint {fp} isn't in a fresh scan (rescan, or the files changed)")
            elif (f.get("fix") or {}).get("file") != e.get("file"):
                out.append(f"edit {k}: {f['rule']}'s fix is in {(f.get('fix') or {}).get('file') or f['file']}, not "
                           f"{e.get('file')}; an auto-safe edit may only change the file of the fix it names")
            elif f.get("autonomy") != "agent":
                out.append(f"edit {k}: {f['rule']} at {f['file']}:{f['line']} is autonomy {f.get('autonomy')}, "
                           "so this edit is review-gated; mark it autonomy human and put it in its own patch")
    return out


SKIP_COPY = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "target", ".tox",
             ".mypy_cache", ".pytest_cache", "reports"}


def _key(f):
    return (f["rule"], f["file"], f.get("workload"))


def _parse_problem(path: Path, rel: str) -> str | None:
    import ch_rules as R
    import ch_yaml as Y
    import scan as S
    t = path.read_text(errors="surrogateescape")
    try:
        if re.search(r"(?i)\.ya?ml$", rel):
            Y.load_all(t)
        elif path.suffix == ".json":
            json.loads(t)
        elif S.DOCKERFILE_RE.search(path.name):
            if not R.stages_of(R.parse_dockerfile(t))[0]:
                return f"{rel}: no FROM stage after the patch"
    except Exception as x:  # noqa: BLE001 - any parser failure is the verdict
        return f"{rel}: {type(x).__name__}: {x}"
    return None


def verify(repo: str, patch: Path, top: Path, edits: list[dict]) -> dict:
    """Apply the patch to a copy and compare scans and surfaces before and after."""
    import surface as SF
    root = Path(repo).resolve()
    sub = os.path.relpath(root, top)
    targets = sorted({fp for e in edits for fp in e.get("fingerprints") or []})
    import hashlib
    res = {"skill": "container-hardening", "patch": str(patch), "patch_sha256": hashlib.sha256(Path(patch).read_bytes()).hexdigest(),
           "targets": targets, "checks": {}, "ok": False}
    before = _scan(str(root))
    with tempfile.TemporaryDirectory(prefix="ch-verify-") as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(top, copy, symlinks=True, ignore=shutil.ignore_patterns(*SKIP_COPY))
        ap = subprocess.run(["git", *wah_ci.GIT_SAFE, "apply", "--whitespace=nowarn", str(patch)], cwd=str(copy),
                            capture_output=True, text=True, timeout=120,
                            env={**os.environ, "GIT_CEILING_DIRECTORIES": str(Path(tmp))})
        res["checks"]["applies"] = ap.returncode == 0
        if ap.returncode != 0:
            res["error"] = ap.stderr.strip()[:500]
            return res
        bad = []
        for e in edits:
            p = copy / sub / e["file"]
            if p.exists():
                why = _parse_problem(p, e["file"])
                if why:
                    bad.append(why)
        res["checks"]["parses"] = not bad
        if bad:
            res["parse_errors"] = bad
        after = _scan(str(copy / sub), tracked_from=str(root))
        b_fp, a_fp = {f["fingerprint"]: f for f in before}, {f["fingerprint"] for f in after}
        bk, ak = Counter(_key(f) for f in before), Counter(_key(f) for f in after)
        still = []
        for fp in targets:
            f = b_fp.get(fp)
            if f is None:
                still.append(f"{fp}: not in the scan before the patch")
            elif fp in a_fp or ak[_key(f)] >= bk[_key(f)]:
                still.append(f"{f['rule']} at {f['file']}:{f['line']} still fires")
        res["checks"]["targets_closed"] = bool(targets) and not still
        if not targets:
            still.append("no target fingerprints given in the edits")
        if still:
            res["still_open"] = still
        new = [{"rule": f["rule"], "file": f["file"], "line": f["line"], "workload": f.get("workload")}
               for f in after if ak[_key(f)] > bk[_key(f)] and f["fingerprint"] not in b_fp]
        res["checks"]["no_new_findings"] = not new
        if new:
            res["new_findings"] = new
        sb, sa = SF.posture(str(root), before), SF.posture(str(copy / sub), after)
        open_after = {(c["workload"], c["blast_radius"]) for c in sa["chains"]}
        chains = []
        for c in sb["chains"]:
            fps = {x for s in c["steps"] for x in (s.get("fingerprints") or [s.get("fingerprint")]) if x}
            if fps & set(targets):
                chains.append({"workload": c["workload"], "blast_radius": c["blast_radius"],
                               "status": "open" if (c["workload"], c["blast_radius"]) in open_after else "broken"})
        res["chains"] = chains
    res["ok"] = all(res["checks"].values())
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--edits", help="the agent's structured edits (JSON list or JSONL)")
    ap.add_argument("--suggest", metavar="SCAN_JSONL", help="add the mechanical fixes for this scan's findings")
    ap.add_argument("--from-plan", metavar="PLAN", help="build the patch from the plan's auto-safe items")
    ap.add_argument("--edits-out", help="also write the combined edits here, for review")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify", action="store_true", help="apply to a temporary copy and rescan (see above)")
    ap.add_argument("--verify-out", help="write the verification verdict (JSON) here (default: <out>.verify.json)")
    a = ap.parse_args(argv)
    if a.from_plan and (a.edits or a.suggest):
        ap.error("--from-plan builds the auto-safe patch on its own; put review-gated edits in a separate patch")
    if not a.edits and not a.suggest and not a.from_plan:
        ap.error("give --edits FILE, --suggest SCAN_JSONL or --from-plan PLAN")
    if a.from_plan:
        edits, skipped = edits_from_plan(a.repo, a.from_plan)
        for x in skipped:
            print(f"skip: {x}", file=sys.stderr)
        if not edits:
            print("error: no auto-safe item with a current deterministic fix in the plan", file=sys.stderr)
            return 1
    else:
        edits = load_edits(a.edits) if a.edits else []
        if any(e.get("autonomy") == "agent" for e in edits):
            print("error: an --edits file can't mark an edit autonomy agent: auto-safe edits come only from "
                  "--from-plan, which builds them from a fresh scan. Mark drafted edits autonomy human", file=sys.stderr)
            return 1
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
    problems += scope_problems(a.repo, edits)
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
    if a.verify:
        res = verify(a.repo, out, top, edits)
        # the verdict always goes to a file (default: next to the patch), so the patch and its verdict travel
        # together into auto-remediate's apply-patch, which binds them by patch_sha256
        vout = Path(a.verify_out or f"{a.out}.verify.json")
        vout.parent.mkdir(parents=True, exist_ok=True)
        vout.write_text(json.dumps(res, indent=2) + "\n")
        print(f"wrote the verify verdict to {vout}", file=sys.stderr)
        for k, v in res["checks"].items():
            print(f"  {'ok ' if v else 'FAIL'} {k}", file=sys.stderr)
        for k in ("still_open", "new_findings", "parse_errors"):
            for x in res.get(k, []):
                print(f"       {k}: {x}", file=sys.stderr)
        for c in res.get("chains", []):
            print(f"  chain {c['workload']} -> {c['blast_radius']}: {c['status']}", file=sys.stderr)
        print("verify: " + ("passed" if res["ok"] else "FAILED"), file=sys.stderr)
        return 0 if res["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
