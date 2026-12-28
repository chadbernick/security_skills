#!/usr/bin/env python3
"""sec-lab remediate: apply the fixes the hardening skills hand off, only when explicitly told to: the exact changes a
skill marks auto-safe, and, one at a time, a drafted patch the producing skill verified and a person approved.
Never anything it computes itself. Standard library only, plus `git`, `docker` and the ecosystem package
managers when they're already on PATH.

This is the one tool in this repo that is allowed to write to a scanned repo's files. Every skill identifies,
decides and drafts; this applies. The contract is docs/REMEDIATION-HANDOFF.md. The safety design is layered:

  1. Scope: only findings whose skill marked them autonomy "agent" AND gave the exact change (`fix`: an edit with
     the SHA-256 of the line it replaces; `fix_command` + `fix_cwd` for a dependency) are touched, recomputed
     from a fresh scan at apply time. A bare "agent" claim is human; a company override can't create a change.
  2. Staleness guard: an edit is written only if the line on disk hashes to `old_sha256` (the old line is never
     stored or printed), to a path inside the repo with no symlink on the way. A command runs only if it's an
     allowlisted package manager on PATH, has no shell characters, runs without a shell, in a folder inside the
     repo, with install scripts and plugins off; one that would still run repo code is left to a person.
  3. Dry-run by default: `plan` only reads. `apply` and `apply-patch` need --yes.
  4. Every attempt, applied or not, is written to pipeline/state/<company>/remediations/<run-id>.jsonl; text aimed
     at an AI gets its git blame (commit, author, date) recorded before the fix removes it.
  5. Git: the repo's hooks, fsmonitor and pager never run. The tracked tree must be clean; the first fix moves the
     work tree to a new branch (sec/auto-remediate-<run-id>), each fix is one commit holding only its files, and a
     PR description is written next to the log. Never a push, never a PR.

Blocks above the layers: a repo with a malicious-package finding gets no automated change at all (its machine
may be compromised, and package managers run install scripts). A drafted patch is refused when the skill's plan
gate is closed or a fresh scan finds text aimed at an AI in the repo, since an LLM agent wrote it, and when it
touches CI, hooks, git metadata or a suppression file (unless the person names the path), or makes a symlink or an
executable.

Lanes: auto-safe (`apply`), exact fixes a person approves one at a time bound to their hash (`apply-approved`), a
drafted patch a person approved (`apply-patch`), and incident containment the commander names (`contain`, see
containment.py). Coverage: whatever the skills mark with an exact change (their SKILL.md lists the rules), plus one
native fixer, container-hardening's image-unpinned, pinned to a digest already in the local Docker daemon.

Usage
  remediate.py plan        --company company.yaml [--system PATH] [--select ID ...] [--min-severity S] [--kev-only]
                           [--offline]
  remediate.py apply       ... the same filters ... [--branch NAME | --on-current-branch | --no-commit] --yes
  remediate.py apply-approved --company company.yaml --approve SELECT_ID=FIX_SHA256 [--approve ...] --yes
  remediate.py contain     --company company.yaml --system PATH --handoff H.json --case ID
                           --disable-tool NAME | --disable-mcp SERVER [...] [--yes]
  remediate.py apply-patch --company company.yaml --system PATH --patch P [--verify V.json] --plan PLAN.json
                           [--allow-path PATH ...] [--branch NAME | --on-current-branch | --no-commit] --yes
  remediate.py log         --company company.yaml
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod  # dataclasses in the loaded module look themselves up by module name
    spec.loader.exec_module(mod)
    return mod


pipeline = _load_module("seclab_pipeline", HERE / "pipeline.py")
containment = _load_module("seclab_containment", HERE / "containment.py")
ctscan = _load_module("seclab_ctscan_remediate", ROOT / "skills/container-hardening/scripts/scan.py")


VERSION = "0.3.1"


class Plan:
    """One remediation candidate: what would change, and how to actually do it. `apply_fn()` is only ever
    called by `apply`, never by `plan`."""

    def __init__(self, finding, kind, description, apply_fn, can_apply=True, why_not=""):
        self.finding = finding
        self.kind = kind              # "edit-file" | "run-command" | "no-fix"
        self.description = description
        self.apply_fn = apply_fn      # callable() -> dict(result)
        self.can_apply = can_apply
        self.why_not = why_not

    def to_dict(self):
        f = self.finding
        raw = f.get("raw") or {}
        sp = f.get("skill_plan") or {}
        return {"select_id": pipeline.select_id(f), "skill": f["skill"], "rule": f["id"], "repo": f.get("repo"),
                "location": f.get("location"), "package": f.get("package"), "severity": f.get("severity"),
                "priority": sp.get("priority") or raw.get("priority"), "kev": bool(raw.get("kev")),
                "chain_ids": sp.get("chain_ids") or [], "breaks_chain": bool(sp.get("breaks_chain")),
                "lane": lane(f), **({"review_risk": raw.get("review_risk"), "fix_sha256": fix_sha256(f)}
                                    if lane(f) == "review" else {}),
                "kind": self.kind,
                "description": self.description, "can_apply": self.can_apply, "why_not": self.why_not}


SEVS = ("critical", "high", "medium", "low")


def f_urgency(f):
    """KEV first, then a step that breaks an attack chain (from the skill's plan), then the skill's priority
    (exposure-adjusted, from its plan; cve-triage's own), then severity."""
    raw, sp = f.get("raw") or {}, f.get("skill_plan") or {}
    return (not raw.get("kev"), not sp.get("breaks_chain"), sp.get("priority") or raw.get("priority") or "P9",
            SEVS.index(f.get("severity")) if f.get("severity") in SEVS else 9)


PLAN_SCHEMA = "security-skills/remediation-plan/v1"


def load_skill_plans(paths):
    """{(repo, fingerprint): {priority, chain_ids, breaks_chain, plan}} from skills' remediation-plan/v1 files
    (report.py --plan). They only rank and annotate: what can be applied is still decided by a fresh scan."""
    out = {}
    for p in paths or []:
        try:
            doc = json.loads(Path(p).read_text())
        except (OSError, ValueError) as e:
            print(f"warn: {p}: not readable as JSON ({type(e).__name__}); ignored", file=sys.stderr)
            continue
        if doc.get("schema") != PLAN_SCHEMA:
            print(f"warn: {p}: not a {PLAN_SCHEMA} file; ignored", file=sys.stderr)
            continue
        repos = [doc.get("repo")] + [r.get("path") if isinstance(r, dict) else r for r in doc.get("repos") or []]
        repos = {str(Path(r).resolve()) for r in repos if r}
        first = {c.get("break_first") for c in doc.get("chains") or [] if c.get("break_first")}
        for it in doc.get("items") or []:
            fp = it.get("fingerprint")
            if not fp:
                continue
            ann = {"priority": it.get("priority") if it.get("priority") in ("P0", "P1", "P2", "P3") else None,
                   "chain_ids": [str(c)[:40] for c in it.get("chain_ids") or []][:10],
                   "breaks_chain": fp in first, "plan": str(p)}
            for r in repos or {None}:
                out[(r, fp)] = ann
    return out


def annotate(findings, ann):
    for f in findings:
        fp = (f.get("raw") or {}).get("fingerprint")
        repo = str(Path(f["repo"]).resolve()) if f.get("repo") else None
        a = ann.get((repo, fp)) or ann.get((None, fp)) if fp else None
        if a:
            f["skill_plan"] = a


def urgency(p):
    """Plan order: KEV first, then the skill's priority where it gave one (cve-triage), then severity."""
    return f_urgency(p.finding) + (p.finding.get("repo") or "", p.finding.get("location") or "")


def change_key(f):
    """Identity of a finding's exact change (the same edit or command), so the many advisories one upgrade closes
    are applied once; None when there is no exact change."""
    steps = _steps(f.get("raw") or {}) if f.get("skill") != "container-hardening" or f.get("id") != "image-unpinned" \
        else None
    if not steps:
        return None
    return (f.get("repo"), tuple((k, json.dumps(p.get("fix"), sort_keys=True), p.get("fix_command"), p.get("fix_cwd"))
                                 for k, p in steps))


def merge_same_change(candidates):
    """[(finding, [findings closed by the same change])]: one entry per distinct exact change, first one kept."""
    groups, order = {}, []
    for i, f in enumerate(candidates):
        k = change_key(f)
        k = k if k is not None else ("single", i)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(f)
    out = []
    for k in order:  # the most urgent finding speaks for the group (a KEV advisory among them, say)
        g = sorted(groups[k], key=f_urgency)
        out.append((g[0], g[1:]))
    return out


def apply_order(f):
    """Within a file, bottom to top: an insert (several lines under one) shifts every line below it, so the
    edits further down go first and each still finds its line and hash."""
    loc = f.get("location") or ""
    path, _, ln = loc.rpartition(":")
    return (f.get("repo") or "", path if ln.isdigit() else loc, -int(ln) if ln.isdigit() else 0)


# ---------------------------------------------------------------- container-hardening: image digest pinning

def _docker(args, timeout=20):
    try:
        p = subprocess.run(["docker"] + args, capture_output=True, text=True, timeout=timeout)
        return p.stdout.strip(), p.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return "", 1


def plan_image_pin(finding):
    raw = finding["raw"]
    repo = Path(finding["repo"]).resolve()
    image, path, line = raw["subject"], _target(repo, raw.get("file")), raw["line"]
    if path is None or not path.is_file():
        return Plan(finding, "no-fix", f"pin {image}", None, can_apply=False,
                    why_not="the file is outside the repo, missing, or behind a symlink")
    out, code = (("", 1) if not shutil.which("docker") else
                _docker(["inspect", image, "--format", "{{index .RepoDigests 0}}"]))
    digest = out if code == 0 and out and "@sha256:" in out else None
    desc = f"pin FROM {image} to its current local digest"

    if digest is None:
        return Plan(finding, "no-fix", desc, None, can_apply=False,
                    why_not=f"'{image}' has no local digest (pull it first: docker pull {image}); " +
                            ("docker is not on PATH" if not shutil.which("docker") else "not found locally"))

    pinned = digest.split("@")[-1]

    def apply_fn():
        text = path.read_text()
        lines = text.splitlines()
        idx = line - 1
        if idx < 0 or idx >= len(lines) or image not in lines[idx]:
            return {"applied": False, "reason": "the FROM line no longer matches what the scan recorded"}
        before = lines[idx]
        lines[idx] = before.replace(image, f"{image}@{pinned}", 1)
        path.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""))
        return {"applied": True, "before": before, "after": lines[idx]}

    return Plan(finding, "edit-file", f"{desc} ({pinned[:19]}...)", apply_fn)


# ---------------------------------------------------------------- the skills' own exact changes

# What a skill's fix_command may run (cve-triage's dependency commands). Anything else is refused.
COMMAND_BINS = {"npm", "yarn", "pnpm", "cargo", "composer", "go", "uv", "poetry"}
SHELL_CHARS = re.compile(r"[;&|`$<>\n\\]")


def _steps(raw):
    """The exact changes a skill gave for one finding: [(kind, place)] where place carries fix / fix_command /
    fix_cwd / lockfile. A dependency found in several manifests has one place per manifest."""
    places = raw.get("places") if isinstance(raw.get("places"), list) and len(raw.get("places") or []) > 1 else [raw]
    out = []
    for p in places:
        fx = p.get("fix") or {}
        if fx.get("old_sha256") and "new" in fx:
            out.append(("edit", p))
        elif p.get("fix_command"):
            out.append(("command", p))
        else:
            return None  # one place has no exact change: the whole finding goes to a person
    return out


def _inside(repo, rel):
    p = (repo / (rel or ".")).resolve()
    return p if p == repo or p.is_relative_to(repo) else None


def _target(repo, rel):
    """The path for rel inside repo, or None when it resolves outside or any part of it below the repo is a
    symlink: a tracked symlink could point an edit at a file the scan never read (~/.bashrc, another repo)."""
    p = _inside(repo, rel)
    if p is None:
        return None
    q = repo
    for part in Path(rel or ".").parts:
        if part in (".", ""):
            continue
        q = q / part
        if q.is_symlink():
            return None
    return p


def _command(repo, cmd, cwd_rel):
    """(argv, cwd, why-not). Parsed without a shell; the binary must be allowlisted and on PATH, the command must
    be one that runs no code from the repo or its packages once hardened (_harden), and its folder must be inside
    the repo with no symlink on the way."""
    if not isinstance(cmd, str) or SHELL_CHARS.search(cmd):
        return None, None, "the command has characters this tool won't run"
    argv = shlex.split(cmd)
    if not argv or argv[0] not in COMMAND_BINS:
        return None, None, f"'{argv[0] if argv else cmd}' isn't a package manager this tool runs"
    cwd = _target(repo, cwd_rel or ".")
    if cwd is None or not cwd.is_dir():
        return None, None, "the command's folder is outside the repo, missing, or behind a symlink"
    if not shutil.which(argv[0]):
        return None, None, f"'{argv[0]}' is not on PATH; run `{cmd}` yourself in {cwd}"
    runs = _runs_repo_code(argv, repo, cwd)
    if runs:
        return None, None, f"{runs}; run `{cmd}` yourself in {cwd}, where you can watch it"
    return argv, cwd, ""


# Package managers run code: install scripts (npm, pnpm, Yarn, Composer), plugins (Composer, Yarn Berry), a
# repo-vendored Yarn release, a pnpmfile, a project's own build backend when its metadata is dynamic (uv). A repo
# with a vulnerable dependency may also hold a compromised one nobody has catalogued yet, so every command runs with
# scripts and plugins off, and a command that would still run repo code is refused (a person runs it).
def _harden(argv):
    """(argv, extra env) with install scripts, plugins and hooks turned off for this package manager."""
    b, sub = argv[0], (argv[1] if len(argv) > 1 else "")
    env = {}
    if b in ("npm", "pnpm"):
        argv = argv + ["--ignore-scripts"] + (["--ignore-pnpmfile"] if b == "pnpm" else [])
        env["npm_config_ignore_scripts"] = "true"
    elif b == "yarn":
        if sub == "up" or any(a.startswith("--mode") for a in argv):  # Yarn Berry
            env["YARN_ENABLE_SCRIPTS"] = "false"
        else:  # Yarn classic
            argv = argv + ["--ignore-scripts"]
    elif b == "composer":
        argv = argv + ["--no-scripts", "--no-plugins"]
    elif b == "poetry" and sub == "add":
        argv = argv + ["--lock"]  # update pyproject and the lockfile; install nothing
    elif b == "uv" and sub == "lock":
        argv = argv + ["--no-build"]  # resolve from wheels: no dependency's build backend runs
    return argv, env


def _up(repo, cwd, name):
    """The nearest `name` from cwd up to the repo root, or None."""
    d = cwd
    while True:
        if (d / name).is_file():
            return d / name
        if d == repo or repo not in d.parents:
            return None
        d = d.parent


def _runs_repo_code(argv, repo, cwd):
    """Why this command would run code from the repo even hardened, or ''."""
    b = argv[0]
    if b == "yarn":
        rc = _up(repo, cwd, ".yarnrc.yml")
        text = rc.read_text(errors="replace") if rc else ""
        if re.search(r"(?m)^\s*(yarnPath|plugins)\s*:", text):
            return "this repo runs Yarn from a release or plugins checked into the repo (.yarnrc.yml yarnPath / plugins)"
    if b in ("uv", "poetry"):
        pp = cwd / "pyproject.toml"
        try:
            import tomllib
            doc = tomllib.loads(pp.read_text()) if pp.is_file() else {}
        except (ValueError, OSError):
            return "pyproject.toml couldn't be read"
        if (doc.get("project") or {}).get("dynamic") or (doc.get("build-system") or {}).get("backend-path"):
            return ("resolving it builds this project first (dynamic metadata or an in-tree build backend), which "
                    "runs the repo's own code")
    return ""


def _edit(repo, fx):
    """Apply one skill edit. The staleness guard is the hash of the line the skill saw; the old line is never
    stored or printed (for hidden-Unicode findings it is the attack text). A multi-line `new` starts with the old
    line unchanged, so several inserts under one line each still find their line."""
    path = _target(repo, fx.get("file"))
    if path is None or not path.is_file():
        return {"applied": False, "reason": "the fix points outside the repo, at a missing file, or through a symlink"}
    text = path.read_text(errors="surrogateescape")
    lines = text.splitlines(keepends=True)
    i = int(fx["line"]) - 1
    if not 0 <= i < len(lines):
        return {"applied": False, "reason": "the line no longer exists; rescan first"}
    cur = lines[i].rstrip("\r\n")
    if hashlib.sha256(cur.encode("utf-8", "surrogateescape")).hexdigest() != fx["old_sha256"]:
        return {"applied": False, "reason": "the line no longer matches what the scan recorded; rescan first"}
    new = fx["new"]
    if "\n" in new and not new.startswith(cur + "\n"):
        return {"applied": False, "reason": "a multi-line fix must start with the line it replaces; refusing"}
    lines[i] = new + lines[i][len(cur):]
    path.write_text("".join(lines), errors="surrogateescape")
    return {"applied": True, "file": fx["file"], "line": fx["line"], "before_sha256": fx["old_sha256"],
            "after": new}


def _run(argv, cwd):
    argv, extra = _harden(argv)
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=600, env={**os.environ, **extra})
        return {"applied": p.returncode == 0, "command": shlex.join(argv), "cwd": str(cwd), "exit_code": p.returncode,
                "env": extra, "stdout": p.stdout[-4000:], "stderr": p.stderr[-4000:]}
    except subprocess.TimeoutExpired:
        return {"applied": False, "command": shlex.join(argv), "reason": "timed out after 600s"}


def lane(f):
    """auto-safe: the skill marked it agent with the exact change (apply). review: the skill computed the exact
    change but a person approves each one (apply-approved, bound to fix_sha256). manual: everything else."""
    raw = f.get("raw") or {}
    if f.get("autonomy") == "agent":
        return "auto-safe"
    if raw.get("autonomy") == "human" and raw.get("draft") == "deterministic" and raw.get("review_risk") and \
            pipeline.exact_change(raw) and f.get("autonomy") == "human":
        return "review"
    return "manual"


def fix_sha256(f):
    """The hash a person's approval binds to: every exact step the skill gave (edit or command), canonical JSON."""
    steps = _steps(f.get("raw") or {}) or []
    canon = [{"kind": k, "fix": p.get("fix"), "fix_command": p.get("fix_command"), "fix_cwd": p.get("fix_cwd"),
              "refresh": (p.get("lockfile") or {}).get("refresh")} for k, p in steps]
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def plan_skill_fix(finding):
    """A skill's exact change (docs/REMEDIATION-HANDOFF.md): `fix` edits, `fix_command`s, and the lockfile refresh
    after an edit. Nothing is guessed: no exact change from the skill, no automated fix."""
    raw = finding.get("raw") or {}
    repo = Path(finding["repo"]).resolve()
    steps = _steps(raw)
    label = f"{finding['skill']}:{finding['id']}"
    if not steps:
        return Plan(finding, "no-fix", label, None, can_apply=False,
                    why_not="the skill gave no exact change for this finding; see its cookbook")
    prepared, descs, why = [], [], []
    for kind, p in steps:
        if kind == "edit":
            fx, cwd = p["fix"], None
            descs.append(f"{fx['file']}:{fx['line']} -> {fx['new'].strip()[:120]}")
            refresh = (p.get("lockfile") or {}).get("refresh")
            argv = None
            if refresh:
                argv, cwd, w = _command(repo, refresh, p.get("fix_cwd") or os.path.dirname(fx["file"]))
                if argv is None:
                    why.append(f"after the edit, the lockfile needs `{refresh}`: {w}")
                descs.append(f"then `{refresh}`")
            prepared.append(("edit", fx, argv, cwd if refresh and argv else None))
        else:
            argv, cwd, w = _command(repo, p["fix_command"], p.get("fix_cwd"))
            descs.append(f"`{p['fix_command']}` in {p.get('fix_cwd') or '.'}")
            if argv is None:
                why.append(w)
            prepared.append(("command", None, argv, cwd))
    kind = "edit-file" if all(k == "edit" for k, *_ in prepared) else "run-command" if \
        all(k == "command" for k, *_ in prepared) else "edit-file+command"
    if why:
        return Plan(finding, kind, "; ".join(descs), None, can_apply=False, why_not="; ".join(why))

    def apply_fn():
        results = []
        for k, fx, argv, cwd in prepared:
            r = _edit(repo, fx) if k == "edit" else _run(argv, cwd)
            results.append(r)
            if not r.get("applied"):
                break
            if k == "edit" and argv:
                results.append(_run(argv, cwd))
                if not results[-1].get("applied"):
                    break
        ok = all(r.get("applied") for r in results) and len(results) >= len(prepared)
        out = {"applied": ok, "steps": results}
        if not ok:
            out["reason"] = next((r.get("reason") or f"exit {r.get('exit_code')}" for r in results
                                  if not r.get("applied")), "incomplete")
        return out

    return Plan(finding, kind, "; ".join(descs), apply_fn)


# ---------------------------------------------------------------- dispatch

def build_plan(finding):
    if finding["skill"] == "container-hardening" and finding["id"] == "image-unpinned":
        return plan_image_pin(finding)  # needs the local Docker daemon, which no skill uses
    return plan_skill_fix(finding)



def gather_candidates(cfg, system, use_nvd, policy, offline, select=None, lanes=("auto-safe",)):
    """Always a fresh scan, never the cached snapshot: a stale cache must never widen or narrow what gets
    touched. Returns only findings whose autonomy, recomputed right now, is 'agent'. `select`, if given,
    further narrows to only the finding(s) whose select_id is in that set (see pipeline.select_id)."""
    findings = pipeline.scan_company(cfg, use_nvd, policy, offline)
    if system:
        findings = [f for f in findings if f.get("repo") == system]
    # A known-malicious package in a repo means its machine and credentials may be compromised, and a package
    # manager run there executes install scripts: nothing in that repo is remediated automatically (cve-triage's
    # plan says blocked_scope "all"; the incident-triage / incident-response skills take over).
    compromised = {f.get("repo") for f in findings if f.get("skill") == "cve-triage" and (f.get("raw") or {}).get(
        "malicious")}
    for r in sorted(x for x in compromised if x):
        print(f"warn: {r} has a malicious package finding; skipping every automated fix there (incident first)",
              file=sys.stderr)
    candidates = [f for f in findings if lane(f) in lanes and f.get("repo") not in compromised]
    if select:
        by_id = {pipeline.select_id(f): f for f in candidates}
        missing = set(select) - set(by_id)
        if missing:
            print(f"warn: --select id(s) not found among current agent-safe findings (rescan if the code "
                 f"changed, or check the id): {', '.join(sorted(missing))}", file=sys.stderr)
        candidates = [by_id[i] for i in select if i in by_id]
    return candidates


# ---------------------------------------------------------------- drafted patches (a person said yes to this one)

SKILL_SCANNER = {"llm-app-hardening": "llmscan", "container-hardening": "ctscan", "web-app-hardening": "wscan",
                 "pq-migrate": "pqscan"}
# text aimed at an AI that a fresh scan can see (the plans' gate also closes on triage records)
GATE_RULES = {"prompt-injection-text", "hidden-unicode", "tool-poisoning", "prompt-injection-in-repo"}


def _key(f):
    return (f["rule"], f["file"], f.get("tool"))


# Paths a drafted patch may not touch unless the person names each one (--allow-path): CI and hooks run with the
# repo's secrets on the next push; suppression and decision files hide findings; git metadata changes what git runs.
PROTECTED = re.compile(r"(^|/)(\.git/|\.github/workflows/|\.github/actions/|\.gitlab-ci\.yml$|\.gitlab/|\.circleci/|"
                       r"\.buildkite/|Jenkinsfile$|azure-pipelines\.ya?ml$|bitbucket-pipelines\.yml$|\.travis\.yml$|"
                       r"\.husky/|\.pre-commit-config\.yaml$|\.gitattributes$|\.gitmodules$|\.gitconfig$|"
                       r"\.(llm|web)-hardening-ignore\.json$|\.container-hardening-ignore\.json$|\.pq-migrate-ignore\.json$|"
                       r"cve-decisions\.jsonl$|[^/]*\.vex\.json$|\.trivyignore$|\.grype\.ya?ml$|\.semgrepignore$|"
                       # what coding agents and IDEs read or run on a developer's machine: instructions, MCP servers,
                       # hooks, tasks, dev containers
                       r"AGENTS\.md$|CLAUDE\.md$|GEMINI\.md$|\.cursorrules$|\.cursor/|\.windsurfrules$|\.windsurf/|"
                       r"\.clinerules|\.roo/|\.kiro/|\.claude/|\.mcp\.json$|mcp\.json$|\.vscode/|\.idea/|"
                       r"\.devcontainer/|\.envrc$|copilot-instructions\.md$|[^/]*\.instructions\.md$|\.github/prompts/|"
                       r"\.github/copilot/|\.aider[^/]*$|\.continue/|\.zed/)")


def patch_files(cwd, patch):
    """(paths the patch touches, problems): every path from git's own parse of the patch, and a problem for a
    symlink it would create, a file it would make executable, or a protected path."""
    r = _git(cwd, "apply", "--numstat", "-z", str(patch))
    if r.returncode != 0:
        return [], [f"git couldn't parse the patch: {r.stderr.strip()[:200]}"]
    toks, paths, i = r.stdout.split("\0"), [], 0
    while i < len(toks):
        tok = toks[i]
        if not tok:
            i += 1
            continue
        parts = tok.split("\t")
        if len(parts) == 3 and parts[2]:
            paths.append(parts[2])
            i += 1
        else:  # a rename: "added\tdeleted\t" then the old and the new path
            paths += [x for x in toks[i + 1:i + 3] if x]
            i += 3
    summ = _git(cwd, "apply", "--summary", str(patch)).stdout
    problems = []
    for ln in summ.splitlines():
        m = re.search(r"\bmode (?:change \d+ => )?(\d{6}) (.+)$", ln.strip())
        if m and m.group(1) == "120000":
            problems.append(f"it creates a symlink ({m.group(2)})")
        elif m and m.group(1) == "100755":
            problems.append(f"it makes a file executable ({m.group(2)})")
    return sorted(set(paths)), problems


def apply_patch(cfg, system, patch, verify_path, plan_path, offline, commit=True, allow=(), run_id=None,
                branch=None, on_current=False, session=None):
    """Apply one drafted patch, after its skill's `mkpatch --verify` passed and a person approved this patch. The
    checks are redone here, not trusted: the verdict must be for these exact bytes, the plan's gate must be open,
    the repo must not hold a malicious package or text aimed at an AI, every target must still be open, and after
    applying, a rescan must show the targets closed and nothing new; otherwise the patch is reversed."""
    import collections
    rec = {"kind": "drafted-patch", "patch": str(patch), "repo": system, "repo_resolved": str(Path(system).resolve())}
    repo = Path(system).resolve()
    verify_path = Path(verify_path or f"{patch}.verify.json")
    if not verify_path.is_file():
        return {**rec, "action": "refused", "reason": f"no verify verdict at {verify_path} (run the skill's mkpatch "
                                                      "with --verify)"}
    v = json.loads(verify_path.read_text())
    plan = json.loads(Path(plan_path).read_text())
    body = Path(patch).read_bytes()
    skill = v.get("skill")
    problems = []
    if not v.get("ok"):
        problems.append("the skill's --verify didn't pass")
    if v.get("patch_sha256") != hashlib.sha256(body).hexdigest():
        problems.append("the verify verdict is for a different patch (hash mismatch)")
    if skill not in SKILL_SCANNER or plan.get("skill") != skill:
        problems.append(f"the plan ({plan.get('skill')}) and the verdict ({skill}) aren't from the same supported skill")
    if plan.get("auto_remediate_blocked"):
        problems.append(f"the plan's gate is closed: {plan.get('blocked_reason')}")
    if not v.get("targets"):
        problems.append("the verdict names no target findings")
    if problems:
        return {**rec, "action": "refused", "reason": "; ".join(problems)}
    repos = [r for r in cfg["repos"] if Path(r["path"]).resolve() == repo]
    if not repos or (plan.get("repo") and Path(plan["repo"]).resolve() != repo):
        return {**rec, "action": "refused", "reason": "the repo isn't in the company config, or the plan is for "
                                                      "another repo"}
    findings = pipeline.scan_company({**cfg, "repos": repos}, False, pipeline.triage.POLICY, offline)
    if any(f["skill"] == "cve-triage" and (f.get("raw") or {}).get("malicious") for f in findings):
        return {**rec, "action": "refused", "reason": "the repo has a malicious package finding: incident first"}
    gate = [f["location"] for f in findings if f["id"] in GATE_RULES]
    if gate:
        return {**rec, "action": "refused", "reason": f"text aimed at an AI is in the repo now ({', '.join(gate[:3])})"}
    scan = getattr(pipeline, SKILL_SCANNER[skill]).scan
    before = scan([str(repo)])[0]
    open_fps = {f["fingerprint"] for f in before}
    stale = [t for t in v["targets"] if t not in open_fps]
    if stale:
        return {**rec, "action": "refused", "reason": f"{len(stale)} target(s) are no longer open; rescan and redraft"}
    sess = session or (GitSession(repo, run_id or "patch", branch, on_current) if commit else None)
    if sess is not None and sess.git and not sess.ok:
        return {**rec, "action": "refused", "reason": sess.reason}
    cwd = sess.top if sess is not None and sess.git else repo
    pf = Path(patch).resolve()
    files, problems = patch_files(cwd, pf)
    rec["files"] = files
    allowed = {str(a).strip("/") for a in allow}
    problems += [f"it touches {x}, a protected path (CI, hooks, git metadata, or a suppression file); name it with "
                 "--allow-path after reading that part" for x in files if PROTECTED.search(x) and x not in allowed]
    if problems:
        return {**rec, "action": "refused", "reason": "; ".join(problems)}
    git = ["git", *GIT_SAFE, "apply"]
    chk = subprocess.run(git + ["--check", str(pf)], cwd=cwd, capture_output=True, text=True)
    if chk.returncode != 0:
        return {**rec, "action": "refused", "reason": f"git apply --check failed: {chk.stderr.strip()[:300]}"}
    subprocess.run(git + [str(pf)], cwd=cwd, check=True, capture_output=True, text=True)
    after = scan([str(repo)])[0]
    bk, ak = collections.Counter(_key(f) for f in before), collections.Counter(_key(f) for f in after)
    by = {f["fingerprint"]: f for f in before}
    still = [t for t in v["targets"] if t in {f["fingerprint"] for f in after} or ak[_key(by[t])] >= bk[_key(by[t])]]
    new = [f"{f['rule']} at {f['file']}:{f['line']}" for f in after if ak[_key(f)] > bk[_key(f)]
           and f["fingerprint"] not in open_fps]
    if still or new:
        rev = subprocess.run(git + ["-R", str(pf)], cwd=cwd, capture_output=True, text=True)
        rec["reversed"] = rev.returncode == 0
        if rev.returncode != 0:
            rec["reverse_error"] = rev.stderr.strip()[:300]
        return {**rec, "action": "failed", "reason": ("reversed: " if rev.returncode == 0 else
                                                      "COULD NOT REVERSE (fix by hand, see reverse_error): ") + "; ".join(
            ([f"{len(still)} target(s) still open"] if still else []) + ([f"new: {', '.join(new[:3])}"] if new else []))}
    out = {**rec, "action": "applied", "skill": skill, "targets": v["targets"], "patch_sha256": v["patch_sha256"]}
    if sess is not None:
        out["git"] = sess.commit(f"sec-lab: reviewed {skill} patch {Path(patch).name} (verify "
                                 f"{v['patch_sha256'][:12]})", extra=files)
    return out


# ---------------------------------------------------------------- git (local only, never push)

# The repo is untrusted: its config and hooks (a husky .husky/ dir, a core.hooksPath set by `npm install`, an
# fsmonitor command) must not run when this tool touches git. The same overrides the skills use.
GIT_SAFE = ["-c", "core.fsmonitor=", "-c", "core.pager=cat", "-c", "diff.external=", "-c", "core.hooksPath=/dev/null"]
# new files a package-manager command may legitimately create next to a manifest
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "composer.lock",
             "go.sum", "uv.lock", "poetry.lock"}


def _git(cwd, *args, timeout=60):
    return subprocess.run(["git", *GIT_SAFE, "-C", str(cwd), *args], capture_output=True, text=True, timeout=timeout)


def _z(out):
    return [x for x in out.split("\0") if x]


class GitSession:
    """One repo's git work for a run. Before anything changes: the tracked tree must be clean (so a commit holds
    only this tool's change, and a reversal can't eat someone's work). The first commit moves the work tree to a
    new branch (sec/auto-remediate-<run-id>) from the current HEAD, unless on_current; each fix is one commit with
    only the files it changed. Nothing is pushed."""

    def __init__(self, repo, run_id, branch=None, on_current=False):
        self.repo, self.ok, self.reason, self.commits = Path(repo).resolve(), False, "", []
        self.branch, self.on_current, self.base, self.started_on = branch or f"sec/auto-remediate-{run_id}", \
            on_current, None, None
        self.named = branch is not None and not branch.startswith(("sec/auto-remediate-", "sec/contain-"))
        self.switched = False
        r = _git(self.repo, "rev-parse", "--show-toplevel")
        if r.returncode != 0:
            self.git, self.reason = False, "not a git work tree"
            return
        self.git, self.top = True, Path(r.stdout.strip())
        dirty = _z(_git(self.top, "status", "--porcelain=v1", "-z", "--untracked-files=no").stdout)
        if dirty:
            self.reason = (f"the work tree has {len(dirty)} uncommitted change(s) to tracked files; commit or stash "
                           "them first, so a fix's commit holds only the fix")
            return
        self.untracked = set(_z(_git(self.top, "ls-files", "-z", "--others", "--exclude-standard").stdout))
        self.base = _git(self.top, "rev-parse", "HEAD").stdout.strip() or None
        self.started_on = _git(self.top, "symbolic-ref", "--short", "-q", "HEAD").stdout.strip() or "(detached)"
        if not on_current and _git(self.top, "check-ref-format", "--branch", self.branch).returncode != 0:
            self.reason = f"'{self.branch}' isn't a valid branch name"
            return
        exists = lambda b: _git(self.top, "rev-parse", "--verify", "-q", "refs/heads/" + b).returncode == 0
        if not on_current and exists(self.branch):
            if self.named:  # a name the user chose: never pick another one for them
                self.reason = f"branch '{self.branch}' already exists; pass another --branch"
                return
            base = self.branch
            self.branch = next(f"{base}-{n}" for n in range(2, 1000) if not exists(f"{base}-{n}"))
        self.ok = True

    def changed(self, extra=()):
        """(files to commit, new files left out): modified tracked files, plus new files a patch created or a
        package manager wrote next to a manifest."""
        tracked = [x[3:] for x in _z(_git(self.top, "status", "--porcelain=v1", "-z", "--untracked-files=no").stdout)]
        new = set(_z(_git(self.top, "ls-files", "-z", "--others", "--exclude-standard").stdout)) - self.untracked
        keep = {x for x in new if x in set(extra) or x.rsplit("/", 1)[-1] in LOCKFILES}
        return sorted(set(tracked) | keep), sorted(new - keep)

    def snapshot(self):
        """The untracked (not ignored) files right now, before a step runs."""
        return set(_z(_git(self.top, "ls-files", "-z", "--others", "--exclude-standard").stdout))

    def restore(self, before):
        """Undo a failed step: tracked files back to HEAD, and the untracked files the step created deleted.
        Untracked files that were there before the step (someone's work, an earlier step's output) stay."""
        tracked = [x[3:] for x in _z(_git(self.top, "status", "--porcelain=v1", "-z", "--untracked-files=no").stdout)]
        if tracked:
            _git(self.top, "checkout", "-q", "HEAD", "--", *tracked)
        made = sorted(self.snapshot() - set(before))
        for rel in made:
            p = _target(self.top, rel)
            if p is not None and p.is_file():
                p.unlink()
        return tracked + made

    def commit(self, message, extra=()):
        if not self.git:
            return {"committed": False, "reason": "not a git work tree"}
        if not self.ok:
            return {"committed": False, "reason": self.reason}
        files, left = self.changed(extra)
        if not files:
            return {"committed": False, "reason": "nothing changed"}
        if not self.on_current and not self.switched:
            r = _git(self.top, "switch", "-q", "-c", self.branch)
            if r.returncode != 0:
                return {"committed": False, "reason": f"couldn't create branch {self.branch}: {r.stderr.strip()[:200]}"}
            self.switched = True
        _git(self.top, "add", "--", *files)
        r = _git(self.top, "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", message, "--only", "--",
                 *files)
        if r.returncode != 0:
            return {"committed": False, "reason": (r.stdout + r.stderr).strip()[:300] or "nothing to commit"}
        sha = _git(self.top, "rev-parse", "--short", "HEAD").stdout.strip()
        self.commits.append({"sha": sha, "message": message, "files": files})
        out = {"committed": True, "sha": sha, "branch": self.branch if not self.on_current else self.started_on,
               "files": files, "reason": "local commit only; never pushed"}
        if left:
            out["left_uncommitted"] = left[:20]
        return out

    def summary(self):
        return {"repo": str(self.repo), "branch": self.branch if not self.on_current else self.started_on,
                "base": self.base, "started_on": self.started_on, "commits": self.commits,
                "push": (f"git -C {shlex.quote(str(self.top))} push -u origin {shlex.quote(self.branch)}"
                         if self.commits and not self.on_current else None)}


def _blame(top, rel, line):
    """Who last changed this line (commit, author, date): evidence kept before a fix removes text aimed at an AI.
    The commit message is repo text and isn't copied."""
    r = _git(top, "blame", "--porcelain", "-L", f"{int(line)},{int(line)}", "--", rel)
    if r.returncode != 0 or not r.stdout:
        return {"commit": None, "note": "not in git history (uncommitted, or git blame failed)"}
    lines = r.stdout.splitlines()
    info = {"commit": lines[0].split()[0]}
    for x in lines[1:]:
        k, _, v = x.partition(" ")
        if k in ("author", "author-mail", "author-time", "committer-time"):
            info[k.replace("-", "_")] = v
    if set(info["commit"]) == {"0"}:
        return {"commit": None, "note": "the line is uncommitted"}
    if "author_time" in info:
        info["author_time"] = dt.datetime.fromtimestamp(int(info["author_time"]), dt.timezone.utc).isoformat()
    info.pop("committer_time", None)
    return info


def pr_body(company, session, records):
    """A ready-to-paste pull request description for one repo's branch. Written next to the audit log; never sent."""
    s = session.summary()
    mine = [r for r in records if r.get("repo_resolved") == str(session.repo) and r.get("action") == "applied"]
    L = [f"# Security fixes from auto-remediate ({len(mine)})", "",
         f"Branch `{s['branch']}` from `{(s['base'] or '')[:12]}` ({s['started_on']}). Each fix is its own commit, "
         "applied by sec-lab auto-remediate from the scanning skill's exact change or a drafted patch a person "
         "approved. A fresh scan right before each fix recomputed it, and the line it replaces had to be unchanged; "
         "fixes a person approved and drafted patches were rescanned after, and put back if a target stayed open.", "", "| Commit | Skill | Finding | Where | Change |",
         "| --- | --- | --- | --- | --- |"]
    for r in mine:
        g = r.get("git") or {}
        change = ("drafted patch, verify " + r["patch_sha256"][:12]) if r.get("kind") == "drafted-patch" else \
            "; ".join((st.get("command") and f"`{st['command']}`") or f"{st.get('file')}:{st.get('line')}"
                      for st in r.get("steps") or []) or r.get("description", "")
        L.append(f"| {g.get('sha', '')} | {r.get('skill')} | {r.get('rule') or ', '.join(r.get('targets') or [])} | "
                 f"{r.get('location') or ''} | {change[:160]} |")
    rv = [r for r in mine if r.get("review_risk")]
    if rv:
        L += ["", "## Check before merging (fixes a person approved)", ""]
        for r in rv:
            L.append(f"- `{r['location']}` ({r['rule']}): {r['review_risk']}")
    ev = [r for r in mine if r.get("evidence")]
    if ev:
        L += ["", "## Investigate before merging", ""]
        for r in ev:
            e = r["evidence"]
            L.append(f"- `{r['location']}` held text aimed at an AI ({r['rule']}). Last changed in "
                     f"{e.get('commit') or 'no commit'} by {e.get('author') or '?'} {e.get('author_mail') or ''} "
                     f"at {e.get('author_time') or '?'}. Find out how it got there; the fix only removes it.")
    L += ["", "## Checklist", "", "- [ ] CI passes (the project's tests, and any regression test a patch added)",
          "- [ ] Each commit reviewed; `git revert <sha>` undoes one fix",
          f"- [ ] Audit log: pipeline/state/{company}/remediations/", ""]
    return "\n".join(L)


# ---------------------------------------------------------------- audit log

def _log_dir(company):
    d = pipeline.STATE_DIR / company / "remediations"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_log(company, run_id, records):
    path = _log_dir(company) / f"{run_id}.jsonl"
    path.write_text("\n".join(json.dumps(r, default=str) for r in records) + ("\n" if records else ""))
    return path


# ---------------------------------------------------------------- CLI

def _contain_targets(repo, a, handoff, llm, idx):
    """[(kind, name, [edits], why-not)] for the targets the commander named, re-resolved from a fresh scan."""
    in_tools = {t.get("tool") for t in handoff.get("tools_to_disable") or []}
    in_mcp = {}
    for m in handoff.get("mcp_servers_to_disable") or []:
        in_mcp.setdefault(m.get("server"), []).append(m)
    out = []
    for name in a.disable_tool:
        if name not in in_tools:
            out.append(("tool", name, [], "not in the handoff's tools_to_disable", []))
            continue
        res = containment.resolve_tools(llm, idx, name)
        if not res:
            out.append(("tool", name, [], "no tool by that name in a fresh scan", []))
            continue
        edits, why = [], []
        keys = {containment.handler_key(idx, rec) for rec, _ in res} - {None}
        shared = sorted({r.name for r in idx.tools if r.name != name and containment.handler_key(idx, r) in keys})
        for rec, tg in res:
            if tg.get("why"):
                why.append(f"{rec.file}:{rec.line}: {tg['why']}")
                continue
            path = _target(repo, tg["file"])
            if path is None or PROTECTED.search(tg["file"]):
                why.append(f"{tg['file']}: outside the repo, behind a symlink, or a protected path")
                continue
            if tg["lang"] == "py":
                fx, w = containment.py_guard(idx.py[tg["file"]][0], tg["file"], tg["line"], a.case)
            else:
                fx, w = containment.js_guard(idx.js[tg["file"]][0], idx.js_project.mod(tg["file"]).m, tg["file"],
                                             tg["brace"], a.case)
            if fx is None:
                why.append(f"{tg['file']}: {w}")
            else:
                edits.append({"kind": "guard", "lang": tg["lang"], "def_line": tg.get("line"), **fx})
        out.append(("tool", name, edits, "; ".join(why), shared))
    for name in a.disable_mcp:
        cands = [m for m in in_mcp.get(name, []) if m.get("config")]
        if not cands:
            out.append(("mcp", name, [], "not in the handoff's mcp_servers_to_disable with a client config in the "
                                         "repo (a server in this repo: disable its tools instead)", []))
            continue
        edits, why = [], []
        for m in cands:
            rel = str(m["config"]).rsplit(":", 1)[0]
            path = _target(repo, rel)
            if path is None or not path.is_file():
                why.append(f"{rel}: outside the repo, missing, or behind a symlink")
                continue
            text = path.read_text(errors="surrogateescape")
            new, w = containment.mcp_removal(text, name)
            if new is None:
                why.append(f"{rel}: {containment.ALREADY}: the server isn't in the config any more" if
                           w.startswith("no server named") else f"{rel}: {w}")
            else:
                edits.append({"kind": "replace", "file": rel, "old_sha256": hashlib.sha256(
                    text.encode("utf-8", "surrogateescape")).hexdigest(), "text": new})
        out.append(("mcp", name, edits, "; ".join(why), []))
    return out


def _contain_apply(repo, e, case):
    path = _target(repo, e["file"])
    if path is None:
        return {"applied": False, "reason": "the path is outside the repo or behind a symlink"}
    if e["kind"] == "replace":
        text = path.read_text(errors="surrogateescape")
        if hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest() != e["old_sha256"]:
            return {"applied": False, "reason": "the config changed since the plan; run contain again"}
        path.write_text(e["text"], errors="surrogateescape")
        return {"applied": True, "file": e["file"]}
    r = _edit(repo, e)
    if not r.get("applied"):
        return r
    text = path.read_text(errors="surrogateescape")
    ok = containment.py_guard_holds(text, e["def_line"], case) if e["lang"] == "py" else \
        containment.js_guard_holds(text, case) and _js_ok(e["file"], text)
    return r if ok else {"applied": False, "reason": "after the edit the guard isn't the handler's first statement, "
                                                       "or the file no longer parses"}


def _js_ok(rel, text):
    mk = _load_module("seclab_llm_mkpatch", ROOT / "skills/llm-app-hardening/scripts/mkpatch.py") \
        if "seclab_llm_mkpatch" not in sys.modules else sys.modules["seclab_llm_mkpatch"]
    return mk.js_syntax_problem(text, not rel.endswith((".ts", ".mts", ".cts"))) is None


def contain_cli(cfg, a, run_id):
    import collections
    if not containment.CASE_RE.match(a.case):
        print("error: --case must be 1-64 letters, digits, '.', '_' or '-' (the incident-response case id)",
              file=sys.stderr)
        return 2
    if not (a.disable_tool or a.disable_mcp):
        print("error: name each target: --disable-tool NAME and/or --disable-mcp SERVER (never everything in the "
              "handoff)", file=sys.stderr)
        return 2
    repo = Path(a.system).resolve()
    if not any(Path(r["path"]).resolve() == repo for r in cfg["repos"]):
        print(f"error: {a.system} isn't a repo in the company config", file=sys.stderr)
        return 2
    handoff = containment.load_handoff(a.handoff)
    llm = pipeline.llmscan
    idx = llm.collect(str(repo))
    before = llm.check(idx)
    targets = _contain_targets(repo, a, handoff, llm, idx)
    rows = []
    for kind, name, edits, why, shared in targets:
        imp = containment.impact(handoff, kind, name)
        imp["also_disables"] = shared
        rows.append({"target_kind": kind, "target": name, "impact": imp, "edits": [
            {"file": e["file"], "line": e.get("line"), "insert": e["new"].split("\n", 1)[1] if e["kind"] == "guard"
             else None, "change": "insert a fail-closed first statement" if e["kind"] == "guard" else
             f"remove the {name} entry"} for e in edits], "why_not": why or None})
    if not a.yes:
        if a.format == "jsonl":
            for r in rows:
                print(json.dumps(r))
            return 0
        print(f"# Containment plan: case {a.case}, {repo.name}\n")
        print("Nothing is changed until the incident commander approves these targets (`--yes`). Each edit stops a "
              "tool or server; none fixes the weakness, and the scans keep reporting it.\n")
        pres = next((r["impact"]["preserve_first"] for r in rows if r["impact"]["preserve_first"]), [])
        if pres:
            print("## Preserve first (a redeploy to ship containment can wipe these)")
            for x in pres:
                print(f"- {x['source']}: {x['why']}")
            print()
        for r in rows:
            print(f"## {r['target_kind']} {r['target']}")
            for e in r["edits"]:
                print(f"- {e['file']}:{e['line'] or ''} {e['change']}" + (f": `{e['insert'].strip()}`" if e["insert"]
                                                                          else ""))
            if r["why_not"]:
                print(f"- not contained here: {r['why_not']}")
            if not r["edits"]:
                print("- nothing to edit: this target stays live until a person contains it another way\n")
                continue
            print(f"- stops: {r['impact']['stops']}")
            if r["impact"]["also_disables"]:
                print(f"- ALSO DISABLES {', '.join(r['impact']['also_disables'])}: they share this handler, so the "
                      "guard stops them too")
            for x in r["impact"]["out_of_band"]:
                print(f"- out of band: {x}")
            for c in r["impact"]["chains"]:
                print(f"- breaks chain {c['chain_id']} ({c['agent']} to {c['blast_radius']}, {c['priority']})")
            print()
        rot = next((r["impact"]["rotate"] for r in rows if r["impact"]["rotate"]), [])
        if rot:
            print("## Still to do out of band (containment doesn't rotate anything that already leaked)")
            for x in rot:
                print(f"- rotate {x.get('kind')}" + (f" at {x['file']}:{x.get('line')}" if x.get("file") else ""))
        return 0
    sess = None if a.no_commit else GitSession(repo, run_id, f"sec/contain-{a.case}-{run_id}")
    if sess is not None and sess.git and not sess.ok:
        print(f"refused: {sess.reason}", file=sys.stderr)
        return 1
    scan_before = collections.Counter((f["rule"], f["file"]) for f in before)
    records = []
    for (kind, name, edits, why, _), row in zip(targets, rows):
        rec = {"run_id": run_id, "ts": dt.datetime.now().isoformat(), "kind": "containment", "case": a.case,
               "target_kind": kind, "target": name, "repo": str(repo), "repo_resolved": str(repo),
               "impact": row["impact"]}
        if not edits:
            done = bool(why) and all(containment.ALREADY in part for part in why.split("; "))
            records.append({**rec, "action": "skipped" if done else "refused", "reason": why or "nothing to edit"})
            continue
        snap = sess.snapshot() if sess is not None and sess.git else None
        results = []
        for e in sorted(edits, key=lambda e: (e["file"], -(e.get("line") or 0))):
            results.append(_contain_apply(repo, e, a.case))
            if not results[-1].get("applied"):
                break
        bad = next((r for r in results if not r.get("applied")), None)
        if bad is None:
            after = collections.Counter((f["rule"], f["file"]) for f in llm.check(llm.collect(str(repo))))
            new = [f"{r} in {fl}" for (r, fl), n in after.items() if n > scan_before[(r, fl)]]
            if new:
                bad = {"reason": f"the edit opens new findings ({', '.join(new[:3])})"}
        if bad is not None:
            if snap is not None:
                rec["restored"] = sess.restore(snap)
            records.append({**rec, "action": "failed", "reason": bad.get("reason"), "steps": results})
            continue
        files = sorted({e["file"] for e in edits})
        rec.update(action="applied", file=files[0], files=files, steps=results,
                   **({"reason": f"partly: {why}"} if why else {}))
        if sess is not None and sess.git:
            rec["git"] = sess.commit(f"sec-lab containment ({a.case}): disable {kind} {name}\n\n"
                                     f"Incident-Case: {a.case}\nContainment-Target: {kind} {name}\n"
                                     "Temporary-Containment: true\nRollback: git revert this commit")
        records.append(rec)
    _write_log(cfg["name"], run_id, records)
    d = pipeline.STATE_DIR / cfg["name"] / "containments"
    d.mkdir(parents=True, exist_ok=True)
    res = containment.result_doc(a.case, cfg["name"], repo, sess, records, a.handoff)
    out = d / f"{a.case}-{run_id}.json"
    out.write_text(json.dumps(res, indent=2) + "\n")
    with open(d / f"{a.case}.jsonl", "a") as fh:
        for r in records:
            if r["action"] == "applied":
                for fl in r["files"]:
                    fh.write(json.dumps({"case": a.case, "kind": r["target_kind"], "name": r["target"],
                                         "repo": str(repo), "file": fl, "commit": (r.get("git") or {}).get("sha"),
                                         "ts": r["ts"]}) + "\n")
    for r in records:
        line = f"- [{r['action']}] {r['target_kind']} {r['target']}" + (f"  —  {r['reason']}" if r.get("reason")
                                                                          else "")
        print(json.dumps(r, default=str) if a.format == "jsonl" else line)
    if sess is not None and sess.commits:
        sm = sess.summary()
        print(f"{repo}: {len(sess.commits)} containment commit(s) on {sm['branch']} (from {sm['started_on']}); "
              f"ship it with your normal deploy, or push it yourself: {sm['push']}", file=sys.stderr)
    print(f"containment result: {out}\nrecord it in the case: ir.py update --id {a.case} --by <you> "
          f"--reason \"containment applied\" --from-containment {out}", file=sys.stderr)
    return 0 if all(r["action"] in ("applied", "skipped") for r in records) else 1


def _rescan_for(f, repo, policy):
    """A fresh scan of one repo by the skill that found f: the skill's own findings (cve-triage's records)."""
    if f["skill"] == "cve-triage":
        return [pipeline._normalize("cve-triage", r) for r in pipeline.triage.scan([repo], False, policy)]
    return getattr(pipeline, SKILL_SCANNER[f["skill"]]).scan([repo])[0]


def _closed_check(f, before, after):
    """(target still open, [new findings]) between two scans by f's skill."""
    import collections
    if f["skill"] == "cve-triage":  # records: identity is the advisory, package, version and manifest
        k = lambda x: (x["id"], x.get("package"), (x.get("raw") or {}).get("version"), x.get("location"))
        b, a = {k(x) for x in before}, {k(x) for x in after}
        return k(f) in a, [f"{x[0]} in {x[1]}@{x[2]}" for x in sorted(a - b, key=str)]
    raw = f.get("raw") or {}
    bk, ak = collections.Counter(_key(x) for x in before), collections.Counter(_key(x) for x in after)
    open_before = {x["fingerprint"] for x in before}
    still = raw.get("fingerprint") in {x["fingerprint"] for x in after}
    new = [f"{x['rule']} at {x['file']}:{x['line']}" for x in after
           if ak[_key(x)] > bk[_key(x)] and x["fingerprint"] not in open_before]
    return still, new


def apply_approved_cli(cfg, a, policy, run_id):
    """The review lane: each approved fix is recomputed from a fresh scan and applied only when its fix_sha256 is
    the one the person approved; a rescan must show the target closed and nothing new, or the change is put back.
    Not blocked by text aimed at an AI (no model wrote the change); blocked by a malicious package."""
    want = []
    for x in a.approve:
        sid, _, h = x.partition("=")
        if not re.fullmatch(r"[0-9a-f]{10}", sid) or not re.fullmatch(r"[0-9a-f]{64}", h):
            print(f"error: --approve takes SELECT_ID=FIX_SHA256 (10 and 64 hex characters), got {x[:80]!r}",
                  file=sys.stderr)
            return 2
        want.append((sid, h))
    found = gather_candidates(cfg, a.system, a.nvd, policy, a.offline, select={s for s, _ in want},
                              lanes=("review",))
    by_id = {pipeline.select_id(f): f for f in found}
    found.sort(key=apply_order)
    order = {pipeline.select_id(f): i for i, f in enumerate(found)}
    want.sort(key=lambda w: order.get(w[0], -1))
    records, sessions = [], {}
    for sid, h in want:
        f = by_id.get(sid)
        rec = {"run_id": run_id, "ts": dt.datetime.now().isoformat(), "kind": "approved-fix", "select_id": sid,
               "approved_sha256": h}
        if f is None:
            records.append({**rec, "action": "refused", "reason": "not an exact fix awaiting approval in a fresh scan "
                                                                  "(fixed already, changed, or never in this lane)"})
            continue
        raw = f.get("raw") or {}
        repo_key = str(Path(f["repo"]).resolve())
        rec.update(skill=f["skill"], rule=f["id"], repo=f["repo"], repo_resolved=repo_key, location=f.get("location"),
                   review_risk=raw.get("review_risk"), fix_sha256=fix_sha256(f))
        if rec["fix_sha256"] != h:
            records.append({**rec, "action": "refused", "reason": "the fix a fresh scan computes is not the one "
                                                                  "approved (the code changed): look at the plan again"})
            continue
        if f["skill"] not in SKILL_SCANNER and f["skill"] != "cve-triage":
            records.append({**rec, "action": "refused", "reason": f"no rescan to verify a {f['skill']} fix here"})
            continue
        sess = None
        if not a.no_commit:
            sess = sessions.setdefault(repo_key, GitSession(repo_key, run_id, a.branch, a.on_current_branch))
            if sess.git and not sess.ok:
                records.append({**rec, "action": "refused", "reason": sess.reason})
                continue
        p = build_plan(f)
        rec["description"] = p.description
        if not p.can_apply:
            records.append({**rec, "action": "skipped", "reason": p.why_not})
            continue
        before_f = _rescan_for(f, repo_key, policy)
        snap = sess.snapshot() if sess is not None and sess.git else None
        result = p.apply_fn()
        rec.update(**result)
        if not result.get("applied"):
            rec["action"] = "failed"
            if snap is not None:
                rec["restored"] = sess.restore(snap)
            records.append(rec)
            continue
        after_f = _rescan_for(f, repo_key, policy)
        still, new = _closed_check(f, before_f, after_f)
        if still or new:
            why = "; ".join((["the finding is still there after the change"] if still else []) +
                            ([f"new: {', '.join(new[:3])}"] if new else []))
            if snap is not None:
                rec["restored"] = sess.restore(snap)
            else:  # no git: put the line back by hand is not possible without the old text; say so
                why += "; NOT put back (not a git work tree): revert the change by hand"
            records.append({**rec, "action": "failed", "reason": "rescan: " + why})
            continue
        rec["action"] = "applied"
        if sess is not None and sess.git:
            rec["git"] = sess.commit(f"sec-lab reviewed fix: {f['skill']}:{f['id']} — {p.description[:90]}\n\n"
                                     f"Approved-fix-sha256: {h}\nReview-risk: {raw.get('review_risk')}")
        records.append(rec)
    path = _write_log(cfg["name"], run_id, records)
    _finish(cfg["name"], run_id, list(sessions.values()), records)
    ok = sum(1 for r in records if r["action"] == "applied")
    print(f"applied {ok} of {len(records)} approved fix(es), log: {path}", file=sys.stderr)
    for r in records:
        if a.format == "jsonl":
            print(json.dumps(r, default=str))
        else:
            print(f"- [{r['action']}] {r.get('skill', '')}:{r.get('rule', r['select_id'])} @ {r.get('location') or ''}"
                  + (f"  —  {r['reason']}" if r.get("reason") else ""))
    return 0 if ok == len(records) else 1


def _brief(f):
    return {"select_id": pipeline.select_id(f), "rule": f["id"], "location": f.get("location"),
            "severity": f.get("severity"), "kev": bool((f.get("raw") or {}).get("kev"))}


def _finish(company, run_id, sessions, records):
    """Per repo with commits: the branch, how to push it (never done here), and a PR description file."""
    for s in sessions:
        if not s.git or not s.commits:
            continue
        slug = re.sub(r"[^A-Za-z0-9._-]", "_", s.repo.name)[:60]
        pr = _log_dir(company) / f"{run_id}-{slug}.pr.md"
        pr.write_text(pr_body(company, s, records))
        sm = s.summary()
        print(f"{s.repo}: {len(s.commits)} commit(s) on {sm['branch']} (from {sm['started_on']}); PR description: {pr}"
              + (f"; to open a PR, push it yourself: {sm['push']}" if sm["push"] else ""), file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "apply"):
        s = sub.add_parser(name)
        s.add_argument("--company", required=True)
        s.add_argument("--system", help="limit to one configured repo path")
        s.add_argument("--select", action="append", default=[],
                       help="limit to specific finding(s) by select_id, from a prior `plan` run; repeatable")
        s.add_argument("--offline", action="store_true")
        s.add_argument("--nvd", action="store_true")
        s.add_argument("--format", choices=["jsonl", "md"], default="md")
        s.add_argument("--min-severity", choices=SEVS, help="only findings at this severity or above")
        s.add_argument("--kev-only", action="store_true", help="only dependency findings on CISA's KEV list")
        s.add_argument("--skill-plan", action="append", default=[], metavar="PLAN.json",
                       help="a skill's report.py --plan for one of the repos: its exposure-adjusted priority and "
                            "chains rank the items (repeatable; default: the plans the last pipeline.py scan wrote)")
        s.add_argument("--chains-only", action="store_true",
                       help="only findings that are a step of an attack chain in a --skill-plan")
        if name == "apply":
            s.add_argument("--yes", action="store_true", required=True,
                           help="required: confirms you mean to write changes, not just preview them")
            s.add_argument("--no-commit", action="store_true",
                           help="change the files but don't commit, branch or check the work tree")
            s.add_argument("--branch", help="branch for the commits (default: sec/auto-remediate-<run-id>)")
            s.add_argument("--on-current-branch", action="store_true", help="commit on the checked-out branch")
    s = sub.add_parser("apply-approved", help="apply exact skill fixes a person approved one by one (review lane)")
    s.add_argument("--company", required=True)
    s.add_argument("--system", help="limit to one configured repo path")
    s.add_argument("--approve", action="append", default=[], required=True, metavar="SELECT_ID=FIX_SHA256",
                   help="one approved fix: its select_id and the fix_sha256 the plan showed (repeatable; no wildcard)")
    s.add_argument("--offline", action="store_true")
    s.add_argument("--nvd", action="store_true")
    s.add_argument("--format", choices=["jsonl", "md"], default="md")
    s.add_argument("--yes", action="store_true", required=True, help="required: a person approved each listed fix")
    s.add_argument("--no-commit", action="store_true")
    s.add_argument("--branch")
    s.add_argument("--on-current-branch", action="store_true")
    s = sub.add_parser("contain", help="incident containment: disable a tool or an MCP server the incident commander "
                                       "names from an incident handoff (plan unless --yes)")
    s.add_argument("--company", required=True)
    s.add_argument("--system", required=True, help="the configured repo path")
    s.add_argument("--handoff", required=True, help="the incident-handoff/v1 file (llm-app-hardening report.py "
                                                    "--incident-handoff)")
    s.add_argument("--case", required=True, help="the incident case id (incident-response)")
    s.add_argument("--disable-tool", action="append", default=[], metavar="NAME")
    s.add_argument("--disable-mcp", action="append", default=[], metavar="SERVER")
    s.add_argument("--yes", action="store_true", help="the incident commander approved these targets: edit and commit")
    s.add_argument("--no-commit", action="store_true")
    s.add_argument("--format", choices=["jsonl", "md"], default="md")
    s = sub.add_parser("apply-patch", help="apply one drafted patch a person approved (see the docstring)")
    s.add_argument("--company", required=True)
    s.add_argument("--system", required=True, help="the configured repo path the patch is for")
    s.add_argument("--patch", required=True)
    s.add_argument("--verify", help="the skill's mkpatch --verify verdict (default: <patch>.verify.json)")
    s.add_argument("--plan", required=True, help="the skill's report --plan for this repo")
    s.add_argument("--offline", action="store_true")
    s.add_argument("--yes", action="store_true", required=True, help="required: a person approved this patch")
    s.add_argument("--no-commit", action="store_true")
    s.add_argument("--branch")
    s.add_argument("--on-current-branch", action="store_true")
    s.add_argument("--allow-path", action="append", default=[],
                   help="a protected path (CI, hooks, suppression file) the person read and allows; repeatable")
    s = sub.add_parser("log")
    s.add_argument("--company", required=True)

    a = ap.parse_args(argv)
    run_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S")

    if a.cmd == "log":
        d = pipeline.STATE_DIR / a.company / "remediations"
        for p in sorted(d.glob("*.jsonl")) if d.exists() else []:
            print(f"=== {p.stem} ===")
            print(p.read_text())
        return 0

    cfg = pipeline.load_company(a.company)
    if a.cmd == "contain":
        return contain_cli(cfg, a, run_id)
    if a.cmd == "apply-patch":
        sess = None if a.no_commit else GitSession(a.system, run_id, a.branch, a.on_current_branch)
        rec = {"run_id": run_id, "ts": dt.datetime.now().isoformat(),
               **apply_patch(cfg, a.system, a.patch, a.verify, a.plan, a.offline, commit=not a.no_commit,
                             allow=a.allow_path, session=sess)}
        path = _write_log(cfg["name"], run_id, [rec])
        print(f"{rec['action']}: {rec.get('reason') or rec['patch']}  (log: {path})", file=sys.stderr)
        _finish(cfg["name"], run_id, [sess] if sess else [], [rec])
        return 0 if rec["action"] == "applied" else 1
    policy = {**pipeline.triage.POLICY, **(json.loads(Path(cfg["policy"]).read_text()) if cfg.get("policy") else {})}
    if a.cmd == "apply-approved":
        return apply_approved_cli(cfg, a, policy, run_id)
    candidates = gather_candidates(cfg, a.system, a.nvd, policy, a.offline, select=a.select or None,
                                   lanes=("auto-safe", "review") if a.cmd == "plan" else ("auto-safe",))
    if a.min_severity:
        candidates = [f for f in candidates if f.get("severity") in SEVS[:SEVS.index(a.min_severity) + 1]]
    if a.kev_only:
        candidates = [f for f in candidates if (f.get("raw") or {}).get("kev")]
    plan_files = a.skill_plan or pipeline.skill_plan_files(cfg["name"])
    if plan_files and not a.skill_plan:
        print(f"info: ranking with {len(plan_files)} skill plan(s) from the last pipeline scan "
              f"({pipeline.plans_dir(cfg['name'])}); pass --skill-plan to use others", file=sys.stderr)
    annotate(candidates, load_skill_plans(plan_files))
    if a.chains_only:
        candidates = [f for f in candidates if (f.get("skill_plan") or {}).get("chain_ids")]
    candidates.sort(key=apply_order)
    merged = merge_same_change(candidates)
    candidates = [f for f, _ in merged]
    also = {pipeline.select_id(f): same for f, same in merged}
    plans = [build_plan(f) for f in candidates]

    if a.cmd == "plan":
        plans.sort(key=urgency)
        review = [p for p in plans if lane(p.finding) == "review"]
        plans_auto = [p for p in plans if lane(p.finding) != "review"]
        applicable = [p for p in plans_auto if p.can_apply]
        blocked = [p for p in plans_auto if not p.can_apply]
        if a.format == "jsonl":
            for p in plans:
                d = p.to_dict()
                d["same_change"] = [_brief(x) for x in also[d["select_id"]]]
                print(json.dumps(d))
        else:
            print(f"# Remediation plan: {cfg['name']}\n")
            total = len(plans_auto) + sum(len(also[p.to_dict()["select_id"]]) for p in plans_auto)
            print(f"{total} agent-safe finding(s) in {len(plans_auto)} distinct change(s). {len(applicable)} can be "
                  f"applied now; {len(blocked)} need a manual step this tool won't guess at. {len(review)} exact "
                  "fix(es) wait for a person's approval, one at a time.\n")
            for p in applicable:
                d = p.to_dict()
                tag = " ".join(x for x in ("KEV" if d["kev"] else "", "breaks-chain" if d["breaks_chain"] else "",
                                           d["priority"] or "", d["severity"] or "") if x)
                more = also[d["select_id"]]
                print(f"- [{d['select_id']}] {tag} [{p.finding['skill']}:{p.finding['id']}] {p.description}"
                      + (f" (the same change closes {len(more)} more: "
                         f"{', '.join(x['id'] for x in more[:6])}{', ...' if len(more) > 6 else ''})" if more else ""))
            if blocked:
                print("\n## Needs a manual step")
                for p in blocked:
                    print(f"- [{p.to_dict()['select_id']}] [{p.finding['skill']}:{p.finding['id']}] "
                         f"{p.description}  —  {p.why_not}")
            if review:
                print("\n## Exact fixes a person approves, one at a time (apply-approved)")
                print("Each is computed by the skill; read the change and what it can break, then approve it by "
                      "its id and hash.\n")
                for p in review:
                    d = p.to_dict()
                    tag = " ".join(x for x in ("KEV" if d["kev"] else "", "breaks-chain" if d["breaks_chain"]
                                               else "", d["priority"] or "", d["severity"] or "") if x)
                    more = also[d["select_id"]]
                    print(f"- [{d['select_id']}] {tag} [{p.finding['skill']}:{p.finding['id']}] {p.description}\n"
                          + (f"  the same change closes {len(more)} more: {', '.join(x['id'] for x in more[:6])}"
                             f"{', ...' if len(more) > 6 else ''}\n" if more else "") +
                          f"  can break: {d['review_risk']}\n"
                          + (f"  not applicable now: {p.why_not}\n" if not p.can_apply else
                             f"  approve: --approve {d['select_id']}={d['fix_sha256']}\n"))
        print(f"info: run `apply --yes` to execute the {len(applicable)} applicable fix(es) above, or "
             "`apply --select <id> --yes` for just one", file=sys.stderr)
        return 0

    if a.cmd == "apply":
        records = []
        applied, skipped = 0, 0
        sessions = {}
        for f, p in zip(candidates, plans):
            repo_key = str(Path(f["repo"]).resolve()) if f.get("repo") else None
            sess = None
            if repo_key and not a.no_commit:
                if repo_key not in sessions:
                    sessions[repo_key] = GitSession(repo_key, run_id, a.branch, a.on_current_branch)
                sess = sessions[repo_key]
            # recompute autonomy one more time, right before touching anything: belt and suspenders
            level, reason = pipeline.classify_autonomy(f, cfg.get("autonomy_overrides") or {})
            rec = {"run_id": run_id, "ts": dt.datetime.now().isoformat(), "select_id": pipeline.select_id(f),
                  "skill": f["skill"], "rule": f["id"], "repo": f.get("repo"), "repo_resolved": repo_key,
                  "location": f.get("location"), "package": f.get("package"), "description": p.description}
            if level != "agent":
                rec.update(action="refused", reason=f"recomputed autonomy is '{level}', not 'agent'; refusing")
                skipped += 1
            elif not p.can_apply:
                rec.update(action="skipped", reason=p.why_not)
                skipped += 1
            elif sess is not None and sess.git and not sess.ok:
                rec.update(action="refused", reason=sess.reason)
                skipped += 1
            else:
                raw = f.get("raw") or {}
                if f["id"] in GATE_RULES and sess is not None and sess.git and raw.get("file") and raw.get("line"):
                    # text aimed at an AI is evidence of tampering: record who last changed the line before the
                    # fix removes it (the PR description asks for an investigation too)
                    rec["evidence"] = _blame(sess.top, os.path.relpath(Path(f["repo"]).resolve() / raw["file"],
                                                                       sess.top), raw["line"])
                    print(f"warn: {f['id']} at {f.get('location')}: last changed in "
                          f"{rec['evidence'].get('commit') or 'no commit'}; recorded in the audit log before the fix",
                          file=sys.stderr)
                before = sess.snapshot() if sess is not None and sess.git else None
                result = p.apply_fn()
                rec.update(action="applied" if result.get("applied") else "failed", **result)
                if result.get("applied"):
                    applied += 1
                    if sess is not None and sess.git:
                        rec["git"] = sess.commit(f"sec-lab agent: {f['skill']}:{f['id']} — {p.description[:100]}")
                else:
                    skipped += 1
                    if before is not None:  # a step that half-ran (an edit, then a failed lockfile refresh) is put
                        put = sess.restore(before)  # back, so the next fix starts clean and can't sweep it up
                        if put:
                            rec["restored"] = put
            same = also.get(rec["select_id"]) or []
            if same:
                rec["same_change"] = [_brief(x) for x in same]
            records.append(rec)
        path = _write_log(cfg["name"], run_id, records)
        _finish(cfg["name"], run_id, list(sessions.values()), records)
        print(f"applied {applied}, skipped/failed {skipped}, log: {path}", file=sys.stderr)
        if a.format == "jsonl":
            for r in records:
                print(json.dumps(r, default=str))
        else:
            for r in records:
                print(f"- [{r['action']}] {r['skill']}:{r['rule']} @ {r.get('location') or r.get('package')}"
                     + (f"  —  {r['reason']}" if r.get("reason") else ""))
        return 0


if __name__ == "__main__":
    sys.exit(main())
