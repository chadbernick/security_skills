#!/usr/bin/env python3
"""llm-app-hardening mkpatch: turn structured edits into a unified diff, check it with `git apply --check`, and
write it to a .patch file. Never changes the repo. Standard library only.

Hand-written hunk headers (@@ -l,n +l,n @@) are easy to get wrong; here the agent gives the exact old text and its
replacement, and difflib computes the diff.

Edits file (JSON list, or JSONL):
  {"file": "routes/orders.js", "old": "<exact text, must occur once>", "new": "<replacement>", "why": "BOLA fix"}
  {"file": "test/orders.authz.test.js", "create": true, "new": "<whole new file>"}

Usage
  mkpatch.py --repo DIR --edits edits.json --out reports/llm-hardening-<date>.patch
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lah_ci as wah_ci  # noqa: E402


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


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--edits", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    text, problems, top = build(a.repo, load_edits(a.edits))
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
