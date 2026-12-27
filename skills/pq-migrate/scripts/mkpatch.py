#!/usr/bin/env python3
"""pq-migrate mkpatch: turn structured edits into a unified diff, check it with `git apply --check`, and write it
to a .patch file. Never changes the repo. Standard library only. The same architecture as llm-app-hardening's
mkpatch, with syntax checks for the formats pq-migrate edits.

Edits file (JSON list, or JSONL):
  {"file": "nginx/site.conf", "old": "<exact text, must occur once>", "new": "<replacement>", "why": "...",
   "fingerprints": ["<scan fingerprint this fixes>"], "autonomy": "human", "breaking_change": false}
  {"file": "docs/pq-rollout.md", "create": true, "new": "<whole new file>"}

--from-plan builds the patch from the plan's auto-safe items only (autonomy agent with the skill's exact fix): each
must match what a fresh scan computes now, and its line must still hash to fix.old_sha256. An --edits file can't
claim autonomy agent. Review-lane fixes (human + deterministic) are applied one at a time by auto-remediate's
apply-approved, not patched here.

--verify applies the patch to a temporary copy of the repo (the repo itself is never touched) and checks: it
applies; every changed file still passes its syntax check (Python, JSON, TOML, JS/TS, and structural checks for
YAML, Dockerfiles, HCL / Terraform, nginx-style and HAProxy configs, Caddyfiles, SSH configs and .env files); every
target fingerprint is gone with nothing of the same rule and file in its place; no new finding appears; and how
many classical steps each affected chain still has. A file whose original the checker can't read counts as
unchecked and fails, for a person or the project's own build to settle. The verdict goes to <patch>.verify.json
with patch_sha256, so an applier binds it to these bytes. It never runs the repo's code, tests or tools.

Usage
  mkpatch.py --repo DIR (--edits edits.json | --from-plan PLAN) --out reports/pq-migrate-<date>.patch
             [--verify [--verify-out F]]
"""
from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_ci  # noqa: E402
import pq_rules as R  # noqa: E402

wah_ci = pq_ci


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


def edits_from_plan(repo: str, plan_path: str) -> tuple[list[dict], list[str]]:
    """Edits for the plan's auto-safe items (autonomy agent, with the skill's deterministic fix). The plan is only a
    selection: each fix must be one a fresh scan computes now, identically (so a stale or edited plan can't carry a
    different `new`), and its line must hash to fix.old_sha256. Fixes in one file become one whole-file edit, so
    neighbouring lines don't collide."""
    plan = json.loads(Path(plan_path).read_text())
    root = Path(repo).resolve()
    fresh = {f["fingerprint"]: f for f in _scan(str(root)) if f.get("autonomy") == "agent" and f.get("fix")}
    by_file: dict = {}
    skipped = []
    for it in plan.get("items", []):
        fx = it.get("fix")
        if it.get("autonomy") != "agent" or not fx:
            continue
        cur = fresh.get(it.get("fingerprint"))
        if cur is None or cur["fix"] != fx:
            skipped.append(f"{fx.get('file')}:{fx.get('line')}: not the fix a fresh scan computes now; rescan and "
                           "write a new plan")
            continue
        p = (root / fx["file"]).resolve()
        if not p.is_relative_to(root) or not p.is_file():
            skipped.append(f"{fx['file']}: not a file in the repo")
            continue
        by_file.setdefault(fx["file"], []).append((it, fx))
    edits = []
    for rel, items in by_file.items():
        text = (root / rel).read_text(errors="surrogateescape")
        lines = text.splitlines(keepends=True)
        done = []
        for it, fx in sorted(items, key=lambda x: -int(x[1]["line"])):
            i = int(fx["line"]) - 1
            body = lines[i].rstrip("\r\n") if 0 <= i < len(lines) else None
            if body is None or hashlib.sha256(body.encode("utf-8", "surrogateescape")).hexdigest() != \
                    fx["old_sha256"]:
                skipped.append(f"{rel}:{fx['line']}: the line changed since the scan; rescan first")
                continue
            lines[i] = fx["new"] + lines[i][len(body):]
            done.append(it)
        if done:
            edits.append({"file": rel, "old": text, "new": "".join(lines),
                          "why": ", ".join(sorted({i["rule"] for i in done})) + " (deterministic fixes)",
                          "fingerprints": [i["fingerprint"] for i in done], "autonomy": "agent",
                          "breaking_change": False})
    return edits, skipped


def _scan(repo: str) -> list[dict]:
    import scan as S
    return S.check(S.collect(repo))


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
                out.append(f"edit {k}: fingerprint {fp} isn't in a fresh scan (rescan, or the code changed)")
            elif (f.get("fix") or {}).get("file") != e.get("file"):
                out.append(f"edit {k}: {f['rule']}'s fix is in {(f.get('fix') or {}).get('file') or f['file']}, not "
                           f"{e.get('file')}; an auto-safe edit may only change the file of the fix it names")
            elif f.get("autonomy") != "agent":
                out.append(f"edit {k}: {f['rule']} at {f['file']}:{f['line']} is autonomy {f.get('autonomy')}, "
                           "so this edit is review-gated; mark it autonomy human and put it in its own patch")
    return out


JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")


def _tag_name(text: str, i: int) -> str:
    j = i
    while j < len(text) and (text[j].isalnum() or text[j] in "_$.:-"):
        j += 1
    return text[i:j]


def js_syntax_problem(text: str, jsx: bool = False) -> str | None:
    """A stdlib structural check for JS/TS: strings, template literals (with ${} nesting), comments, regex
    literals, bracket balance and, with jsx, JSX elements (tags, attribute strings, {expressions}, and child text,
    where quotes and slashes are plain text). None when the file is structurally sound, else what's wrong. It is
    not a parser: it catches the edits that break structure (an unclosed brace, quote, template or element), which
    also make the scanner stop seeing a tool, so a broken patch can't pass as 'targets closed'."""
    if text.startswith("#!"):  # a shebang line
        text = "\n" + text.split("\n", 1)[1] if "\n" in text else ""
    pairs = {"(": ")", "[": "]", "{": "}", "jsx{": "}"}
    # brackets; "${" for an open template expression; and for JSX: "tag" (inside <Name ...>), "kids" (between an
    # element's tags) and "jsx{" (a {...} expression inside either)
    stack = []
    names = []          # the open JSX elements' tag names, to match each closing tag
    i, n, line = 0, len(text), 1
    prev = ""           # last significant char, to tell a regex literal from division and JSX from less-than
    expr_kw = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "yield", "await")

    def after_kw(k):
        return text[max(0, k - 7):k].rstrip().endswith(expr_kw)

    while i < n:
        c = text[i]
        top = stack[-1] if stack else None
        if top == "kids":
            if c == "\n":
                line += 1
            elif c == "{":
                stack.append("jsx{")
                prev = "("
            elif text.startswith("</", i):
                j = text.find(">", i)
                if j < 0:
                    return f"line {line}: unclosed JSX closing tag"
                line += text.count("\n", i, j)
                want, got = names.pop(), text[i + 2:j].strip()
                if got != want:
                    return f"line {line}: </{got}> closes <{want}>"
                stack.pop()
                i = j + 1
                if not stack or stack[-1] != "kids":
                    prev = "a"
                continue
            elif c == "<":
                stack.append("tag")
                names.append(_tag_name(text, i + 1))
            i += 1
            continue
        if top == "tag":
            if c == "\n":
                line += 1
            elif c in "'\"":
                j = text.find(c, i + 1)
                if j < 0:
                    return f"line {line}: unclosed {c} JSX attribute"
                line += text.count("\n", i, j)
                i = j + 1
                continue
            elif c == "{":
                stack.append("jsx{")
                prev = "("
            elif text.startswith("/>", i):
                stack.pop()
                names.pop()
                i += 2
                if not stack or stack[-1] != "kids":
                    prev = "a"
                continue
            elif c == ">":
                stack[-1] = "kids"
            i += 1
            continue
        if c == "\n":
            line += 1
        if c in " \t\r\n":
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                return f"line {line}: unclosed /* comment"
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if c in "'\"":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n":
                    return f"line {line}: unclosed {c} string"
                j += 1
            if j >= n:
                return f"line {line}: unclosed {c} string"
            i, prev = j + 1, "a"
            continue
        if c == "`" or (c == "}" and top == "${"):
            if c == "}":
                stack.pop()
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "`":
                    break
                if text.startswith("${", j):
                    break
                if text[j] == "\n":
                    line += 1
                j += 1
            if j >= n:
                return f"line {line}: unclosed template literal"
            if text[j] == "`":
                i, prev = j + 1, "a"
            else:
                stack.append("${")
                i, prev = j + 2, "("
            continue
        if c == "}" and top == "jsx{":
            stack.pop()
            i += 1
            continue
        if jsx and c == "<" and i + 1 < n and (text[i + 1].isalpha() or text[i + 1] in ">_$") and (
                prev in ("", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";") or after_kw(i) or
                text[max(0, i - 40):i].rstrip().endswith("=>")):
            stack.append("tag")  # a JSX element in expression position (`a < b` has an operand before it)
            names.append(_tag_name(text, i + 1))
            i += 1
            continue
        if c == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%>~^" or after_kw(i)):
            j, cls = i + 1, False
            while j < n and (cls or text[j] != "/"):
                if text[j] == "\\":
                    j += 1
                elif text[j] == "[":
                    cls = True
                elif text[j] == "]":
                    cls = False
                elif text[j] == "\n":
                    return f"line {line}: unclosed regular expression"
                j += 1
            if j >= n:
                return f"line {line}: unclosed regular expression"
            i, prev = j + 1, "a"
            continue
        if c in "([{":
            stack.append(c)
        elif c in ")]}":
            if not stack or pairs.get(stack[-1]) != c:
                return f"line {line}: unexpected '{c}'"
            stack.pop()
        prev = c if not (c.isalnum() or c in "_$") else "a"
        i += 1
    if stack:
        what = {"tag": "JSX tag", "kids": "JSX element", "jsx{": "{", "${": "${"}.get(stack[-1], stack[-1])
        return f"unclosed '{what}' at end of file"
    return None




# ---------------------------------------------------------------- structural checks for config formats

def _strip_quoted(line: str, quotes: str = "\"'") -> tuple[str, str | None]:
    """(the line with quoted spans blanked, the unclosed quote char or None). Backslash escapes count in double
    quotes only."""
    out, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c in quotes:
            j = i + 1
            while j < n and line[j] != c:
                j += 2 if (c == '"' and line[j] == "\\") else 1
            if j >= n:
                return "".join(out), c
            out.append(" " * (j - i + 1))
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), None


def yaml_problem(text: str) -> str | None:
    """Tabs in indentation, an unclosed quote on a plain line, or unbalanced flow brackets. Block scalars (| and >)
    are skipped. Not a parser: it catches the edits that break structure."""
    depth, block = 0, None
    for n, raw in enumerate(text.splitlines(), 1):
        ind = len(raw) - len(raw.lstrip(" \t"))
        if block is not None:
            if raw.strip() and ind <= block:
                block = None
            else:
                continue
        if "\t" in raw[:ind]:
            return f"line {n}: a tab in the indentation"
        s = raw.strip()
        if not s or s.startswith("#") or s in ("---", "..."):
            continue
        body, open_q = _strip_quoted(raw)
        if open_q and depth == 0:
            return f"line {n}: unclosed {open_q} quote"
        body = re.split(r"\s#", body, maxsplit=1)[0]
        if re.search(r":\s*[|>][+-]?\d*\s*$", body) or re.match(r"\s*-\s*[|>][+-]?\s*$", body):
            block = ind
        depth += body.count("[") + body.count("{") - body.count("]") - body.count("}")
        if depth < 0:
            return f"line {n}: an unexpected closing bracket"
    return "unbalanced [ or { at end of file" if depth > 0 else None


DOCKER_INSTR = {"FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT", "VOLUME",
                "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL"}


def dockerfile_problem(text: str) -> str | None:
    cont, heredoc = False, None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if heredoc:
            if s == heredoc:
                heredoc = None
            continue
        if not s or s.startswith("#"):
            cont = cont and raw.rstrip().endswith("\\")
            continue
        if not cont:
            word = s.split(None, 1)[0].upper()
            if word not in DOCKER_INSTR:
                return f"line {n}: '{word[:20]}' is not a Dockerfile instruction"
        m = re.search(r"<<-?\s*[\"']?(\w+)[\"']?", s)
        if m and not cont and s.split(None, 1)[0].upper() in ("RUN", "COPY"):
            heredoc = m.group(1)
        cont = raw.rstrip().endswith("\\")
    return "a continuation (\\) on the last line" if cont else None


def braces_problem(text: str, comment: str = "#", quotes: str = "\"'", heredoc: bool = False) -> str | None:
    """Balanced (), [], {} outside quotes and comments, with every quote closed on its line. heredoc skips HCL
    <<EOT ... EOT bodies; comment may also be '//' (HCL allows both)."""
    stack, here = [], None
    pairs = {")": "(", "]": "[", "}": "{"}
    for n, raw in enumerate(text.splitlines(), 1):
        if here:
            if raw.strip() == here:
                here = None
            continue
        body, open_q = _strip_quoted(raw, quotes)
        if open_q:
            return f"line {n}: unclosed {open_q} quote"
        for c in ("#", "//") if comment == "hcl" else (comment,):
            body = body.split(c, 1)[0]
        if heredoc:
            m = re.search(r"<<-?(\w+)\s*$", body)
            if m:
                here = m.group(1)
        for c in body:
            if c in "([{":
                stack.append((c, n))
            elif c in ")]}":
                if not stack or stack[-1][0] != pairs[c]:
                    return f"line {n}: unexpected '{c}'"
                stack.pop()
    if here:
        return f"heredoc {here} is never closed"
    return f"line {stack[-1][1]}: '{stack[-1][0]}' is never closed" if stack else None


def nginx_problem(text: str) -> str | None:
    p = braces_problem(text)
    if p:
        return p
    for n, raw in enumerate(text.splitlines(), 1):
        s = R.comment_free(raw, "conf").strip()
        if re.match(r"(ssl_\w+|listen|server_name|proxy_pass|add_header)\b", s) and not s.endswith((";", "{")):
            return f"line {n}: a directive without its closing ';'"
    return None


def ssh_problem(text: str) -> str | None:
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s and not s.startswith("#") and not re.match(r"[A-Za-z][A-Za-z0-9]*(\s+|\s*=\s*)\S", s):
            return f"line {n}: not 'Keyword value'"
    return None


def env_problem(text: str) -> str | None:
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not re.match(r"(export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=", s):
            return f"line {n}: not KEY=VALUE"
        if _strip_quoted(s.split("=", 1)[1])[1]:
            return f"line {n}: unclosed quote"
    return None


def syntax_check(rel: str, text: str) -> tuple[str, str | None]:
    """(checker name, problem or None) for the file type, or ('none', None) when no checker applies."""
    k = R.kind_of(rel)
    try:
        if rel.endswith(".py"):
            ast.parse(text)
            return "python", None
        if rel.endswith(".json"):
            json.loads(text)
            return "json", None
        if rel.endswith(".toml") or k in ("cargo", "cargoconfig", "pyproject"):
            tomllib.loads(text)
            return "toml", None
    except (SyntaxError, ValueError) as e:
        return k, str(e)[:200]
    if rel.endswith(JS_SUFFIXES):
        return "js", js_syntax_problem(text, not rel.endswith((".ts", ".mts", ".cts")))
    if k in ("yaml", "compose", "sopsconfig"):
        return "yaml-structural", yaml_problem(text)
    if k == "dockerfile":
        return "dockerfile", dockerfile_problem(text)
    if k == "tf":
        return "hcl-structural", braces_problem(text, "hcl", '"', heredoc=True)
    if k == "conf":
        return ("nginx-structural", nginx_problem(text)) if re.search(r"(?m)^\s*(server|http|events|location)\b[^;]*\{",
                                                                       text) else ("conf-braces", braces_problem(text))
    if k == "caddy":
        return "caddy-braces", braces_problem(text, "#", '"')
    if k == "ssh":
        return "ssh-config", ssh_problem(text)
    if k == "env":
        return "env", env_problem(text)
    return "none", None


SKIP_COPY = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "target", ".tox",
             ".mypy_cache", ".pytest_cache", "reports", ".terraform"}


def _key(f):
    return (f["rule"], f["file"])


def verify(repo: str, patch: Path, top: Path, edits: list[dict]) -> dict:
    """Apply the patch to a copy and compare scans and chains before and after."""
    import surface as SF
    root = Path(repo).resolve()
    sub = os.path.relpath(root, top)
    targets = sorted({fp for e in edits for fp in e.get("fingerprints") or []})
    res = {"skill": "pq-migrate", "patch": str(patch),
           "patch_sha256": hashlib.sha256(Path(patch).read_bytes()).hexdigest(), "targets": targets, "checks": {},
           "syntax": {}, "ok": False}
    before = _scan(str(root))
    with tempfile.TemporaryDirectory(prefix="pqm-verify-") as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(top, copy, symlinks=True, ignore=shutil.ignore_patterns(*SKIP_COPY))
        ap = subprocess.run(["git", *pq_ci.GIT_SAFE, "apply", "--whitespace=nowarn", str(patch)], cwd=str(copy),
                            capture_output=True, text=True, timeout=120,
                            env={**os.environ, "GIT_CEILING_DIRECTORIES": str(Path(tmp))})
        res["checks"]["applies"] = ap.returncode == 0
        if ap.returncode != 0:
            res["error"] = ap.stderr.strip()[:500]
            return res
        bad = []
        for e in edits:
            p = copy / sub / e["file"]
            if not p.exists():
                continue
            orig = root / e["file"]
            name, was = syntax_check(e["file"], orig.read_text(errors="surrogateescape")) if orig.exists() else \
                ("new file", None)
            name, now = syntax_check(e["file"], p.read_text(errors="surrogateescape"))
            res["syntax"][e["file"]] = name
            if was:
                bad.append(f"{e['file']}: its syntax couldn't be checked ({was} before the patch); review it by hand "
                           "or run the project's own validator")
            elif now:
                bad.append(f"{e['file']}: {now}")
        res["checks"]["parses"] = not bad
        if bad:
            res["parse_errors"] = bad
        after = _scan(str(copy / sub))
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
        new = [{"rule": f["rule"], "file": f["file"], "line": f["line"]}
               for f in after if ak[_key(f)] > bk[_key(f)] and f["fingerprint"] not in b_fp]
        res["checks"]["no_new_findings"] = not new
        if new:
            res["new_findings"] = new
        sb = SF.posture(str(root), [dict(f) for f in before])
        sa = SF.posture(str(copy / sub), [dict(f) for f in after])
        after_c = {c["chain_id"]: c for c in sa["chains"]}
        chains = []
        for c in sb["chains"]:
            if set(c["steps"]) & set(targets):
                a = after_c.get(c["chain_id"])
                chains.append({"chain": c["name"], "kind": c["kind"], "steps_before": len(c["steps"]),
                               "steps_after": len(a["steps"]) if a else 0, "status": "open" if a else "closed"})
        res["chains"] = chains
    res["ok"] = all(res["checks"].values())
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--edits")
    src.add_argument("--from-plan", metavar="PLAN", help="build the patch from the plan's auto-safe items")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify", action="store_true", help="apply to a temporary copy and rescan (see above)")
    ap.add_argument("--verify-out", help="write the verification verdict (JSON) here (default: <out>.verify.json)")
    a = ap.parse_args(argv)
    if a.from_plan:
        edits, skipped = edits_from_plan(a.repo, a.from_plan)
        for x in skipped:
            print(f"skip: {x}", file=sys.stderr)
        if not edits:
            print("error: no auto-safe item with a current deterministic fix in the plan", file=sys.stderr)
            return 1
    else:
        edits = load_edits(a.edits)
        if any(e.get("autonomy") == "agent" for e in edits):
            print("error: an --edits file can't mark an edit autonomy agent: auto-safe edits come only from "
                  "--from-plan, which builds them from a fresh scan. Mark drafted edits autonomy human", file=sys.stderr)
            return 1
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
    chk = subprocess.run(["git", *pq_ci.GIT_SAFE, "apply", "--check", "--verbose", str(out)], cwd=str(top),
                         capture_output=True, text=True, timeout=60)
    if chk.returncode != 0:
        print(f"error: git apply --check failed: {chk.stderr.strip()[:500]}", file=sys.stderr)
        return 1
    print(f"wrote {a.out}; git apply --check passed from {top}. Nothing was applied: review it, then run "
          f"`git apply {a.out}` there.", file=sys.stderr)
    if a.verify:
        res = verify(a.repo, out, top, edits)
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
            print(f"  chain {c['kind']} {c['chain']}: {c['status']} ({c['steps_before']} -> {c['steps_after']} "
                  "classical step(s))", file=sys.stderr)
        print("verify: " + ("passed" if res["ok"] else "FAILED"), file=sys.stderr)
        return 0 if res["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
