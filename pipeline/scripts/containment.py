"""sec-lab containment: the emergency lane of remediate.py (`remediate.py contain`). During an incident the
incident commander picks a tool or an MCP server from an application incident handoff (incident-handoff/v1, written
by llm-app-hardening's `report.py --incident-handoff`), and this computes a deterministic edit that stops it:

  - a tool: a fail-closed first statement in its handler (Python `raise PermissionError(...)`, JS/TS
    `throw new Error(...)`), after the docstring, so the signature, imports, registration and description stay put
    and one `git revert` re-enables it. The sink below stays in the code, so the hardening scans keep reporting it:
    containment is a tourniquet, not a fix.
  - an MCP server in a client config in the repo (.cursor/mcp.json, .mcp.json, .vscode/mcp.json, ...): its entry
    removed, the rest of the file byte-for-byte the same, checked by parsing the result.

It never runs a package manager, a test or anything from the repo, so it works in a repo with a malicious package or
text aimed at an AI (the gates on the other lanes). It edits only the targets the commander names, re-resolved from a
fresh scan, never everything the handoff lists. Standard library only.
"""
from __future__ import annotations

import ast
import copy
import datetime as dt
import hashlib
import json
import re
from pathlib import Path

HANDOFF_SCHEMA = "security-skills/incident-handoff/v1"
RESULT_SCHEMA = "security-skills/containment-result/v1"
CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # incident-response's case id
MARK = "security containment (case {case})"
ANY_MARK = "tool disabled for security containment (case "
ALREADY = "already contained"
# where the same MCP server is often configured outside the repo, on each developer's machine (names, not reads)
USER_MCP_CONFIGS = ("~/.cursor/mcp.json", "~/.claude.json and Claude Desktop's claude_desktop_config.json",
                    "VS Code's user mcp.json / settings.json", "~/.codeium/windsurf/mcp_config.json",
                    "~/.gemini/settings.json")
PY_GUARD = '{indent}raise PermissionError("tool disabled for {mark}")  # delete this line to re-enable the tool'
JS_GUARD = '{indent}throw new Error("tool disabled for {mark}"); // delete this line to re-enable the tool'
SERVER_KEYS = (("mcpServers",), ("servers",), ("mcp", "servers"), ("context_servers",))


def ident(x, n=160):
    """The handoff's sanitized name for a tool or server (llm-app-hardening report._ident)."""
    return re.sub(r"[^\w.:/@+\-{}*\[\]]", "_", str(x if x is not None else ""))[:n]


def load_handoff(path):
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"error: can't read the handoff {path}: {type(e).__name__}")
    if not isinstance(doc, dict) or doc.get("schema") != HANDOFF_SCHEMA:
        raise SystemExit(f"error: {path} is not an incident handoff ({HANDOFF_SCHEMA})")
    for k in ("tools_to_disable", "mcp_servers_to_disable", "chains", "credentials_to_rotate", "log_sources"):
        if not isinstance(doc.get(k) or [], list):
            raise SystemExit(f"error: {path}: {k} isn't a list")
    return doc


def _sha(s):
    return hashlib.sha256(s.encode("utf-8", "surrogateescape")).hexdigest()


def _anchor_edit(text, rel, line, insert):
    """A fix-shaped edit that inserts `insert` under line `line` (1-based): `new` starts with the old line, which
    remediate._edit requires of a multi-line fix."""
    lines = text.splitlines()
    old = lines[line - 1]
    return {"file": rel, "line": line, "old_sha256": _sha(old), "new": old + "\n" + insert}


def _after(text, fx):
    lines = text.splitlines(keepends=True)
    i = fx["line"] - 1
    cur = lines[i].rstrip("\r\n")
    return "".join(lines[:i]) + fx["new"] + lines[i][len(cur):] + "".join(lines[i + 1:])


# ---------------------------------------------------------------- tools

def py_guard(text, rel, def_line, case):
    """(edit, why-not) for a Python handler whose `def` is on def_line."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None, "the file doesn't parse"
    fn = next((n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
               and n.lineno == def_line), None)
    if fn is None:
        return None, "no function starts at the handler's line any more; rescan"
    body = fn.body
    doc = isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and \
        isinstance(body[0].value.value, str)
    lines = text.splitlines()
    if doc and len(body) == 1:
        anchor, ref = body[0].end_lineno, body[0]
    else:
        ref = body[1] if doc else body[0]
        anchor = ref.lineno - 1
    if ref.lineno <= fn.lineno or lines[ref.lineno - 1][:ref.col_offset].strip():
        return None, "the body starts on the def line; a person adds the guard"
    if anchor < 1 or (not doc and anchor < fn.lineno):
        return None, "couldn't find the line to insert under"
    indent = lines[ref.lineno - 1][:ref.col_offset]
    if indent.strip():
        return None, "unexpected indentation"
    if isinstance(ref, ast.Raise) and ANY_MARK in ast.unparse(ref):
        return None, f"{ALREADY}: the handler's first statement is a containment guard"
    return _anchor_edit(text, rel, anchor, PY_GUARD.format(indent=indent, mark=MARK.format(case=case))), ""


def py_guard_holds(text, def_line, case):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    fn = next((n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
               and n.lineno == def_line), None)
    if fn is None:
        return False
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and \
            isinstance(body[0].value.value, str):
        body = body[1:]
    return bool(body) and isinstance(body[0], ast.Raise) and MARK.format(case=case) in ast.unparse(body[0])


def js_guard(text, masked, rel, brace, case):
    """(edit, why-not) for a JS/TS handler whose block body opens at offset `brace` (in comment-stripped,
    string-masked text with the same offsets)."""
    if masked[brace:brace + 1] != "{":
        return None, "the handler is an expression arrow function (no block body); a person adds the guard"
    line = text.count("\n", 0, brace) + 1
    lines = text.splitlines()
    rest = masked[brace + 1:].split("\n", 1)[0]
    if rest.strip():
        return None, "code follows the handler's { on the same line; a person adds the guard"
    nxt = next((ln for ln in lines[line:line + 20] if ln.strip()), "")
    if nxt.strip().startswith("throw new Error(" + json.dumps(ANY_MARK)[:-1]):
        return None, f"{ALREADY}: the handler's first statement is a containment guard"
    ind = nxt[:len(nxt) - len(nxt.lstrip())] or (lines[line - 1][:len(lines[line - 1]) - len(lines[line - 1].lstrip())]
                                                 + "  ")
    return _anchor_edit(text, rel, line, JS_GUARD.format(indent=ind, mark=MARK.format(case=case))), ""


def js_guard_holds(text, case):
    return f'throw new Error("tool disabled for {MARK.format(case=case)}")' in text


def handler_key(idx, rec):
    """Where a tool's handler is ((file, def line) or (file, body offset)), to find tools that share one: a guard
    there disables all of them."""
    if getattr(rec, "listing_only", False) or getattr(rec, "dispatcher", False):
        return None
    if rec.lang == "py":
        h = getattr(rec, "handler_at", None)
        return tuple(h) if h else None
    mod = idx.js_project.mod(rec.file) if idx.js_project else None
    got = idx.js_project.handler(rec, mod) if mod is not None and getattr(rec, "js_span", None) else None
    return (got[0].rel, got[0].a) if got else None


def resolve_tools(llm, idx, name):
    """Every handler for the tool `name` (raw or as the handoff sanitized it) in a fresh index: [(rec, target)] where
    target is {lang, file, line, brace?} or {why}."""
    out = []
    for rec in idx.tools:
        if rec.name != name and ident(rec.name) != name:
            continue
        if getattr(rec, "listing_only", False):
            continue
        if getattr(rec, "dispatcher", False):
            out.append((rec, {"why": "one CallTool handler runs every tool; a person adds a check for this name"}))
            continue
        if rec.lang == "py":
            h = getattr(rec, "handler_at", None)
            out.append((rec, {"lang": "py", "file": h[0], "line": h[1]} if h else
                        {"why": "the handler couldn't be found"}))
            continue
        mod = idx.js_project.mod(rec.file) if idx.js_project else None
        got = idx.js_project.handler(rec, mod) if mod is not None and getattr(rec, "js_span", None) else None
        if not got:
            out.append((rec, {"why": "the handler couldn't be found"}))
            continue
        f = got[0]
        out.append((rec, {"lang": "js", "file": f.rel, "brace": f.a}))
    return out


# ---------------------------------------------------------------- MCP client configs

def _servers(doc):
    for path in SERVER_KEYS:
        d = doc
        for k in path:
            d = d.get(k) if isinstance(d, dict) else None
        if isinstance(d, dict):
            yield path, d


def _value_end(text, i):
    """Index just past the JSON value starting at text[i]."""
    c = text[i]
    if c in "{[":
        depth, q, j = 0, False, i
        while j < len(text):
            ch = text[j]
            if q:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    q = False
            elif ch == '"':
                q = True
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        return -1
    if c == '"':
        j = i + 1
        while j < len(text):
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == '"':
                return j + 1
            j += 1
        return -1
    m = re.compile(r"[^,}\]\s]+").match(text, i)
    return m.end() if m else -1


def mcp_removal(text, name):
    """(new text, why-not): the config with the server `name` removed and every other byte the same, checked by
    parsing; the minimal edit is tried at each place the key appears."""
    try:
        doc = json.loads(text)
    except ValueError:
        return None, "the config isn't plain JSON (comments or trailing commas); a person edits it"
    hits = [(p, d) for p, d in _servers(doc) if name in d]
    if not hits:
        return None, f"no server named {name!r} in the config"
    want = copy.deepcopy(doc)
    d = want
    for k in hits[0][0]:
        d = d[k]
    del d[name]
    for m in re.finditer(r'"' + re.escape(json.dumps(name)[1:-1]) + r'"\s*:\s*', text):
        end = _value_end(text, m.end())
        if end < 0:
            continue
        a, b = m.start(), end
        j = b
        while j < len(text) and text[j] in " \t\r\n":
            j += 1
        if j < len(text) and text[j] == ",":
            b = j + 1
        else:
            k = a - 1
            while k >= 0 and text[k] in " \t\r\n":
                k -= 1
            if k >= 0 and text[k] == ",":
                a = k
        # take the whole line(s) when the entry is alone on them
        ls = text.rfind("\n", 0, a) + 1
        le = text.find("\n", b)
        le = len(text) if le < 0 else le
        if not text[ls:a].strip() and not text[b:le].strip():
            a, b = ls, min(len(text), le + 1)
        new = text[:a] + text[b:]
        try:
            if json.loads(new) == want:
                return new, ""
        except ValueError:
            continue
    return None, "couldn't remove the entry without touching the rest of the file; a person edits it"


def mcp_removed(text, name):
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    return not any(name in d for _, d in _servers(doc))


# ---------------------------------------------------------------- impact and result

def impact(handoff, kind, name):
    """What the commander should read before saying yes: what stops working, which chains break, what still has to
    happen out of band. Names and locations from the handoff only."""
    out = {"stops": (f"every call to tool {name} fails with a containment error until the guard is removed" if
                     kind == "tool" else f"clients that read this config stop launching MCP server {name}; copies "
                     "of it outside the repo (a developer's own ~/.cursor/mcp.json, a desktop app) still run it"),
           "chains": [], "rotate": [], "preserve_first": [], "also_disables": [], "out_of_band": []}
    if kind == "mcp":
        out["out_of_band"] = [f"remove MCP server {name} from user-level configs on every developer machine, "
                              f"which this repo's change doesn't reach: {'; '.join(USER_MCP_CONFIGS)}"]
    for c in handoff.get("chains") or []:
        if any((s.get("tool") == name) for s in c.get("steps") or []) or (kind == "mcp" and c.get("agent") == name):
            out["chains"].append({k: c.get(k) for k in ("chain_id", "agent", "blast_radius", "priority")})
    out["rotate"] = [{k: x.get(k) for k in ("kind", "file", "line", "agent", "workload") if x.get(k) is not None}
                     for x in handoff.get("credentials_to_rotate") or []][:20]
    out["preserve_first"] = [{k: x.get(k) for k in ("source", "why")} for x in handoff.get("log_sources") or []][:20]
    return out


def result_doc(case, company, repo, session, records, handoff_path):
    s = session.summary() if session is not None else {}
    done = [r for r in records if r.get("action") == "applied"]
    return {"schema": RESULT_SCHEMA, "case": case, "company": company, "repo": Path(repo).name,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "handoff": Path(handoff_path).name, "handoff_sha256": hashlib.sha256(Path(handoff_path).read_bytes())
            .hexdigest(), "branch": s.get("branch"), "base": s.get("base"), "started_on": s.get("started_on"),
            "temporary": True,
            "contained": [{"kind": r["target_kind"], "name": r["target"], "file": r.get("file"),
                           "commit": (r.get("git") or {}).get("sha"),
                           "revert": f"git revert {(r.get('git') or {}).get('sha')}" if (r.get("git") or {}).get("sha")
                           else "delete the guard line / restore the entry by hand"} for r in done],
            "not_contained": [{"kind": r["target_kind"], "name": r["target"], "reason": r.get("reason")}
                              for r in records if r.get("action") != "applied"]}


def still_active(repo, marker):
    """Whether a recorded containment is still in the work tree (the guard line, or the server still gone)."""
    p = Path(repo) / (marker.get("file") or "")
    try:
        text = p.read_text(errors="replace")
    except OSError:
        return False
    if marker.get("kind") == "mcp":
        return mcp_removed(text, marker.get("name"))
    return MARK.format(case=marker.get("case")) in text
