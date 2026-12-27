#!/usr/bin/env python3
"""llm-app-hardening surface: map every agent, what reaches it, what its tools can do, and how far an attacker gets.

Stage 1 of the skill. Read-only and local. For each agent surface (the tools served or bound together: an MCP
server file, or the tools of one module directory; a RAG or chat app with no tools is one surface per directory,
kind "app") it records:

  tools         name, file:line, framework, the parameters the model fills in and the ones the server injects,
                capabilities (private_data, untrusted_input, exfil, exec) and the findings on it
  exposure      public_unauth (a web route or network MCP server with no auth, a Streamlit/Gradio app), auth_end_user,
                internal_employee (a CLI, a stdio MCP server, a local script) or dev_only, with the line that decides
                it. An agent that reads untrusted content (web pages, email, tickets, documents, other MCP servers)
                is reachable by anyone who can plant text there, so its effective exposure is public_unauth
  trifecta      the three legs (private data, untrusted content, a way out) and whether one agent has all three
  blast_radius  cloud_or_host (a tool runs code, writes files or fetches any URL: shell, IMDS, internal services),
                cross_tenant_data (a tool reads any user's records: identity from the model, no ownership check,
                SQL injection, unscoped RAG or memory), account_takeover_or_action (actions without approval, the
                trifecta, model output into the DOM), prompt_or_cost (prompt secrets, unbounded loops), contained
  chains        exposure -> step findings -> blast radius, each step with its fingerprint

It also lists LLM SDKs and frameworks, prompt files, MCP client configs, vector stores and memory, and the
third-party packages that public or trifecta agents import (agent_packages, with cve-triage profile entries).

Joins with the other skills' surface maps for the same repo (all optional):
  --container-surface  container-hardening's surface.json: what a tool RCE or SSRF reaches in the container or
                       cluster the agent runs in, and whether its egress is constrained
  --web-surface        web-app-hardening's surface.json: its route table and auth analysis (Next.js middleware
                       coverage, API-spec security) decide routes that reach an agent

Usage
  surface.py --repo DIR [--scan SCAN.jsonl] [--container-surface SURFACE.json] [--web-surface SURFACE.json]
             [--format json|md] [--out FILE]
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lah_rules as R  # noqa: E402
import scan as S  # noqa: E402

RADIUS_ORDER = ["contained", "prompt_or_cost", "account_takeover_or_action", "cross_tenant_data", "cloud_or_host"]
EXPOSURE_ORDER = ["dev_only", "internal_employee", "auth_end_user", "public_unauth"]
RADIUS_RULES = {
    "cloud_or_host": {"tool-command-exec", "tool-code-exec", "tool-file-write", "dangerous-agent-tool",
                      "unsafe-fetch-ssrf", "ssrf-redirect-follow", "model-remote-code", "model-unsafe-load"},
    "cross_tenant_data": {"tool-no-authz", "tool-identity-from-model", "sql-string-built", "path-join-unsafe",
                          "vector-query-unscoped", "memory-unscoped", "sql-agent-toolkit", "rag-ingest-untrusted"},
    "account_takeover_or_action": {"tool-action-no-approval", "mcp-auto-approve", "lethal-trifecta",
                                   "llm-output-to-sink", "markdown-image-exfil", "tool-poisoning",
                                   "mcp-localhost-rebinding", "model-endpoint-cleartext", "mcp-token-passthrough"},
    "prompt_or_cost": {"secret-in-prompt", "prompt-as-access-control", "agent-loop-unbounded", "llm-call-unbounded",
                       "untrusted-in-system-prompt", "prompt-injection-text", "hidden-unicode",
                       "mcp-sampling-unapproved"},
}
CHAIN_SEV = {"cloud_or_host": "critical", "cross_tenant_data": "critical", "account_takeover_or_action": "high"}
ROUTE = re.compile(r"(?m)^\s*@\w+(\.\w+)*\.(get|post|put|patch|delete|route|api_route|websocket)\s*\(|"
                   r"\b(app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*[\"'`/]|"
                   r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
                   r"\bexport\s+const\s+(GET|POST)\s*=|ChatInterface\(|gr\.Interface\(|\.launch\(|"
                   r"\bst\.(chat_input|text_input|text_area)\(")
CHAT_UI = re.compile(r"ChatInterface\(|gr\.Interface\(|gr\.Blocks\(|\.launch\(|\bst\.(chat_input|text_input|text_area)\(|"
                     r"@cl\.on_message")
AUTH = re.compile(r"(?i)(login_required|Depends\([^)]*(user|auth|token|verify)|@requires_auth|jwt_required|"
                  r"auth_required|requireAuth|getServerSession|auth\(\)\s*;|clerk|next-auth|"
                  r"verify_?token|HTTPBearer|OAuth2PasswordBearer|api_key_header|st\.login|st\.experimental_user|"
                  r"auth\s*=\s*\(|passport\.authenticate|ensureAuthenticated|isAuthenticated|withAuth|"
                  r"Authorization['\"]?\]|req\.user\b|request\.user\b|session\[\s*['\"]user)")


# findings that make an app an agent surface even with no tools: a RAG or chat app (cookbook/rag-isolation.md)
APP_RULES = {"vector-query-unscoped", "memory-unscoped", "untrusted-in-system-prompt", "markdown-image-exfil",
             "llm-output-to-sink", "model-remote-code", "model-unsafe-load", "agent-loop-unbounded",
             "llm-call-unbounded", "secret-in-prompt", "prompt-as-access-control", "sql-agent-toolkit",
             "dangerous-agent-tool", "rag-ingest-untrusted", "a2a-server-no-auth", "mcp-sampling-unapproved",
             "mcp-tools-list-changed"}
APP_LEGS = {"private_data": {"vector-query-unscoped", "memory-unscoped", "sql-agent-toolkit"},
            "untrusted_input": {"untrusted-in-system-prompt", "rag-ingest-untrusted"},
            "exfil": {"markdown-image-exfil", "llm-output-to-sink"}}
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket", "api_view"}
AUTH_NAME = re.compile(r"(?i)(login_required|jwt_required|auth_required|requires?_auth|authenticated|permission|"
                       r"current_user|get_user|verify_?token|api_key|bearer|oauth|session_user|require_user|"
                       r"protected|authorize|is_authenticated|HTTPBearer|OAuth2|Security\(|token_required)")
APP_AUTH = re.compile(r"(?i)(add_middleware\(\s*\w*(Auth|Session|JWT|Token|OIDC|OAuth)\w*|"
                      r"(FastAPI|APIRouter|include_router)\([^)]*dependencies\s*=\s*\[[^\]]*(auth|user|token|verify)|"
                      r"LoginManager\(|login_manager\.init_app|JWTManager\(|DEFAULT_PERMISSION_CLASSES[^\n]*IsAuthenticated|"
                      r"AuthenticationMiddleware)")


def _imported_from(tree, files) -> set:
    """Names a module imports from the agent's files (from .agent import run_agent; import agent as a)."""
    stems = {Path(f).stem for f in files} | {Path(f).parent.name for f in files}
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and n.module.split(".")[-1] in stems:
            out |= {a.asname or a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and any(a.name in stems for a in n.names):
            out |= {a.asname or a.name for a in n.names if a.name in stems}
        elif isinstance(n, ast.Import):
            out |= {a.asname or a.name.split(".")[0] for a in n.names if a.name.split(".")[-1] in stems}
    return out


def py_routes(tree, text) -> list[tuple[int, bool, str]]:
    """(line, authenticated, why) for each web route in a Python module: the route's own decorators, its
    Depends/Security parameters, and its body; app-wide auth (middleware, router/app dependencies, a
    before_request hook that checks the user) covers every route in the module."""
    app_wide = APP_AUTH.search(text)
    hook = None
    out = []
    dep_rx = r"(Depends|Security)\([^)]*(auth|user|token|verify|key|session)"

    def sig(fn):
        return " ".join(ast.unparse(a.annotation) if a.annotation is not None else "" for a in
                        fn.args.args + fn.args.kwonlyargs) + " " + " ".join(
            ast.unparse(d) for d in fn.args.defaults + [x for x in fn.args.kw_defaults if x])
    # dependencies that themselves require the user: Depends(get_mcp_host) where get_mcp_host takes
    # Depends(get_current_user)
    auth_deps = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and re.search(dep_rx, sig(n), re.I)}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decos = [ast.unparse(d) for d in n.decorator_list]
            if any(re.search(r"\.before_(app_)?request\b|\.middleware\(", d) for d in decos) and \
                    (AUTH_NAME.search(ast.unparse(n)) or re.search(r"abort\(\s*40[13]|session\b|url_for\(\s*['\"]login|"
                                                                  r"status_code\s*=\s*40[13]", ast.unparse(n))):
                hook = n
    for n in ast.walk(tree):
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        routes = [d for d in n.decorator_list if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                  and d.func.attr in ROUTE_METHODS]
        if not routes:
            continue
        decos = " ".join(ast.unparse(d) for d in n.decorator_list)
        params = sig(n)
        body = " ".join(ast.unparse(b) for b in n.body)
        why = None
        if AUTH_NAME.search(decos.replace(ast.unparse(routes[0].func), "")) or re.search(r"dependencies\s*=", decos):
            why = "an auth decorator or dependency on the route"
        elif re.search(dep_rx, params, re.I) or any(re.search(rf"(Depends|Security)\(\s*{re.escape(d)}\b", params)
                                                     for d in auth_deps):
            why = "an auth dependency in its parameters"
        elif re.search(r"(?i)(request\.user|current_user|get_current_user|verify_?token|abort\(\s*401|"
                       r"HTTPException\([^)]*401|status_code\s*=\s*401|session\[\s*['\"]user)", body):
            why = "an auth check in its body"
        elif app_wide:
            why = f"app-wide auth at line {text.count(chr(10), 0, app_wide.start()) + 1}"
        elif hook is not None:
            why = f"a before_request auth hook at line {hook.lineno}"
        out.append((n.lineno, why is not None, why or ""))
    return sorted(out)


JS_ROUTE = re.compile(r"\b(app|router|server|api)\.(get|post|put|patch|delete|all)\s*\(\s*[\"'`]|"
                      r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+const\s+(GET|POST)\s*=")
JS_AUTH = re.compile(r"(?i)(requireAuth|ensureAuth\w*|isAuthenticated|authenticate|passport\.|verifyToken|jwt|"
                     r"withAuth|getServerSession|auth\(\)|currentUser|clerk|getToken|authMiddleware|"
                     r"req\.user\b|session\.user|requireUser|apiKey|bearer)")


def js_routes(text, global_auth: str | None) -> list[tuple[int, bool, str]]:
    """(line, authenticated, why) per route: Express-style middleware in the route's own arguments, an
    app.use(auth) before it, or an auth call inside a Next.js route handler; a middleware.ts with auth covers all."""
    out = []
    ms = list(JS_ROUTE.finditer(text))
    for i, m in enumerate(ms):
        seg = text[m.start():ms[i + 1].start() if i + 1 < len(ms) else len(text)]
        before = text[:m.start()]
        why = None
        if m.group(1):
            head = seg[:seg.find("=>")] if "=>" in seg[:400] else seg[:200]
            if JS_AUTH.search(head):
                why = "auth middleware on the route"
            elif re.search(r"\b(app|router)\.use\s*\([^)]*(" + JS_AUTH.pattern[4:] + ")", before):
                why = "an app.use(auth) before it"
            elif JS_AUTH.search(seg[:1500]):
                why = "an auth check in its handler"
        elif JS_AUTH.search(seg[:3000]):
            why = "an auth check in the route handler"
        if why is None and global_auth:
            why = f"auth in {global_auth}"
        out.append((text.count("\n", 0, m.start()) + 1, why is not None, why or ""))
    return out


GENERIC_STEMS = {"index", "main", "server", "app", "utils", "tools", "config", "types", "lib", "mod"}
LONG_STR = re.compile(r'"""[\s\S]*?"""' + r"|'''[\s\S]*?'''" + r"|`[^`]{40,}`" + r'|"[^"\n]{40,}"' + r"|'[^'\n]{40,}'")


def groups_of(rows, f) -> list[str]:
    """The agent surfaces a finding belongs to: every agent that has the tool it's tagged with; otherwise the
    agents whose files (tool files and the binding file) include its file, then those in its directory."""
    if f.get("tool"):
        cands = [k for k, r in rows.items() if f["tool"] in r["tools"]]
        same = [k for k in cands if any(t.name == f["tool"] and t.file == f["file"] for t in rows[k]["recs"])]
        if same or len(cands) <= 1:
            if same or cands:
                return same or cands
        else:
            # the same tool name in several servers: the one whose tool file is closest to the finding (a helper
            # module it calls sits next to it)
            def common(k):
                return max(len(os.path.commonpath([t.file, f["file"]]).split("/")) if
                           os.path.commonpath([t.file, f["file"]]) else 0
                           for t in rows[k]["recs"] if t.name == f["tool"])
            best = max(common(k) for k in cands)
            return [k for k in cands if common(k) == best and best > 0]
    hit = [k for k, r in rows.items() if f["file"] in r["files"]]
    if hit:
        return hit
    d = os.path.dirname(f["file"]) or "."
    return [k for k in rows if k == d]  # an agent named for this directory (its tools were bound nowhere else)


def toolless_apps(idx, findings, rows) -> list[dict]:
    """Rows like R.trifecta's for code directories that have app-level findings but no tools (a RAG or chat app),
    so they still get an exposure, a blast radius and a chain. One row per directory."""
    groups: dict = {}
    for f in findings:
        if f["rule"] in APP_RULES and (f["file"] in idx.py or f["file"] in idx.js) and not groups_of(rows, f):
            groups.setdefault(os.path.dirname(f["file"]) or ".", []).append(f)
    rows = []
    for d, fs in sorted(groups.items()):
        fs.sort(key=lambda f: (f["file"], f["line"]))
        legs = {leg: [f"{f['rule']} at {f['file']}:{f['line']}" for f in fs if f["rule"] in rules]
                for leg, rules in APP_LEGS.items()}
        rows.append({"agent": d, "tools": [], "legs": legs, "complete": all(legs.values()),
                     "where": f"{fs[0]['file']}:{fs[0]['line']}", "files": sorted({f["file"] for f in fs}),
                     "findings": fs})
    return rows


# ---------------------------------------------------------------- join: web-app-hardening's surface.json

WEB_AUTHED = {"hint", "spec: security required"}
WEB_OPEN = {"none-visible", "public-hint", "spec: none"}
CSP_NOTE = ("web-app-hardening's surface computes no Content-Security-Policy (it lists security-header libraries "
            "only), so markdown-image-exfil keeps its role in the trifecta; only the route and auth join applies")


def web_index(web: dict | None, root: Path) -> tuple[dict | None, dict | None]:
    """web-app-hardening's surface.json, indexed for the exposure join: code routes by file, the API spec's
    per-operation security by (method, path), and the Next.js routes its middleware matcher doesn't cover.
    Returns (index, summary for the output); (None, summary) when the file is for another repo."""
    if not web:
        return None, None
    routes = [r for r in web.get("routes") or [] if isinstance(r, dict) and isinstance(r.get("where"), str)]
    summary = {"routes": len(routes), "routes_matched": 0, "generated_by": f"web-app-hardening {web.get('version')}",
               "csp": None, "csp_note": CSP_NOTE}
    other = web.get("repo")
    if other and Path(str(other)).name != root.name:
        summary["skipped"] = f"the web surface is for {Path(str(other)).name}, not {root.name}"
        return None, summary
    spec = {(str(r.get("method")), str(r.get("path"))): r for r in routes if r.get("kind") == "openapi"}
    outside = {i["where"]: i for i in web.get("recon") or [] if isinstance(i, dict) and
               i.get("kind") == "outside-middleware" and isinstance(i.get("where"), str)}
    by_file: dict = {}
    for r in routes:
        f, _, ln = r["where"].rpartition(":")
        if r.get("kind") == "openapi" or not ln.isdigit():
            continue
        by_file.setdefault(f, []).append((int(ln), r))
    return {"by_file": by_file, "spec": spec, "outside": outside, "summary": summary}, summary


def _web_verdict(w: dict, r: dict) -> tuple[bool | None, str]:
    """What web-app-hardening says about one of its routes: (False, why) open, (True, why) authenticated, or
    (None, "") no decision (its hint is weaker than this skill's own route analysis)."""
    label = f"{r.get('method')} {r.get('path')} at {r['where']}"
    if r["where"] in w["outside"]:
        return False, (f"web-app-hardening: {label} isn't covered by the Next.js middleware matcher and shows no auth "
                       "check of its own")
    if r.get("auth") == "public-hint":
        return False, f"web-app-hardening: {label} is marked public (AllowAny, permitAll, @Public or similar)"
    sp = w["spec"].get((str(r.get("method")), str(r.get("path"))))
    if sp and sp.get("auth") == "spec: security required":
        return True, (f"auth required by the API spec at {sp['where']} for {label} (web-app-hardening; confirm the "
                      "gateway or app enforces it)")
    return None, ""


def _route_span(idx, rel, line) -> tuple[int, int]:
    """The lines a route occupies for matching: a Python handler's decorators through its def line; the line
    itself (one either side) in JS/TS."""
    if rel in idx.py:
        for n in ast.walk(idx.py[rel][1]):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno == line:
                return min([d.lineno for d in n.decorator_list] + [line]), line
    return line - 1, line + 1


def web_adjust(idx, rel, routes, web, trace, own: bool) -> list[tuple[int, bool, str]]:
    """Apply web-app-hardening's route table to this skill's routes in one file. It may open a route (outside the
    middleware matcher, marked public) or close one with the API spec's security requirement as evidence; its
    nearby-text hint never overrides this skill's own route analysis. Routes it found that this skill can't parse
    (NestJS, Fastify, Hono...) count in JS/TS files and in the agent's own files, where every route reaches it."""
    cands = (web or {}).get("by_file", {}).get(rel) or []
    if not cands:
        return routes
    out, used = [], set()
    for line, authed, why in routes:
        lo, hi = _route_span(idx, rel, line)
        hits = [(ln, r) for ln, r in cands if lo <= ln <= hi]
        for ln, r in hits:
            used.add(ln)
            v, wwhy = _web_verdict(web, r)
            effect = "agrees"
            if v is False and authed:
                authed, why, effect = False, wwhy, "opened"
            elif v is True and not authed:
                authed, why, effect = True, wwhy, "closed"
            elif v is None:
                effect = "no decision" if r.get("auth") not in WEB_AUTHED or authed else "hint only"
            trace.append({"where": r["where"], "method": r.get("method"), "path": r.get("path"),
                          "web_auth": r.get("auth"), "effect": effect})
        out.append((line, authed, why))
    if own or rel in idx.js:
        for ln, r in cands:
            if ln in used:
                continue
            v, wwhy = _web_verdict(web, r)
            if v is None:
                v = r.get("auth") in WEB_AUTHED
                label = f"{r.get('method')} {r.get('path')} at {r['where']}"
                wwhy = (f"an auth hint beside it in web-app-hardening's route table ({label})" if v else
                        f"web-app-hardening: {label} with no auth visible")
            trace.append({"where": r["where"], "method": r.get("method"), "path": r.get("path"),
                          "web_auth": r.get("auth"), "effect": "added"})
            out.append((ln, v, wwhy))
    return sorted(out)


def exposure_of(idx, agent, recs, findings, files=None, web=None, trace=None) -> tuple[str, str]:
    trace = [] if trace is None else trace
    files = sorted({r.file for r in recs}) if files is None else files
    if all(R.path_hint(f) == "dev_only" for f in files):
        return "dev_only", f"dev path {files[0]}"
    mcp = [r for r in recs if r.framework == "mcp"]
    netsrv = [f for f in findings if f["rule"] in ("mcp-server-no-auth", "a2a-server-no-auth") and f["file"] in files]
    if netsrv:
        return "public_unauth", (f"an {'A2A agent' if netsrv[0]['rule'].startswith('a2a') else 'MCP'} server on the "
                                 f"network with no auth at {netsrv[0]['file']}:{netsrv[0]['line']}")
    rebind = [f for f in findings if f["rule"] == "mcp-localhost-rebinding" and f["file"] in files]
    if rebind:
        return "public_unauth", (f"a localhost MCP server with no auth and no Host/Origin check at "
                                 f"{rebind[0]['file']}:{rebind[0]['line']}: any web page the user opens reaches it")
    # a web route or chat UI in the agent's files, or in a file that imports them
    cand = files + [rel for rel, (text, _) in idx.py.items()
                    if any(re.search(rf"\b(from|import)\s+[\w.]*{re.escape(Path(f).stem)}\b", text) for f in files)]
    cand += [rel for rel, (text, _) in idx.js.items()
             if any(Path(f).stem not in GENERIC_STEMS and
                    re.search(r"(from|require\()\s*['\"][./\w-]*/" + re.escape(Path(f).stem) + r"(\.\w+)?['\"]", text)
                    for f in files)]
    nx_mw = next((r for r in idx.js if re.search(r"(^|/)(src/)?middleware\.[jt]s$", r) and
                  JS_AUTH.search(idx.js[r][1])), None)
    authed = None
    for rel in dict.fromkeys(cand):
        has_routes = False
        if rel in idx.py:
            routes = py_routes(idx.py[rel][1], idx.py[rel][0])
            has_routes = bool(routes)
            if rel not in files:
                # a module that imports the agent: only its routes that use what it imported from the agent's
                # files reach the agent (an open /health beside an authenticated /chat doesn't)
                used = _imported_from(idx.py[rel][1], files)
                fns = {n.lineno: n for n in ast.walk(idx.py[rel][1])
                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

                def names_in(fn):
                    return {x.id for x in ast.walk(fn) if isinstance(x, ast.Name)} | \
                        {x.value.id for x in ast.walk(fn) if isinstance(x, ast.Attribute) and
                         isinstance(x.value, ast.Name)}
                # module functions that reach the agent, directly or through local helpers (/chat ->
                # handle_chat() -> run_agent()), three calls deep
                by_name = {f.name: f for f in fns.values()}
                reach = set(used)
                for _ in range(3):
                    reach |= {nm for nm, f in by_name.items() if names_in(f) & reach}
                routes = [r for r in routes if r[0] in fns and names_in(fns[r[0]]) & reach]
        elif rel in idx.js:
            routes = js_routes(LONG_STR.sub(lambda m: " " * len(m.group(0)), idx.js[rel][1]), nx_mw)
            has_routes = bool(routes)
        else:
            routes = []
        if web:
            routes = web_adjust(idx, rel, routes, web, trace, own=rel in files)
            has_routes = has_routes or bool(routes)
        open_ = [r for r in routes if not r[1]]
        if open_:
            if open_[0][2]:
                return "public_unauth", f"a route at {rel}:{open_[0][0]}: {open_[0][2]}"
            return "public_unauth", f"a route at {rel}:{open_[0][0]} with no auth check on it"
        if routes and authed is None:
            authed = f"a route at {rel}:{routes[0][0]} with {routes[0][2]}"
        if not has_routes:
            # a chat UI (Streamlit, Gradio): the whole script is the route
            text = LONG_STR.sub(lambda m: " " * len(m.group(0)), idx.py[rel][0] if rel in idx.py else
                                idx.js[rel][1] if rel in idx.js else "")
            m = CHAT_UI.search(text)
            if m:
                ln = text.count("\n", 0, m.start()) + 1
                a = AUTH.search(text)
                if not a:
                    return "public_unauth", f"a chat UI at {rel}:{ln} with no auth check in that file"
                authed = authed or f"a chat UI at {rel}:{ln} with an auth check at {rel}:" \
                                   f"{text.count(chr(10), 0, a.start()) + 1}"
    if authed:
        return "auth_end_user", authed
    if mcp:
        return "internal_employee", f"a local (stdio) MCP server at {files[0]}"
    return "internal_employee", f"no route or network listener found for {', '.join(files[:2])}"


# ---------------------------------------------------------------- join: container-hardening's egress posture

SSRF_RULES = {"unsafe-fetch-ssrf", "ssrf-redirect-follow"}
CLIENT_SIDE_EXFIL = re.compile(r"^(markdown|llm-output-to-sink)")  # the user's browser sends it, not the server


def egress_class(w: dict) -> tuple[str, str]:
    """container-hardening's `egress` value as constrained / unrestricted / unknown, with why. Compose: `none` is
    network_mode none (no network); the default and named networks reach the internet. Kubernetes: `restricted`
    is a NetworkPolicy with egress rules in the namespace; `none` (no policy), `ingress-only`, `allows-metadata`
    and host networking leave egress open; a cluster-wide policy engine can't be judged from the repo."""
    e, kind = str(w.get("egress") or ""), w.get("kind")
    if kind == "compose":
        if e == "none":
            return "constrained", "network_mode: none (no network at all)"
        if e in ("default network", "named networks"):
            return "unrestricted", f"Compose {e}: outbound traffic is open unless the network is internal"
    elif kind:
        if e == "restricted":
            return "constrained", "a NetworkPolicy with egress rules covers its namespace (default-deny or allowlist)"
        if e in ("none", "ingress-only", "allows-metadata") or e.startswith("host network"):
            return "unrestricted", {"none": "no NetworkPolicy in its namespace",
                                    "ingress-only": "its namespace's NetworkPolicies have no egress rules",
                                    "allows-metadata": "a NetworkPolicy lets it reach the metadata endpoint"}.get(
                e, "host networking: NetworkPolicy doesn't apply")
    return "unknown", f"egress '{e or 'not reported'}' can't be judged from the repo"


# ---------------------------------------------------------------- export: packages the exposed agents import

PY_DIST = {"yaml": "pyyaml", "bs4": "beautifulsoup4", "sklearn": "scikit-learn", "pil": "pillow",
           "cv2": "opencv-python", "dotenv": "python-dotenv", "jwt": "pyjwt", "docx": "python-docx",
           "fitz": "pymupdf", "magic": "python-magic", "dateutil": "python-dateutil", "crypto": "pycryptodome",
           "llama_index": "llama-index", "google": "google-genai", "mcp": "mcp", "agents": "openai-agents"}
NODE_BUILTINS = {"fs", "path", "http", "https", "crypto", "child_process", "url", "os", "util", "events", "stream",
                 "net", "zlib", "buffer", "querystring", "readline", "tls", "dns", "assert", "worker_threads",
                 "process", "timers", "vm", "cluster", "module", "perf_hooks", "string_decoder", "v8"}
JS_IMPORT = re.compile(r"""(?:\bfrom\s+|\bimport\s+|\brequire\(\s*|\bimport\(\s*)['"]([^'"\s]+)['"]""")
FRAMEWORK_SIGNS = [("openai", r"\bfrom\s+openai\b|\bimport\s+openai\b|['\"]openai['\"]"),
                   ("anthropic", r"\bimport\s+anthropic\b|\bfrom\s+anthropic\b|@anthropic-ai/sdk"),
                   ("openai-agents", r"\bfrom\s+agents\s+import\b|@openai/agents"),
                   ("langchain", r"\blangchain|@langchain/"), ("langgraph", r"\blanggraph|@langchain/langgraph"),
                   ("llama-index", r"\bllama_index\b|llamaindex"), ("crewai", r"\bcrewai\b"),
                   ("autogen", r"\bautogen\b"), ("mcp", r"\bfrom\s+mcp\b|\bimport\s+mcp\b|FastMCP|@modelcontextprotocol/"),
                   ("vercel-ai-sdk", r"from\s+['\"]ai['\"]|@ai-sdk/"), ("bedrock", r"bedrock-runtime|BedrockRuntime"),
                   ("google-genai", r"google\.genai|google\.generativeai|@google/genai"),
                   ("semantic-kernel", r"semantic_kernel"), ("haystack", r"\bhaystack\b")]


def frameworks(idx) -> list[str]:
    """LLM and agent frameworks the code imports (for the incident handoff's log sources)."""
    files = {s.rsplit(":", 1)[0] for s in idx.llm_signal}
    text = "\n".join((idx.py[f][0] if f in idx.py else idx.js[f][0] if f in idx.js else "") for f in sorted(files))
    return [name for name, rx in FRAMEWORK_SIGNS if re.search(rx, text)]


def _imports(idx, rel) -> list[tuple[str, int, str]]:
    """(top-level module or npm package, line, language) for each third-party import in one file."""
    out = []
    if rel in idx.py:
        local = {p.split("/")[0] for p in idx.py} | {Path(p).stem for p in idx.py}
        std = getattr(sys, "stdlib_module_names", set())
        for n in ast.walk(idx.py[rel][1]):
            names = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names = [n.module]
            for nm in names:
                top = nm.split(".")[0]
                if top and top not in std and top not in local and top != "__future__":
                    out.append((nm, n.lineno, "py"))
    elif rel in idx.js:
        text = idx.js[rel][0]
        for m in JS_IMPORT.finditer(text):
            spec = m.group(1)
            if spec.startswith((".", "/", "node:", "~", "@/", "#")):
                continue
            parts = spec.split("/")
            pkg = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
            if pkg not in NODE_BUILTINS:
                out.append((pkg, text.count("\n", 0, m.start()) + 1, "js"))
    return out


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def agent_packages(idx, agents: list[dict], rows: dict) -> tuple[list[dict], list[dict]]:
    """For each agent that is public (effective exposure) or has the Lethal Trifecta: the third-party packages its
    files import, matched to the version pinned in the nearest lockfile (local files only, nothing is sent). Also
    the matching [[service]] entries in cve-triage's exposure-profile format (path = repo folder / lockfile folder,
    ai_agent_runtime = true), so cve-triage ranks those lockfiles' CVEs with the agent in mind."""
    import deps
    try:
        pkgs, _ = deps.packages(Path(idx.root))
    except OSError:
        pkgs = []
    eco_for = {"py": "PyPI", "js": "npm"}
    by_name: dict = {}
    for p in pkgs:
        by_name.setdefault((p["ecosystem"], _norm(p["name"])), []).append(p)
    out, services = [], {}
    for a in agents:
        if not (a["effective_exposure"] == "public_unauth" or a["trifecta_complete"]):
            continue
        files = rows[a["agent"]].get("files") or sorted({t["where"].rsplit(":", 1)[0] for t in a["tools"]})
        found, missing = {}, {}
        for rel in files:
            for mod, ln, lang in _imports(idx, rel):
                eco = eco_for[lang]
                top = mod.split(".")[0]
                names = [mod.replace(".", "-"), top] if lang == "py" else [mod]
                if lang == "py":
                    names += [PY_DIST.get(top.lower(), "")] + ([f"google-{mod.split('.')[1]}"] if top == "google"
                                                               and "." in mod else [])
                cands = next((by_name[(eco, _norm(n))] for n in names if n and (eco, _norm(n)) in by_name), None)
                if not cands:
                    missing.setdefault(top if lang == "py" else mod, f"{rel}:{ln}")
                    continue

                def near(p):
                    d = os.path.dirname(p["file"])
                    return (rel.startswith(d + "/") if d else True, len(d))
                p = max(cands, key=near)
                key = (p["ecosystem"], p["name"], p["version"], p["file"])
                if key not in found:
                    found[key] = {"ecosystem": p["ecosystem"], "name": p["name"], "version": p["version"],
                                  "manifest": p["file"], "line": p["line"], "dev": p["dev"],
                                  "imported_as": mod, "where": f"{rel}:{ln}"}
        if not found and not missing:
            continue
        exp = "internet-facing" if a["effective_exposure"] in ("public_unauth", "auth_end_user") else "internal"
        for p in found.values():
            d = os.path.dirname(p["manifest"])
            path = f"{Path(idx.root).name}/{d}".rstrip("/")
            s = services.setdefault(path, {"name": f"{Path(idx.root).name}-{d or 'root'}-agent".replace("/", "-"),
                                           "path": path, "exposure": exp, "ai_agent_runtime": True,
                                           "agents": [], "lockfiles": []})
            if exp == "internet-facing":
                s["exposure"] = exp
            if a["agent"] not in s["agents"]:
                s["agents"].append(a["agent"])
            if p["manifest"] not in s["lockfiles"]:
                s["lockfiles"].append(p["manifest"])
        out.append({"agent": a["agent"], "effective_exposure": a["effective_exposure"],
                    "trifecta_complete": a["trifecta_complete"],
                    "packages": sorted(found.values(), key=lambda p: (p["ecosystem"], p["name"])),
                    "not_in_a_lockfile": [{"import": k, "where": v} for k, v in sorted(missing.items())]})
    return out, sorted(services.values(), key=lambda s: s["path"])


def handoff_chains(idx, findings, rows, agents, by_agent, chains) -> list[dict]:
    """The handoff edges between agents (R.handoff_graph), and a chain for each unguarded path from an agent that
    reads untrusted content to one with more privilege: it starts at the first agent's effective exposure and
    ends at the second one's blast radius."""
    g = R.handoff_graph(idx, findings, list(rows.values()))
    by_name = {a["agent"]: a for a in agents}
    fp = {(f["handoff"]["from"], f["handoff"]["to"]): f for f in findings
          if f["rule"] == "agent-handoff-unguarded" and f.get("handoff")}
    for p in g["paths"]:
        u, w = by_name.get(p["from"]), by_name.get(p["to"])
        if not w or w["blast_radius"] not in CHAIN_SEV or (u and u["effective_exposure"] == "dev_only"):
            continue
        if u:
            exposure, entry = u["effective_exposure"], u["effective_why"]
        else:
            # no local tool rows: a RemoteA2aAgent or an agent with only hosted tools (web search, file search).
            # What it returns is someone else's text, the same indirect-injection entry as an untrusted leg
            exposure, entry = "public_unauth", (
                f"{p['from']} reads untrusted content ({', '.join(p.get('untrusted') or []) or 'a remote agent'}), "
                "so anyone who can plant text there reaches it (indirect prompt injection)")
        f = fp.get((p["from"], p["to"]))
        # in series: the handoff step alone breaks the chain (breaks_chain); the target's own sink findings are in
        # parallel (requires: any), so the chain also breaks when every one of them is closed
        steps = [{"what": f"agent-handoff-unguarded: {p['from']} -> {p['to']} ({p['kind']})", "where": p["where"],
                  "fingerprint": f["fingerprint"], "rule": f["rule"], "breaks_chain": True}] if f else []
        steps += [{"what": f"{x['rule']}: {x.get('tool') or ''} {x['message'][:90]}".strip(),
                   "where": f"{x['file']}:{x['line']}", "fingerprint": x["fingerprint"], "rule": x["rule"]}
                  for x in by_agent.get(p["to"], []) if x["rule"] in RADIUS_RULES[w["blast_radius"]]]
        chains.append({"agent": p["from"], "exposure": exposure, "entry": entry,
                       "blast_radius": w["blast_radius"], "severity": CHAIN_SEV[w["blast_radius"]], "steps": steps,
                       "requires": "any", "where": p["where"], "container": w.get("container") and
                       f"through {p['to']}, which runs in {w['container']['workload']}", "via": p["to"]})
    return [{k: e[k] for k in ("from", "to", "where", "kind", "guarded", "guard")} for e in g["edges"]]


def posture(repo: str, findings: list[dict] | None = None, container_surface: dict | None = None,
            web_surface: dict | None = None) -> dict:
    """Always recomputed from a full check of the working tree; a scan file passed in is only compared."""
    idx = S.collect(repo)
    web, web_summary = web_index(web_surface, Path(idx.root))
    given = findings
    findings = S.check(idx)
    stale = 0
    if given is not None:
        mine = {f["fingerprint"] for f in findings}
        stale = sum(1 for f in given if f.get("tag") == "[lah]" and f.get("fingerprint") not in mine)
    rows = {r["agent"]: r for r in R.trifecta(idx, findings)}
    agents, chains = [], []
    by_agent: dict = {}
    for f in findings:
        for g in groups_of(rows, f):
            by_agent.setdefault(g, []).append(f)
    for row in toolless_apps(idx, findings, rows):
        key = row["agent"] if row["agent"] not in rows else row["agent"] + " (app)"
        row["agent"] = key
        rows[key] = row
        by_agent[key] = row["findings"]
    cs_rows = (container_surface or {}).get("workloads") or []
    for agent, row in sorted(rows.items()):
        recs = row.get("recs", [])
        fs = by_agent.get(agent, [])
        trace: list = []
        exp, why = exposure_of(idx, agent, recs, findings, files=row.get("files"), web=web, trace=trace)
        if web_summary is not None and web:
            web_summary["routes_matched"] += len(trace)
        effective, eff_why = exp, why
        if row["legs"]["untrusted_input"] and EXPOSURE_ORDER.index(exp) < EXPOSURE_ORDER.index("public_unauth") \
                and exp != "dev_only":
            effective = "public_unauth"
            eff_why = (f"{why}; but it reads untrusted content through {', '.join(row['legs']['untrusted_input'][:2])},"
                       " so anyone who can plant text there reaches it (indirect prompt injection)")
        radius = "contained"
        for lvl in reversed(RADIUS_ORDER[1:]):
            if any(f["rule"] in RADIUS_RULES[lvl] for f in fs):
                radius = lvl
                break
        steps = [{"what": f"{f['rule']}: {f.get('tool') or ''} {f['message'][:90]}".strip(),
                  "where": f"{f['file']}:{f['line']}", "fingerprint": f["fingerprint"], "rule": f["rule"]}
                 for f in fs if f["rule"] in RADIUS_RULES.get(radius, set())]
        container = None
        if cs_rows:
            hits = [w for w in cs_rows if w.get("context") and (w["context"] in (".", "") or
                                                                 agent == w["context"] or
                                                                 agent.startswith(w["context"].rstrip("/") + "/"))]
            if hits:
                best = max(hits, key=lambda w: 0 if w["context"] in (".", "") else w["context"].count("/") + 1)
                ecls, ewhy = egress_class(best)
                container = {"workload": best["workload"], "blast_radius": best["blast_radius"],
                             "egress": best.get("egress"), "non_root": best.get("non_root"),
                             "cloud_identity": best.get("cloud_identity"), "kind": best.get("kind"),
                             "egress_class": ecls,
                             "egress_evidence": f"container-hardening: {best['workload']} egress "
                                                f"'{best.get('egress')}' ({ewhy})"
                                                + (f" at {best['file']}:{best['line']}" if best.get("file") else "")}
        constrained = bool(container and container["egress_class"] == "constrained")
        if constrained:
            for s in steps:
                if s["rule"] in SSRF_RULES:
                    s["egress_constrained"] = True
        tools = []
        for t in recs:
            tf = [f for f in fs if f.get("tool") == t.name]
            tools.append({"tool": t.name, "where": f"{t.file}:{t.line}", "framework": t.framework,
                          "model_params": t.model_params, "injected_params": t.injected, "caller_params": t.caller,
                          "schema": sorted(t.schema_params) if t.schema_params is not None else None,
                          "caps": sorted(t.caps), "findings": sorted({f["rule"] for f in tf})})
        exfil = row["legs"]["exfil"]
        egress = None
        if container:
            egress = {"class": container["egress_class"], "evidence": container["egress_evidence"],
                      "exfil_legs_constrained": [x for x in exfil if constrained and not CLIENT_SIDE_EXFIL.match(x)],
                      "exfil_legs_not_constrained": [x for x in exfil if not constrained or CLIENT_SIDE_EXFIL.match(x)]}
        a_row = {"agent": agent, "kind": "tools" if row["tools"] else "app", "where": row["where"],
                 "tools": tools, "exposure": exp, "exposure_why": why,
                 "effective_exposure": effective, "effective_why": eff_why, "trifecta": row["legs"],
                 "trifecta_complete": row["complete"], "blast_radius": radius, "container": container,
                 "findings": len(fs), "egress_constrained": constrained if container else None, "egress": egress}
        if web is not None:
            a_row["web_routes"] = trace
        agents.append(a_row)
        if radius in CHAIN_SEV and effective != "dev_only":
            sev = CHAIN_SEV[radius]
            note = None
            cloud_path = False
            if container and radius == "cloud_or_host":
                note = (f"the agent runs in {container['workload']} (container-hardening blast radius "
                        f"{container['blast_radius']}, egress {container.get('egress')})")
                if container["blast_radius"] in ("host", "cluster", "cloud"):
                    note += f": a tool RCE or SSRF here continues to the {container['blast_radius']}"
                if container["egress_class"] == "unrestricted" and container.get("cloud_identity"):
                    cloud_path = True
                    note += (f". Cloud-account path: egress is unrestricted and the workload runs as "
                             f"{container['cloud_identity']}, so a tool RCE or SSRF can take that identity's "
                             "credentials (instance metadata or the projected token) and act in the cloud account "
                             "with the role's permissions; contain the tool and rotate the role")
            if constrained:
                ssrf = [s["where"] for s in steps if s.get("egress_constrained")]
                out_legs = egress["exfil_legs_constrained"]
                note = ((note + ". ") if note else f"the agent runs in {container['workload']}: ") + (
                    f"egress is constrained ({container['egress_evidence']}): "
                    + (f"the SSRF step(s) at {', '.join(ssrf)} reach only what the policy allows; " if ssrf else "")
                    + (f"the trifecta's server-side way out ({', '.join(out_legs[:3])}) is limited the same way; "
                       if out_legs else "")
                    + ("Markdown or HTML rendered in the user's browser isn't; " if egress["exfil_legs_not_constrained"]
                       else "")
                    + "priority unchanged: an allowed host can still receive data, so confirm the policy blocks "
                      "169.254.169.254 and isn't 0.0.0.0/0")
            chains.append({"agent": agent, "exposure": effective, "entry": eff_why, "blast_radius": radius,
                           "severity": sev, "steps": steps, "requires": "any", "where": row["where"],
                           "container": note, "egress_constrained": constrained if container else None,
                           "cloud_account_path": cloud_path})
    handoffs = handoff_chains(idx, findings, rows, agents, by_agent, chains)
    sdk = sorted({s.split(":")[0] for s in idx.llm_signal})
    pkgs, services = agent_packages(idx, agents, rows)
    rag = [f"{f['file']}:{f['line']}" for f in findings if f["rule"] == "vector-query-unscoped"]
    return {"repo": str(idx.root), "generated_by": f"llm-app-hardening {S.VERSION}",
            "inventory": {"signals": idx.llm_signal[:40], "files_with_llm_signal": sdk,
                          "tools": len(idx.tools), "prompt_files": sorted(idx.prompts),
                          "mcp_configs": sorted(idx.mcp_configs), "unscoped_vector_queries": rag,
                          "human_approval": idx.hitl[:20], "multi_tenant": idx.multi_tenant,
                          "markdown_images_restricted": idx.img_restricted, "frameworks": frameworks(idx)},
            "agents": agents, "chains": chains, "handoffs": handoffs, "scan_mismatch": stale,
            "agent_packages": pkgs, "cve_profile_services": services, "web_surface": web_summary,
            "matrix_template": [{"tool": t["tool"], "where": t["where"], "agent": a["agent"],
                                 "auth_injected": "server" if t["caller_params"] and not
                                 any(R.AUTH_NAME.search(p) for p in t["model_params"]) else "unknown",
                                 "tenant_scoped": "unknown", "destructive_hitl_gate": "n/a" if "exfil" not in t["caps"]
                                 else "unknown",
                                 "indirect_injection_exposure": "yes" if a["trifecta"]["untrusted_input"] else "no",
                                 "exfil_channel": "yes" if "exfil" in t["caps"] else "unknown", "verdict": "review"}
                                for a in agents for t in a["tools"]]}


def to_md(s: dict) -> str:
    inv = s["inventory"]
    L = ["# Agent attack surface", "", f"{s['repo']}: {len(s['agents'])} agent surface(s), {inv['tools']} tool(s), "
         f"{len(inv['prompt_files'])} prompt file(s), {len(inv['mcp_configs'])} MCP client config(s). "
         + ("Multi-tenant code (tenant/org ids seen). " if inv["multi_tenant"] else "")
         + ("Human-approval steps at " + ", ".join(inv["human_approval"][:3]) + "." if inv["human_approval"] else
            "No human-approval step found anywhere."), ""]
    if s["chains"]:
        L += [f"## Agent abuse chains ({len(s['chains'])})", ""]
        for c in s["chains"]:
            L.append(f"- **{c['agent']}** ({c['exposure']}: {c['entry']}) → **{c['blast_radius']}** ({c['severity']}): "
                     + "; ".join(f"{x['what'][:80]} `{x['where']}`" for x in c["steps"][:4])
                     + (f". {c['container']}" if c.get("container") else ""))
        L.append("")
    L += ["## Agents", "", "| Agent | Exposure (effective) | Private data | Untrusted content | Way out | Trifecta | "
          "Blast radius |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for a in sorted(s["agents"], key=lambda a: (-RADIUS_ORDER.index(a["blast_radius"]), a["agent"])):
        t = a["trifecta"]
        L.append(f"| {a['agent']} | {a['exposure']} ({a['effective_exposure']}) | {', '.join(t['private_data'][:3]) or '—'} | "
                 f"{', '.join(t['untrusted_input'][:3]) or '—'} | {', '.join(t['exfil'][:3]) or '—'} | "
                 f"{'**yes**' if a['trifecta_complete'] else 'no'} | **{a['blast_radius']}** |")
    L += ["", "## Tools", "", "| Tool | Where | Model fills in | Server injects | Capabilities | Findings |",
          "| --- | --- | --- | --- | --- | --- |"]
    for a in s["agents"]:
        for t in a["tools"]:
            L.append(f"| {t['tool']} | `{t['where']}` | {', '.join(t['model_params']) or '—'} | "
                     f"{', '.join(t['injected_params']) or '—'} | {', '.join(t['caps']) or '—'} | "
                     f"{', '.join(t['findings']) or '—'} |")
    w = s.get("web_surface")
    if w:
        L += ["", "## Web surface join (web-app-hardening)", "",
              w.get("skipped") or f"{w['routes_matched']} route(s) that reach an agent matched in its table of "
                                  f"{w['routes']}. {w['csp_note']}."]
    if s.get("agent_packages"):
        L += ["", "## Packages imported by public or trifecta agents", "",
              "| Agent | Package | Version | Lockfile | Imported at |", "| --- | --- | --- | --- | --- |"]
        for a in s["agent_packages"]:
            L += [f"| {a['agent']} | {p['name']} ({p['ecosystem']}) | {p['version']} | `{p['manifest']}:{p['line']}` | "
                  f"`{p['where']}` |" for p in a["packages"]]
    if s.get("cve_profile_services"):
        L += ["", "cve-triage exposure profile entries for these lockfiles (paste into cve-profile.toml, then set "
              "the owner):", "", "```toml"]
        for v in s["cve_profile_services"]:
            L += ["[[service]]", f'name = "{v["name"]}"', f'path = "{v["path"]}"', f'exposure = "{v["exposure"]}"',
                  "ai_agent_runtime = true", 'owner = ""', ""]
        L += ["```"]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--scan")
    ap.add_argument("--container-surface", help="container-hardening surface.json for the same repo")
    ap.add_argument("--web-surface", help="web-app-hardening surface.py --format json output for the same repo")
    ap.add_argument("--format", choices=["json", "md"], default="json")
    ap.add_argument("--out")
    ap.add_argument("--include-tests", action="store_true")
    a = ap.parse_args(argv)
    if a.include_tests:
        S.SKIP_DIRS.difference_update(S.TEST_DIRS)
    findings = None
    if a.scan:
        import lah_ci
        findings = lah_ci.load_jsonl(a.scan)
    cs = json.loads(Path(a.container_surface).read_text()) if a.container_surface else None
    ws = json.loads(Path(a.web_surface).read_text()) if a.web_surface else None
    s = posture(a.repo, findings, cs, ws)
    if s.get("web_surface") and s["web_surface"].get("skipped"):
        print(f"warn: --web-surface not used: {s['web_surface']['skipped']}", file=sys.stderr)
    if s["scan_mismatch"]:
        print(f"warn: {s['scan_mismatch']} finding(s) in {a.scan} aren't in the working tree any more; rescan",
              file=sys.stderr)
    text = json.dumps(s, indent=2) + "\n" if a.format == "json" else to_md(s)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out}: {len(s['agents'])} agents, {len(s['chains'])} chains", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
