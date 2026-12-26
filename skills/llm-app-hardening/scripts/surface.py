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

It also lists LLM SDKs, prompt files, MCP client configs, vector stores and memory, and, with
--container-surface (container-hardening's surface.json), what a tool RCE or SSRF reaches in the container or
cluster the agent runs in.

Usage
  surface.py --repo DIR [--scan SCAN.jsonl] [--container-surface SURFACE.json] [--format json|md] [--out FILE]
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
                          "vector-query-unscoped", "memory-unscoped", "sql-agent-toolkit"},
    "account_takeover_or_action": {"tool-action-no-approval", "mcp-auto-approve", "lethal-trifecta",
                                   "llm-output-to-sink", "markdown-image-exfil", "tool-poisoning",
                                   "mcp-localhost-rebinding", "model-endpoint-cleartext"},
    "prompt_or_cost": {"secret-in-prompt", "prompt-as-access-control", "agent-loop-unbounded", "llm-call-unbounded",
                       "untrusted-in-system-prompt", "prompt-injection-text", "hidden-unicode"},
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
             "dangerous-agent-tool"}
APP_LEGS = {"private_data": {"vector-query-unscoped", "memory-unscoped", "sql-agent-toolkit"},
            "untrusted_input": {"untrusted-in-system-prompt"},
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


def exposure_of(idx, agent, recs, findings, files=None) -> tuple[str, str]:
    files = sorted({r.file for r in recs}) if files is None else files
    if all(R.path_hint(f) == "dev_only" for f in files):
        return "dev_only", f"dev path {files[0]}"
    mcp = [r for r in recs if r.framework == "mcp"]
    netsrv = [f for f in findings if f["rule"] == "mcp-server-no-auth" and f["file"] in files]
    if netsrv:
        return "public_unauth", f"an MCP server on the network with no auth at {netsrv[0]['file']}:{netsrv[0]['line']}"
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
        open_ = [r for r in routes if not r[1]]
        if open_:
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


def posture(repo: str, findings: list[dict] | None = None, container_surface: dict | None = None) -> dict:
    """Always recomputed from a full check of the working tree; a scan file passed in is only compared."""
    idx = S.collect(repo)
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
        exp, why = exposure_of(idx, agent, recs, findings, files=row.get("files"))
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
                container = {"workload": best["workload"], "blast_radius": best["blast_radius"],
                             "egress": best.get("egress"), "non_root": best.get("non_root"),
                             "cloud_identity": best.get("cloud_identity")}
        tools = []
        for t in recs:
            tf = [f for f in fs if f.get("tool") == t.name]
            tools.append({"tool": t.name, "where": f"{t.file}:{t.line}", "framework": t.framework,
                          "model_params": t.model_params, "injected_params": t.injected, "caller_params": t.caller,
                          "schema": sorted(t.schema_params) if t.schema_params is not None else None,
                          "caps": sorted(t.caps), "findings": sorted({f["rule"] for f in tf})})
        agents.append({"agent": agent, "kind": "tools" if row["tools"] else "app", "where": row["where"],
                       "tools": tools, "exposure": exp, "exposure_why": why,
                       "effective_exposure": effective, "effective_why": eff_why, "trifecta": row["legs"],
                       "trifecta_complete": row["complete"], "blast_radius": radius, "container": container,
                       "findings": len(fs)})
        if radius in CHAIN_SEV and effective != "dev_only":
            sev = CHAIN_SEV[radius]
            note = None
            if container and radius == "cloud_or_host":
                note = (f"the agent runs in {container['workload']} (container-hardening blast radius "
                        f"{container['blast_radius']}, egress {container.get('egress')})")
                if container["blast_radius"] in ("host", "cluster", "cloud"):
                    note += f": a tool RCE or SSRF here continues to the {container['blast_radius']}"
            chains.append({"agent": agent, "exposure": effective, "entry": eff_why, "blast_radius": radius,
                           "severity": sev, "steps": steps, "requires": "any", "where": row["where"],
                           "container": note})
    sdk = sorted({s.split(":")[0] for s in idx.llm_signal})
    rag = [f"{f['file']}:{f['line']}" for f in findings if f["rule"] == "vector-query-unscoped"]
    return {"repo": str(idx.root), "generated_by": f"llm-app-hardening {S.VERSION}",
            "inventory": {"signals": idx.llm_signal[:40], "files_with_llm_signal": sdk,
                          "tools": len(idx.tools), "prompt_files": sorted(idx.prompts),
                          "mcp_configs": sorted(idx.mcp_configs), "unscoped_vector_queries": rag,
                          "human_approval": idx.hitl[:20], "multi_tenant": idx.multi_tenant,
                          "markdown_images_restricted": idx.img_restricted},
            "agents": agents, "chains": chains, "scan_mismatch": stale,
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
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--scan")
    ap.add_argument("--container-surface", help="container-hardening surface.json for the same repo")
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
    s = posture(a.repo, findings, cs)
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
