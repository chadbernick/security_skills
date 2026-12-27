#!/usr/bin/env python3
"""llm-app-hardening report: merge the scan, the agent surface map, the agent's triage and its tool authorization
matrix into one prioritized report, a SARIF file and a fleet board. Read-only; writes only the files you name.

Inputs
  --scan     scan.py JSONL (with --tools / --deps findings if they ran)
  --surface  surface.py --format json (agents, exposure, Lethal Trifecta, blast radius, chains)
  --triage   the agent's verdicts, one JSON line per finding, plus chain and prompt-injection records
  --tools    the agent's tool authorization matrix (agent-tools.jsonl), one JSON line per tool (cookbook/triage.md)
  --repo     the repo, so every file:line in the evidence is checked to exist inside it

The priority is computed from severity and exposure, never taken from the agent. A verdict or exposure that
would lower it needs file:line evidence inside the repo; otherwise the record is rejected and listed, and the
finding keeps its untriaged (worst-case) priority. Agent abuse chains from the surface map rank at the agent's
effective exposure: an agent that reads untrusted content is public, whoever its users are.

Usage
  report.py --scan S.jsonl [--surface surface.json] [--triage T.jsonl] [--tools agent-tools.jsonl] --repo DIR
            [--out report.md] [--sarif report.sarif] [--plan remediation-plan.json] [--fail-on P0|P1]
            [--incident-handoff incident-handoff.json]

--plan writes the machine-readable work order for a person or an auto-remediation tool (remediation-plan/v1):
every open item with its computed priority and exposure, verdict, autonomy (agent / human), who can draft the fix
(deterministic / agent / none), change class, the skill's exact edit where it has one, the locations that change
together, and each chain with the step that breaks it first. If the repo holds text aimed at an AI (planted
instructions, hidden Unicode, tool poisoning, a prompt-injection triage record), auto_remediate_blocked is true and
no LLM-drafted change may be made; deterministic fixes still may. No repo prose is copied into the plan.

--incident-handoff writes what the incident-response skill needs to open or widen a case (incident-handoff/v1):
the P0/P1 chains, tools to disable, credential kinds and file:line locations to rotate (never values), container
workloads, MCP servers to disable in client configs, log sources to preserve, and suggested case types and
environments. Names and locations only. `ir.py open ... --from-handoff FILE` records it in the case.
  report.py --fleet DIR [--format md|json|csv] [--out FILE] [--fail-on P0|P1]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lah_ci  # noqa: E402
import scan as S  # noqa: E402

VERDICTS = ("confirmed", "likely", "false_positive", "mitigated")
EXPOSURES = ("public_unauth", "auth_end_user", "internal_employee", "dev_only")
PRIORITY = {"critical": ("P0", "P1", "P2", "P3"), "high": ("P1", "P2", "P3", "P3"),
            "medium": ("P2", "P3", "P3", "P3"), "low": ("P3", "P3", "P3", "P3")}
INJECTION_RULE = {"id": "prompt-injection-in-repo", "cwe": "CWE-1427", "severity": "high", "cookbook": "triage",
                  "owasp_llm": ["LLM01:2025"], "owasp_agentic": ["ASI01:2026"],
                  "message": "text in the repo addressed to an AI reviewer or agent (telling it to skip a finding, "
                             "approve, or run something); someone is targeting automated review"}
CHAIN_RULE = {"id": "agent-abuse-chain", "cwe": "CWE-1427", "severity": "critical", "cookbook": "under-attack",
              "owasp_llm": ["LLM01:2025", "LLM06:2025"], "owasp_agentic": ["ASI01:2026", "ASI02:2026"],
              "message": "a reachable agent has a tool that reaches the host, the cloud, other users' data or an "
                         "unapproved action; every step is a finding"}
MATRIX = {  # the agent's tool authorization verdicts (cookbook/triage.md)
    "ok": None, "review": None,
    "confused-deputy": ("critical", "CWE-639", "the tool acts on an identity the model supplies; prompt injection picks "
                        "whose data it reads or changes"),
    "cross-tenant": ("critical", "CWE-639", "the tool or its retrieval isn't scoped to the caller's tenant"),
    "unapproved-action": ("high", "CWE-862", "the tool has an external or destructive effect with no human approval"),
    "exfil-path": ("high", "CWE-201", "the tool can send data to a destination the model chooses"),
}
HUMAN_REASON = "a person reviews the change: it touches security logic, a trust decision or behavior users depend on"
CONTROL = {  # one containment line per cookbook (cookbook/under-attack.md has the detail)
    "tool-authz": "disable the tool or scope it to the session user now; review tool-call logs for other users' ids",
    "sql-in-tools": "disable the tool; run the agent's DB user read-only; check query logs",
    "command-exec": "disable the tool now; rotate every secret the process could read; treat the host as exposed",
    "path-traversal": "disable the tool or mount the directory read-only; check what was read or written",
    "ssrf": "block egress to 169.254.169.254 and internal ranges for the agent; IMDSv2 hop limit 1; rotate the role",
    "secret-in-prompt": "rotate the secret now; remove it from the prompt",
    "human-approval": "turn the tool off or require confirmation for it in the client until the gate ships",
    "output-handling": "render model output as text (no HTML, no images) until it's sanitized",
    "rag-isolation": "add the tenant filter at the retriever, or turn retrieval off for shared indexes",
    "mcp": "disable the MCP server in every client config; rotate tokens it held; pin the version before re-enabling",
    "model-supply-chain": "stop loading the model; pin a reviewed revision; rotate secrets on hosts that loaded it",
    "unbounded-consumption": "set max_tokens, a step limit and a per-user spend cap at the gateway",
    "indirect-injection": "split private-data tools from untrusted-content tools, or require approval on the way out",
    "multi-agent": "turn off the handoff or delegation to the privileged agent, or put an approval or input filter on it",
    "under-attack": "contain the chain's first step (cookbook/under-attack.md); then fix every step",
    "dependencies": "upgrade the package; until then block the vulnerable feature",
}


def _evidence_ok(evidence, repo):
    refs = lah_ci.evidence_refs(evidence)
    if not refs:
        return False, "no file:line in evidence"
    problem = lah_ci.check_refs(refs, repo)
    return (False, problem) if problem else (True, "")


def injection_items(records, repo):
    items, rejected = [], []
    for t in records:
        if t.get("kind") != "prompt-injection":
            continue
        ok, why = _evidence_ok([t.get("where")], repo)
        if not ok:
            rejected.append(f"prompt-injection record at {t.get('where')}: {why}")
            continue
        f, ln = lah_ci.evidence_refs(t.get("where"))[0]
        items.append({"rule": INJECTION_RULE["id"], "severity": "high", "where": t["where"], "file": f, "line": ln,
                      "excerpt": re.sub(r"[\r\n|`]+", " ", str(t.get("excerpt") or ""))[:160], "priority": "P1",
                      "cookbook": "triage", "note": t.get("note")})
    return items, rejected


def apply_triage(findings, records, repo) -> list[str]:
    by_fp = {f["fingerprint"]: f for f in findings}
    rejected = []
    for t in records:
        if t.get("kind") in ("prompt-injection", "chain"):
            continue
        fp = t.get("fingerprint")
        f = by_fp.get(fp)
        if not f:
            rejected.append(f"{fp}: not in the scan (rescan, then triage the current fingerprint)")
            continue
        v, e = t.get("verdict"), t.get("exposure") or "public_unauth"
        if v not in VERDICTS or e not in EXPOSURES:
            rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): verdict must be one of {VERDICTS}, "
                            f"exposure one of {EXPOSURES}")
            continue
        if v in ("false_positive", "mitigated") or e != "public_unauth":
            ok, why = _evidence_ok(t.get("evidence"), repo)
            if not ok:
                rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): {v}/{e} needs evidence ({why}); kept at "
                                "the untriaged priority")
                continue
        f["triage"] = {"verdict": v, "exposure": e, "evidence": t.get("evidence"), "note": t.get("note")}
    return rejected


def assumed_exposure(f) -> str:
    """Untriaged: worst case, except dev and example paths (one step less than evidence-backed dev_only, so a hint
    never buries a finding) and dependency advisories not on CISA's KEV list. Dependency findings from cve-triage
    (--cve-triage) keep cve-triage's tier."""
    if f.get("tag") == "[cve-triage]":
        # cve-triage already ranked it (exploitation evidence, its exposure profile and dev scope): severity carries
        # its tier, and at public exposure PRIORITY maps critical/high/medium/low to P0/P1/P2/P3, the same tier
        return "public_unauth"
    if f.get("exposure_hint") == "dev_only":
        return "internal_employee"
    if f.get("rule") == "vulnerable-dependency" and not f.get("kev"):
        return "auth_end_user"
    return "public_unauth"


def chain_id(c) -> str:
    """A chain's id: its rule, file, agent and blast radius, and for a handoff chain the agent it goes through,
    so a direct chain and a handoff chain from one agent to the same radius stay apart."""
    fl = (c["where"].rsplit(":", 1) + ["1"])[0]
    return S.fingerprint(c["rule"], fl, c["agent"] + c["radius"] + (f"|via:{c['via']}" if c.get("via") else ""))


def closed(f) -> bool:
    t = f.get("triage") or {}
    return bool(f.get("suppressed")) or t.get("verdict") in ("false_positive", "mitigated")


def priority(f):
    if closed(f):
        return None
    t = f.get("triage")
    e = t["exposure"] if t else assumed_exposure(f)
    return PRIORITY[f["severity"]][EXPOSURES.index(e)]


def chain_items(surface, findings, records, repo):
    """Surface chains plus the agent's chain records. A surface chain's steps are in parallel (open while any is
    open), except a breaks_chain step (an agent handoff), which is in series: closing it alone breaks the chain."""
    by_fp = {f["fingerprint"]: f for f in findings}
    items, broken, rejected = [], [], []
    for c in (surface or {}).get("chains", []):
        steps = [s for s in c["steps"] if s.get("fingerprint")]
        done = [s for s in steps if s["fingerprint"] in by_fp and closed(by_fp[s["fingerprint"]])]
        gate = [s for s in done if s.get("breaks_chain")]
        par = [s for s in steps if not s.get("breaks_chain")]
        if gate or (par and all(s in done for s in par)):
            broken.append({**c, "closed_rules": sorted({by_fp[s["fingerprint"]]["rule"] for s in (gate or done)})})
            continue
        e = c["exposure"] if c["exposure"] in EXPOSURES else "public_unauth"
        sev = c.get("severity") or "critical"
        items.append({"rule": CHAIN_RULE["id"], "severity": sev, "agent": c["agent"], "exposure": e,
                      "entry": c["entry"], "radius": c["blast_radius"], "steps": c["steps"], "where": c["where"],
                      "priority": PRIORITY[sev][EXPOSURES.index(e)], "cookbook": "under-attack", "source": "surface",
                      "container": c.get("container"), "via": c.get("via")})
    for t in records:
        if t.get("kind") != "chain":
            continue
        ok, why = _evidence_ok(t.get("evidence"), repo)
        e = t.get("exposure") or "public_unauth"
        if not ok or e not in EXPOSURES:
            rejected.append(f"chain record for {t.get('agent')}: {why or 'bad exposure'}")
            continue
        f, ln = lah_ci.evidence_refs(t.get("evidence"))[0]
        items.append({"rule": CHAIN_RULE["id"], "severity": "critical", "agent": t.get("agent"), "exposure": e,
                      "entry": t.get("entry") or "", "radius": t.get("blast_radius") or "?",
                      "steps": [{"what": x, "where": ""} for x in t.get("steps") or []], "where": f"{f}:{ln}",
                      "priority": PRIORITY["critical"][EXPOSURES.index(e)], "cookbook": "under-attack",
                      "source": "agent", "note": t.get("note"),
                      "evidence_refs": [f"{a}:{b}" for a, b in lah_ci.evidence_refs(t.get("evidence"))]})
    return items, broken, rejected


def matrix_items(rows, repo):
    """The agent's tool authorization matrix: problem verdicts become items, unknowns go to the review queue."""
    items, rejected, unknown = [], [], []
    for r in rows:
        v = r.get("verdict")
        if v not in MATRIX:
            rejected.append(f"tool {r.get('tool')}: verdict must be one of {', '.join(MATRIX)}")
            continue
        if v == "review" or any(r.get(k) == "unknown" for k in ("auth_injected", "tenant_scoped",
                                                                "destructive_hitl_gate", "exfil_channel")):
            unknown.append(r)
        if not MATRIX[v]:
            continue
        ev = [r.get(k) for k in ("where", "evidence", "auth_evidence", "tenant_evidence", "hitl_evidence",
                                 "exfil_evidence") if r.get(k)]
        ok, why = _evidence_ok(ev, repo)
        if not ok:
            rejected.append(f"tool {r.get('tool')}: {why}")
            continue
        sev = MATRIX[v][0]
        e = "public_unauth" if r.get("indirect_injection_exposure") == "yes" or r.get("exposure") in (None,
                                                                                                     "public_unauth") \
            else r.get("exposure") if r.get("exposure") in EXPOSURES else "public_unauth"
        f, ln = lah_ci.evidence_refs(ev)[0]
        items.append({"rule": f"tool-matrix:{v}", "severity": sev, "tool": r.get("tool"), "where": r.get("where"),
                      "file": f, "line": ln, "priority": PRIORITY[sev][EXPOSURES.index(e)], "exposure": e,
                      "note": r.get("note"), "cookbook": "tool-authz" if v in ("confused-deputy", "cross-tenant")
                      else "human-approval" if v == "unapproved-action" else "indirect-injection", "verdict": v})
    return items, rejected, unknown


PLAN_SCHEMA = "security-skills/remediation-plan/v1"
GATE_RULES = {"prompt-injection-text", "hidden-unicode", "tool-poisoning"}
AUTONOMY_RANK = {("agent", "deterministic"): 0, ("human", "deterministic"): 1, ("human", "agent"): 2,
                 ("human", "none"): 3}


def remediation_plan(findings, chains, injections, matrix, repo) -> dict:
    """The remediation-plan/v1 document (docs: SKILL.md Output contract)."""
    import datetime as dt
    open_ = [f for f in findings if priority(f) is not None]
    gate = sorted({f"{f['file']}:{f['line']}" for f in open_ if f["rule"] in GATE_RULES} |
                  {x["where"] for x in injections})
    items = []
    for f in open_:
        t = f.get("triage") or {}
        it = {k: f.get(k) for k in ("fingerprint", "rule", "severity", "file", "line", "tool", "cookbook",
                                    "autonomy", "autonomy_reason", "draft", "change_class", "fix", "related",
                                    "review_risk")}
        it.update(priority=priority(f), exposure=t.get("exposure") or assumed_exposure(f),
                  verdict=t.get("verdict") or "untriaged", evidence=t.get("evidence"), chain_ids=[])
        it["autonomy"] = it["autonomy"] or "human"
        it["draft"] = it["draft"] or "agent"
        it["draft_allowed"] = it["draft"] == "deterministic" or (it["draft"] == "agent" and not gate)
        if f.get("tool"):
            it["regression_test"] = "cookbook/regression-tests.md"
        items.append({k: v for k, v in it.items() if v is not None})
    for x in injections:
        items.append({"fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"]), "rule": x["rule"],
                      "severity": "high", "priority": "P1", "file": x["file"], "line": x["line"],
                      "exposure": "public_unauth", "verdict": "confirmed", "autonomy": "human", "draft": "none",
                      "change_class": "local", "cookbook": "triage", "chain_ids": [], "draft_allowed": False,
                      "autonomy_reason": "text aimed at an AI was found in the repo: investigate who added it"})
    for x in matrix:
        items.append({"fingerprint": S.fingerprint(x["rule"], x["file"], x["tool"] or ""), "rule": x["rule"],
                      "severity": x["severity"], "priority": x["priority"], "file": x["file"], "line": x["line"],
                      "tool": x["tool"], "exposure": x["exposure"], "verdict": x["verdict"], "autonomy": "human",
                      "draft": "agent", "change_class": "local", "cookbook": x["cookbook"], "chain_ids": [],
                      "draft_allowed": not gate, "autonomy_reason": HUMAN_REASON})
    by_fp = {i["fingerprint"]: i for i in items}
    out_chains = []
    for c in chains:
        cid = chain_id(c)
        steps = [s["fingerprint"] for s in c["steps"] if s.get("fingerprint") in by_fp]
        series = {s["fingerprint"] for s in c["steps"] if s.get("breaks_chain")}
        if c.get("source") == "agent":
            # the agent's own chain record: its steps are prose (not copied in) and its evidence is file:line
            # references; the findings at those lines are its steps where the scan has them
            refs = set(c.get("evidence_refs") or [])
            steps = [i["fingerprint"] for i in items if f"{i['file']}:{i['line']}" in refs]
        for fp in steps:
            by_fp[fp]["chain_ids"].append(cid)
        first, why = None, None
        if steps:
            first = min(steps, key=lambda fp: (AUTONOMY_RANK.get((by_fp[fp]["autonomy"], by_fp[fp]["draft"]), 4),
                                               0 if by_fp[fp]["change_class"] == "local" else 1,
                                               0 if fp in series else 1))
            i = by_fp[first]
            why = {0: "an auto-safe fix", 1: "the skill computes the exact edit", 2: "a local change an agent can "
                   "draft for review"}.get(AUTONOMY_RANK.get((i["autonomy"], i["draft"]), 4), "the first step")
            if first in series:
                why = f"{why} ({i['rule']}); closing this handoff step alone breaks the chain"
            elif series & set(steps):
                why = (f"{why} ({i['rule']}); the chain breaks when its handoff step (breaks_with) is closed, or "
                       "when every other step is")
            else:
                why = f"{why} ({i['rule']}); the chain stays open until every step is closed"
        if c.get("source") == "agent" and not steps:
            why = ("an agent-recorded chain whose evidence lines have no scan finding: a person picks the step to "
                   "break from the evidence (cookbook/triage.md)")
        out_chains.append({"chain_id": cid, "agent": c["agent"], "blast_radius": c["radius"],
                           "priority": c["priority"], "exposure": c["exposure"], "source": c.get("source", "surface"),
                           "evidence": c.get("evidence_refs") or [], "steps": steps,
                           "breaks_with": sorted(series & set(steps)), "via": c.get("via"),
                           "break_first": first, "break_first_why": why})
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(key=lambda i: (order.get(i["priority"], 9), i["file"], i["line"]))
    return {"schema": PLAN_SCHEMA, "skill": "llm-app-hardening", "version": S.VERSION,
            "repo": str(repo) if repo else None, "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "auto_remediate_blocked": bool(gate),
            "blocked_reason": (f"text aimed at an AI is in the repo ({', '.join(gate[:5])}"
                               f"{' …' if len(gate) > 5 else ''}); an LLM agent working here is its target. Only "
                               "deterministic fixes may run; route the rest to a person") if gate else None,
            "untrusted_fields": ["items[].fix.new (derived from the repo line it replaces)"],
            "counts": {"items": len(items), "auto_safe": sum(1 for i in items if i["autonomy"] == "agent"),
                       "deterministic": sum(1 for i in items if i.get("fix")),
                       "chains": len(out_chains)},
            "items": items, "chains": out_chains}


HANDOFF_SCHEMA = "security-skills/incident-handoff/v1"
SECRET_RULES = {"secret-in-prompt", "hardcoded-secret", "secret-in-mcp-config"}
CRED_KIND = {"secret-in-prompt": "secret in a prompt", "hardcoded-secret": "hardcoded credential in code",
             "secret-in-mcp-config": "credential in an MCP client config"}
PROVIDERS = re.compile(r"(?i)\b(openai|anthropic|aws|azure|google|gcp|github|gitlab|slack|stripe|twilio|sendgrid|"
                       r"huggingface|postgres(?:ql)?|mysql|mongodb|redis|database url|jwt|bearer)\b")
LOG_SOURCES = [  # (framework or "*" for every agent app, source, why)
    ("*", "tool-call logs with arguments and results", "which tools ran, for whom, with what the model filled in"),
    ("*", "conversation and prompt logs, including retrieved documents", "where the planted instruction came in"),
    ("*", "model provider usage logs and billing", "volume, keys used, calls from unexpected places"),
    ("*", "gateway, load balancer and reverse-proxy access logs for the agent's routes", "who reached the agent"),
    ("*", "outbound proxy, egress firewall and DNS logs for the agent's hosts", "where data was sent"),
    ("openai", "OpenAI project usage and audit logs", "key use by project and time"),
    ("openai-agents", "OpenAI Agents SDK traces (if tracing is on)", "each run's tool calls and handoffs"),
    ("anthropic", "Anthropic Console usage logs", "key use by workspace and time"),
    ("langchain", "LangSmith or callback-handler traces (if tracing is on)", "each run's tool calls"),
    ("langgraph", "LangGraph checkpointer state and LangSmith traces (if on)", "the steps each thread took"),
    ("llama-index", "LlamaIndex callback or instrumentation traces (if on)", "retrievals and tool calls"),
    ("crewai", "CrewAI task and tool logs", "which agent ran which tool"),
    ("autogen", "AutoGen conversation logs", "agent-to-agent messages and tool calls"),
    ("vercel-ai-sdk", "the hosting platform's function logs for the AI SDK routes", "tool calls per request"),
    ("bedrock", "CloudTrail and Bedrock model-invocation logs (if enabled)", "invocations by role and time"),
    ("google-genai", "Cloud Audit Logs and Vertex AI request-response logs (if enabled)", "invocations by identity"),
    ("mcp", "MCP server logs (stderr of stdio servers, HTTP access logs of network servers)", "tool calls the "
     "server answered and from where"),
    ("mcp-config", "MCP client logs on every machine whose config is in the repo (IDE and desktop clients)",
     "which servers launched and what they ran"),
    ("vector-store", "vector store and database query logs", "retrievals across tenants"),
    ("kubernetes", "container stdout and stderr (including the previous container) and the Kubernetes audit log",
     "what the pod ran and which API calls its token made"),
    ("compose", "docker logs for the agent's service", "what the container ran"),
    ("cloud", "the cloud audit log for the workload identity (CloudTrail, Cloud Audit Logs, Azure Activity Log)",
     "what the role did after a tool reached it"),
]


def _ident(x, n=160) -> str:
    """A name taken from the repo (tool, agent, MCP server, workload): identifier characters only."""
    return re.sub(r"[^\w.:/@+\-{}*\[\]]", "_", str(x if x is not None else ""))[:n]


def incident_handoff(findings, chains, matrix, surface, repo) -> dict:
    """incident-handoff/v1 for the incident-response skill (SKILL.md Output contract): the P0/P1 chains, tools to
    disable, credentials to rotate (kind and file:line, never values), container workloads, MCP servers to disable
    in client configs and log sources to preserve. Names and locations only; no repo prose."""
    import datetime as dt
    surface = surface or {}
    by_fp = {f["fingerprint"]: f for f in findings}
    hot = ("P0", "P1")
    tool_where = {}
    agent_of_tool = defaultdict(set)
    for a in surface.get("agents") or []:
        for t in a.get("tools") or []:
            tool_where.setdefault(t["tool"], t["where"])
            agent_of_tool[t["tool"]].add(a["agent"])
    surf_chain = {(c["agent"], c["blast_radius"], c.get("via")): c for c in surface.get("chains") or []}
    agents = {a["agent"]: a for a in surface.get("agents") or []}
    out_chains, chain_agents = [], set()
    for c in chains:
        if c["priority"] not in hot:
            continue
        sc = surf_chain.get((c["agent"], c["radius"], c.get("via"))) or {}
        steps = [{"rule": s.get("rule") or (by_fp.get(s.get("fingerprint")) or {}).get("rule"), "where": s.get("where"),
                  "fingerprint": s.get("fingerprint"), "tool": _ident((by_fp.get(s.get("fingerprint")) or {})
                                                                      .get("tool")) or None,
                  "egress_constrained": bool(s.get("egress_constrained"))} for s in c["steps"] if s.get("where")]
        cont = (agents.get(c["agent"]) or {}).get("container") or {}
        out_chains.append({"chain_id": chain_id(c),
                           "agent": _ident(c["agent"]), "blast_radius": c["radius"], "priority": c["priority"],
                           "exposure": c["exposure"], "source": c.get("source", "surface"), "where": c["where"],
                           "steps": steps, "evidence": c.get("evidence_refs") or [],
                           "workload": _ident(cont.get("workload")) or None,
                           "egress_constrained": sc.get("egress_constrained"),
                           "cloud_account_path": bool(sc.get("cloud_account_path"))})
        chain_agents.add(c["agent"])
    tools: dict = {}

    def add_tool(name, f_where, rule, prio, cookbook):
        if not name:
            return
        t = tools.setdefault(name, {"tool": _ident(name), "where": tool_where.get(name), "agents":
                                    sorted(_ident(a) for a in agent_of_tool.get(name, ())), "rules": [],
                                    "priority": prio, "finding_locations": [], "why": []})
        if rule not in t["rules"]:
            t["rules"].append(rule)
        if f_where and f_where not in t["finding_locations"]:
            t["finding_locations"].append(f_where)
        why = CONTROL.get(cookbook)
        if why and why not in t["why"]:
            t["why"].append(why)
        if prio < t["priority"]:
            t["priority"] = prio
    for f in findings:
        p = priority(f)
        if p in hot and f.get("tool"):
            add_tool(f["tool"], f"{f['file']}:{f['line']}", f["rule"], p, f.get("cookbook"))
    for c in out_chains:
        for s in c["steps"]:
            f = by_fp.get(s["fingerprint"]) or {}
            if f.get("tool"):
                add_tool(f["tool"], s["where"], f["rule"], c["priority"], f.get("cookbook"))
    for x in matrix:
        if x["priority"] in hot:
            add_tool(x.get("tool"), x.get("where"), x["rule"], x["priority"], x.get("cookbook"))
    creds = []
    for f in findings:
        if priority(f) is None:
            continue
        if f["rule"] in SECRET_RULES or str(f["rule"]).startswith("gitleaks") or "key" in str(f.get("change_class")
                                                                                              or "").split("+"):
            m = PROVIDERS.search(f.get("message") or "")
            creds.append({"kind": CRED_KIND.get(f["rule"], "credential (" + _ident(f["rule"], 60) + ")")
                          + (f": {m.group(1).lower()}" if m else ""), "rule": f["rule"], "file": f["file"],
                          "line": f["line"], "fingerprint": f["fingerprint"], "priority": priority(f)})
    for c in out_chains:
        if c["blast_radius"] == "cloud_or_host":
            creds.append({"kind": "every credential the agent process can read (environment, mounted secrets, model "
                                  "provider key, database user, MCP tokens)", "agent": c["agent"],
                          "priority": c["priority"], "why": "a tool on this chain runs code, writes files or fetches "
                                                            "URLs on the host"})
            ci = ((agents.get(c["agent"]) or {}).get("container") or {}).get("cloud_identity")
            if ci:
                creds.append({"kind": "cloud workload identity", "identity": _ident(ci, 300),
                              "workload": c["workload"], "agent": c["agent"], "priority": c["priority"],
                              "why": "the chain's tool reaches the pod's cloud role" +
                                     (" with unrestricted egress (cloud-account path)" if c["cloud_account_path"]
                                      else "")})
    # tools is keyed by the raw tool name; t["tool"] is the sanitized one (kb://articles/{name} differs)
    hot_agents = chain_agents | {a for name in tools for a in agent_of_tool.get(name, ())}
    wl: dict = {}
    for name in sorted(hot_agents):
        cont = (agents.get(name) or {}).get("container")
        if cont:
            w = wl.setdefault(cont.get("workload"), {
                "workload": _ident(cont.get("workload")), "agents": [], "kind": cont.get("kind"),
                "blast_radius": cont.get("blast_radius"), "egress": cont.get("egress"),
                "egress_class": cont.get("egress_class"),
                "cloud_identity": _ident(cont.get("cloud_identity"), 300) or None, "non_root": cont.get("non_root")})
            w["agents"].append(_ident(name))
    workloads = sorted(wl.values(), key=lambda w: w["workload"])
    mcp: dict = {}
    for f in findings:
        p = priority(f)
        if p in hot and f.get("server") is not None:
            k = (f["server"], f["file"])
            m = mcp.setdefault(k, {"server": _ident(f["server"]), "config": f"{f['file']}:{f['line']}", "rules": [],
                                   "priority": p, "why": CONTROL["mcp"]})
            if f["rule"] not in m["rules"]:
                m["rules"].append(f["rule"])
            m["priority"] = min(m["priority"], p)
    for c in out_chains:
        a = agents.get(c["agent"]) or {}
        if a and a.get("tools") and all(t.get("framework") == "mcp" for t in a["tools"]):
            mcp.setdefault((c["agent"], None), {"server": c["agent"], "config": None, "where": a.get("where"),
                                                "rules": sorted({s["rule"] for s in c["steps"] if s["rule"]}),
                                                "priority": c["priority"],
                                                "why": "an MCP server in this repo is on a P0/P1 chain: remove it from "
                                                       "every client config that launches it until the chain is "
                                                       "broken"})
    inv = surface.get("inventory") or {}
    have = set(inv.get("frameworks") or []) | {"*"}
    if inv.get("mcp_configs"):
        have.add("mcp-config")
    if inv.get("unscoped_vector_queries"):
        have.add("vector-store")
    for w in workloads:
        have.add("compose" if w["kind"] == "compose" else "kubernetes")
        if w["cloud_identity"]:
            have.add("cloud")
    logs = [{"source": s, "why": why, "for": fw} for fw, s, why in LOG_SOURCES if fw in have]
    types = {"web-compromise": "an agent or tool in the app was abused (prompt injection steering tools)"}
    if creds:
        types["credential-compromise"] = "credentials to rotate: in code, prompts or configs, or reachable by a tool"
    if any(c["radius"] in ("cross_tenant_data", "account_takeover_or_action") or
           ((agents.get(c["agent"]) or {}).get("trifecta") or {}).get("exfil") for c in chains if c["priority"] in hot):
        types["data-exfil"] = "a P0/P1 chain reads other users' data or has a way to send data out"
    envs = {"web": "the agent is served by the application"}
    for w in workloads:
        if w["kind"] != "compose":
            envs["kubernetes"] = f"workload {w['workload']}"
        ci = str(w.get("cloud_identity") or "").lower()
        for k, rx in (("aws", r"\baws\b|arn:aws"), ("gcp", r"\bgcp\b|gke|gserviceaccount"),
                      ("azure", r"\bazure\b")):
            if re.search(rx, ci):
                envs[k] = f"workload {w['workload']} runs as a {k} identity"
    tl = sorted(tools.values(), key=lambda t: (t["priority"], t["tool"]))
    ml = sorted(mcp.values(), key=lambda m: (m["priority"], m["server"]))
    counts = {"chains": len(out_chains), "tools_to_disable": len(tl), "credentials_to_rotate": len(creds),
              "container_workloads": len(workloads), "mcp_servers_to_disable": len(ml), "log_sources": len(logs)}
    return {"schema": HANDOFF_SCHEMA, "skill": "llm-app-hardening", "version": S.VERSION,
            "repo": Path(str(repo)).name if repo else None,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": (f"llm-app-hardening: {len(out_chains)} P0/P1 agent abuse chain(s), {len(tl)} tool(s) to "
                        f"disable, {len(creds)} credential(s) to rotate, {len(ml)} MCP server(s) to disable"),
            "case_types": sorted(types), "case_types_why": types, "case_envs": sorted(envs), "case_envs_why": envs,
            "counts": counts, "chains": out_chains, "tools_to_disable": tl, "credentials_to_rotate": creds,
            "container_workloads": workloads, "mcp_servers_to_disable": ml, "log_sources": logs,
            "limits": "Static analysis of the repo: it names what the code can do, not what an attacker did. Confirm "
                      "each lead in the logs listed here."}


def _cell(x) -> str:
    return str(x or "").replace("|", "/").replace("\n", " ")


def build(findings, rejected, surface, chains, broken, injections, matrix, unknown, note=None) -> str:
    rows = [(x["priority"], x) for x in chains + injections + matrix]
    rows += [(p, f) for f in findings if (p := priority(f))]
    c = {p: sum(1 for q, _ in rows if q == p) for p in ("P0", "P1", "P2", "P3")}
    status = "🔴 RED" if c["P0"] else ("🟠 AMBER" if c["P1"] else "🟢 GREEN")
    open_ = [f for f in findings if not closed(f)]
    untriaged = [f for f in open_ if not f.get("triage")]
    L = ["# LLM app hardening report", "",
         f"**Status: {status}.** {c['P0']} P0, {c['P1']} P1, {c['P2']} P2, {c['P3']} P3. "
         f"{len(open_) - len(untriaged)} of {len(open_)} open findings triaged; {len(chains)} agent abuse chain(s); "
         f"{len(matrix)} problem(s) from the tool review. Untriaged findings rank as if reachable by anyone (an agent "
         "that reads web pages, email or documents is), except dev and example paths, which count as internal.", ""]
    if note:
        L += [f"> {note}", ""]
    L += ["| Priority | Meaning |", "| --- | --- |", "| P0 | contain today (cookbook/under-attack.md) |",
          "| P1 | this week |", "| P2 | this sprint |", "| P3 | backlog |", ""]
    for p in ("P0", "P1"):
        sel = [x for q, x in rows if q == p]
        L += [f"## {p} ({len(sel)})", ""]
        if not sel:
            L += ["None.", ""]
            continue
        L += ["| What | Where | Verdict · exposure | Evidence | Contain now | Fix |",
              "| --- | --- | --- | --- | --- | --- |"]
        for x in sel:
            if x["rule"] == CHAIN_RULE["id"]:
                steps = "; ".join(f"{s['what'][:70]}" + (f" `{s['where']}`" if s.get("where") else "")
                                  for s in x["steps"][:4])
                extra = f" {x['container']}." if x.get("container") else ""
                L.append(f"| **agent abuse chain** to {x['radius']} via `{x['agent']}` | `{x['where']}` | "
                         f"{x['source']} · {x['exposure']} | {_cell(x['entry'])}: {_cell(steps)}{_cell(extra)} | "
                         f"{CONTROL['under-attack']} | cookbook/under-attack.md |")
            elif x["rule"] == INJECTION_RULE["id"]:
                L.append(f"| prompt injection aimed at AI review | `{x['where']}` | reported, not obeyed | "
                         f"\"{_cell(x['excerpt'])}\" | check who added it (git log -L) | remove it; review the same "
                         "author's other changes |")
            elif x["rule"].startswith("tool-matrix:"):
                L.append(f"| {x['verdict']} on tool `{x['tool']}` | `{x['where']}` | confirmed · {x['exposure']} | "
                         f"{_cell(x.get('note'))} | {CONTROL.get(x['cookbook'], '')} | cookbook/{x['cookbook']}.md |")
            else:
                t = x.get("triage") or {}
                ev = t.get("evidence")
                ev = ", ".join(ev) if isinstance(ev, list) else (ev or "")
                tags = ", ".join((x.get("owasp_llm") or [])[:2] + (x.get("owasp_agentic") or [])[:1])
                L.append(f"| {x['rule']} ({x['severity']}, {x.get('cwe') or ''}{', ' + tags if tags else ''})"
                         f"{' on `' + x['tool'] + '`' if x.get('tool') else ''} | `{x['file']}:{x['line']}` | "
                         f"{t.get('verdict', 'untriaged')} · {t.get('exposure', 'assumed ' + assumed_exposure(x))} | "
                         f"{_cell(ev)} | {CONTROL.get(x.get('cookbook'), '')} | cookbook/{x.get('cookbook')}.md |")
        L.append("")
    if surface and surface.get("agents"):
        import surface as SF
        ag = sorted(surface["agents"], key=lambda a: (-SF.RADIUS_ORDER.index(a["blast_radius"]), a["agent"]))
        L += ["## Agents and their blast radius", "", "Private data + untrusted content + a way out is the Lethal "
              "Trifecta: one planted instruction can read and send. Effective exposure is public when the agent reads "
              "untrusted content.", "",
              "| Agent | Exposure (effective) | Private data | Untrusted content | Way out | Blast radius | Container |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
        for a in ag[:40]:
            t = a["trifecta"]
            cont = a.get("container") or {}
            L.append(f"| {a['agent']} | {a['exposure']} ({a['effective_exposure']}) | "
                     f"{_cell(', '.join(t['private_data'][:3])) or '—'} | {_cell(', '.join(t['untrusted_input'][:3])) or '—'} "
                     f"| {_cell(', '.join(t['exfil'][:3])) or '—'} | **{a['blast_radius']}** | "
                     f"{(cont.get('workload', '') + ' · ' + cont.get('blast_radius', '')) if cont else '—'} |")
        L.append("")
    rest = [f for p, f in rows if p in ("P2", "P3") and "fingerprint" in f]
    by_rule = defaultdict(int)
    for f in rest:
        by_rule[f["rule"]] += 1
    L += [f"## P2 and P3 ({len(rest)})", "",
          ", ".join(f"{r} ×{n}" for r, n in sorted(by_rule.items(), key=lambda x: -x[1])) or "None.", ""]
    ruled = [f for f in findings if (f.get("triage") or {}).get("verdict") in ("false_positive", "mitigated")]
    if ruled or broken:
        L += [f"## Ruled out with evidence ({len(ruled)})", "", "| Finding | Where | Verdict | Evidence | Note |",
              "| --- | --- | --- | --- | --- |"]
        for f in ruled:
            t = f["triage"]
            ev = ", ".join(t["evidence"]) if isinstance(t["evidence"], list) else str(t["evidence"])
            L.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {t['verdict']} | {_cell(ev)} | {_cell(t.get('note'))} |")
        for b in broken:
            L.append(f"| agent abuse chain via {b['agent']} | `{b['where']}` | broken | "
                     f"{', '.join(b['closed_rules'])} closed | |")
        L.append("")
    held = [f for f in findings if f.get("suppressed")]
    if held:
        L += [f"## Suppressed ({len(held)})", "", "| Finding | Where | Status | Owner | Expires |",
              "| --- | --- | --- | --- | --- |"]
        L += [f"| {f['rule']} ({f['severity']}) | `{f['file']}:{f['line']}` | {f['suppressed'].get('status')} | "
              f"{_cell(f['suppressed'].get('owner'))} | {f['suppressed'].get('expires')} |" for f in held] + [""]
    if unknown:
        L += [f"## Manual review queue ({len(unknown)} tools)", "", "Tools whose authorization the review couldn't "
              "settle from the code. Each needs a person, or the regression tests in cookbook/regression-tests.md.", ""]
        L += [f"- `{r.get('tool')}` at `{r.get('where')}`: {r.get('note') or 'unknown'}" for r in unknown[:50]] + [""]
    if rejected:
        L += ["## Triage records rejected", "", "No usable evidence, so these keep their untriaged priority.", ""]
        L += [f"- {x}" for x in rejected] + [""]
    L += ["## Regression tests", "", "For each P0/P1 tool, add the offline tests in cookbook/regression-tests.md: call "
          "the tool function directly with the malicious argument (another user's id, `../`, `169.254.169.254`, "
          "`; id`), and assert the schema the model sees has no identity fields.", ""]
    return "\n".join(L)


def fleet(d: Path):
    rows = []
    for sp in sorted(d.glob("*.scan.jsonl")):
        n = sp.name[:-len(".scan.jsonl")]
        fs = lah_ci.load_jsonl(sp)
        surf_p, tri_p, mx_p = d / f"{n}.surface.json", d / f"{n}.triage.jsonl", d / f"{n}.agent-tools.jsonl"
        surf = json.loads(surf_p.read_text()) if surf_p.exists() else None
        recs = lah_ci.load_jsonl(tri_p) if tri_p.exists() else []
        apply_triage(fs, recs, None)
        inj = injection_items(recs, None)[0]
        chains = chain_items(surf, fs, recs, None)[0]
        mx = matrix_items(lah_ci.load_jsonl(mx_p), None)[0] if mx_p.exists() else []
        pri = [(priority(f), f) for f in fs] + [(x["priority"], x) for x in chains + inj + mx]
        c = {p: sum(1 for q, _ in pri if q == p) for p in ("P0", "P1", "P2", "P3")}
        p0 = defaultdict(int)
        for q, f in pri:
            if q == "P0":
                p0[f["rule"]] += 1
        ag = (surf or {}).get("agents") or []
        rows.append({"repo": n, "status": "RED" if c["P0"] else ("AMBER" if c["P1"] else "GREEN"), **c,
                     "chains": len(chains), "trifecta": sum(1 for a in ag if a.get("trifecta_complete")),
                     "host_or_cloud": sum(1 for a in ag if a["blast_radius"] == "cloud_or_host"),
                     "cross_tenant": sum(1 for a in ag if a["blast_radius"] == "cross_tenant_data"),
                     "public_agents": sum(1 for a in ag if a.get("effective_exposure") == "public_unauth"),
                     "mcp": sum(1 for f in fs if f["rule"].startswith("mcp-") and not closed(f)),
                     "kev": sum(1 for f in fs if f.get("kev")), "triaged": sum(1 for f in fs if f.get("triage")),
                     "findings": len(fs), "surface": surf is not None,
                     "top": ", ".join(f"{r} ×{k}" for r, k in sorted(p0.items(), key=lambda x: -x[1])[:3])})
    order = {"RED": 0, "AMBER": 1, "GREEN": 2}
    rows.sort(key=lambda r: (order[r["status"]], -r["chains"], -r["kev"], -r["P0"], -r["trifecta"],
                             -r["host_or_cloud"], -r["P1"], r["repo"]))
    L = ["# LLM app fleet board", "", f"{len(rows)} repos from `{d}`. Sorted by status, then agent abuse chains, "
         "dependencies on CISA's KEV list, P0 count, agents with the Lethal Trifecta, agents whose tools reach the "
         "host or cloud, and P1 count. Untriaged findings rank as if reachable by anyone: start at the top.", "",
         f"**{sum(r['status'] == 'RED' for r in rows)} RED, {sum(r['status'] == 'AMBER' for r in rows)} AMBER, "
         f"{sum(r['status'] == 'GREEN' for r in rows)} GREEN.**", "",
         "| # | Repo | Status | P0 | P1 | Chains | Trifecta | Host/cloud | Cross-tenant | Public agents | MCP issues | "
         "KEV deps | Triaged | Top P0 |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- "
         "| --- |"]
    mark = {"RED": "🔴 RED", "AMBER": "🟠 AMBER", "GREEN": "🟢 GREEN"}
    for i, r in enumerate(rows, 1):
        s = r["surface"]
        L.append(f"| {i} | {r['repo']} | {mark[r['status']]} | {r['P0']} | {r['P1']} | {r['chains']} | "
                 f"{r['trifecta'] if s else 'no surface file'} | {r['host_or_cloud'] if s else ''} | "
                 f"{r['cross_tenant'] if s else ''} | {r['public_agents'] if s else ''} | {r['mcp']} | {r['kev']} | "
                 f"{r['triaged']}/{r['findings']} | {r['top']} |")
    return "\n".join(L) + "\n", rows


def fleet_csv(rows) -> str:
    import csv
    import io
    buf = io.StringIO()
    cols = ["rank", "repo", "status", "P0", "P1", "P2", "P3", "chains", "trifecta", "host_or_cloud", "cross_tenant",
            "public_agents", "mcp", "kev", "triaged", "findings", "top", "surface"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for i, r in enumerate(rows, 1):
        # a cell starting with = + - @ (or a tab/CR) would run as a formula in a spreadsheet
        w.writerow({k: (f"'{v}" if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v)
                    for k, v in {"rank": i, **r}.items()})
    return buf.getvalue()


def _emit(text, out):
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text)
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scan")
    ap.add_argument("--surface")
    ap.add_argument("--triage")
    ap.add_argument("--tools", help="the agent's tool authorization matrix (agent-tools.jsonl)")
    ap.add_argument("--repo")
    ap.add_argument("--out")
    ap.add_argument("--sarif")
    ap.add_argument("--plan", help="write the remediation plan (remediation-plan/v1 JSON) here")
    ap.add_argument("--incident-handoff", metavar="FILE", help="write the incident-response handoff "
                    "(incident-handoff/v1 JSON) here: P0/P1 chains, tools to disable, credentials to rotate, "
                    "container workloads, MCP servers to disable, log sources to preserve")
    ap.add_argument("--fleet", metavar="DIR")
    ap.add_argument("--format", choices=["md", "json", "csv"], default="md")
    ap.add_argument("--fail-on", choices=["P0", "P1"])
    ap.add_argument("--note")
    a = ap.parse_args(argv)
    levels = None if not a.fail_on else (("P0",) if a.fail_on == "P0" else ("P0", "P1"))
    if a.fleet:
        text, rows = fleet(Path(a.fleet))
        if a.format == "json":
            text = json.dumps({"generated_by": f"llm-app-hardening {S.VERSION}", "source": str(a.fleet),
                               "repos": [{"rank": i, **r} for i, r in enumerate(rows, 1)]}, indent=2) + "\n"
        elif a.format == "csv":
            text = fleet_csv(rows)
        _emit(text, a.out)
        return 2 if levels and any(r[p] for r in rows for p in levels) else 0
    if not a.scan:
        ap.error("give --scan FILE, or --fleet DIR")
    repo = Path(a.repo).resolve() if a.repo else None
    findings = lah_ci.load_jsonl(a.scan)
    records = lah_ci.load_jsonl(a.triage) if a.triage else []
    surface = json.loads(Path(a.surface).read_text()) if a.surface else None
    rejected = apply_triage(findings, records, repo)
    injections, irej = injection_items(records, repo)
    chains, broken, crej = chain_items(surface, findings, records, repo)
    matrix, mrej, unknown = matrix_items(lah_ci.load_jsonl(a.tools), repo) if a.tools else ([], [], [])
    rejected += irej + crej + mrej
    _emit(build(findings, rejected, surface, chains, broken, injections, matrix, unknown, a.note), a.out)
    for f in findings:  # the computed values, for SARIF and pipelines
        t = f.get("triage") or {}
        f["priority"] = priority(f)
        f["exposure"] = t.get("exposure") or assumed_exposure(f)
        f["verdict"] = t.get("verdict") or "untriaged"
    if a.plan:
        doc = remediation_plan(findings, chains, injections, matrix, repo)
        Path(a.plan).parent.mkdir(parents=True, exist_ok=True)
        Path(a.plan).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {a.plan}: {doc['counts']['items']} item(s), {doc['counts']['auto_safe']} auto-safe"
              + (" — auto-remediation BLOCKED: text aimed at an AI is in the repo" if doc["auto_remediate_blocked"]
                 else ""), file=sys.stderr)
    if a.incident_handoff:
        doc = incident_handoff(findings, chains, matrix, surface, repo)
        Path(a.incident_handoff).parent.mkdir(parents=True, exist_ok=True)
        Path(a.incident_handoff).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {a.incident_handoff}: {doc['summary']}. Open the case with: ir.py open --id CASE ... "
              f"--from-handoff {a.incident_handoff}" + ("" if surface else " (no --surface: chains, tools' "
                                                         "locations and workloads are missing)"), file=sys.stderr)
    if a.sarif:
        keep = []
        for f in findings:
            t = f.get("triage") or {}
            if t.get("verdict") == "false_positive":
                continue
            if t.get("verdict") == "mitigated":
                f["suppressed"] = {"status": "mitigated", "owner": "triage", "expires": "n/a",
                                   "reason": str(t.get("evidence"))}
            keep.append(f)
        meta = list(S.ALL_RULE_META) + [INJECTION_RULE, CHAIN_RULE]
        for v, m in MATRIX.items():
            if m:
                meta.append({"id": f"tool-matrix:{v}", "cwe": m[1], "severity": m[0], "message": m[2],
                             "cookbook": "tool-authz", "owasp_llm": ["LLM06:2025"], "owasp_agentic": ["ASI03:2026"]})
        for x in chains:
            fl, ln = (x["where"].rsplit(":", 1) + ["1"])[:2]
            keep.append({"rule": x["rule"], "severity": x["severity"], "file": fl, "line": int(ln) if ln.isdigit() else 1,
                         "tag": "[agent]" if x["source"] == "agent" else "[surface]",
                         "message": f"{x['agent']} ({x['exposure']}) reaches {x['radius']}: " +
                                    "; ".join(s["what"][:80] for s in x["steps"][:3]),
                         "fingerprint": chain_id(x)})
        keep += [{"rule": x["rule"], "severity": x["severity"], "file": x["file"], "line": x["line"], "tag": "[agent]",
                  "message": f"{MATRIX[x['verdict']][2]} (tool {x['tool']})",
                  "fingerprint": S.fingerprint(x["rule"], x["file"], x["tool"] or "")} for x in matrix]
        keep += [{"rule": x["rule"], "severity": "high", "file": x["file"], "line": x["line"], "tag": "[agent]",
                  "message": f"{INJECTION_RULE['message']}: \"{x['excerpt']}\"",
                  "fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"])} for x in injections]
        Path(a.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(a.sarif).write_text(lah_ci.to_sarif(keep, meta, S.VERSION))
        print(f"wrote {a.sarif}", file=sys.stderr)
    for r in rejected:
        print(f"warn: rejected: {r}", file=sys.stderr)
    if levels:
        n = sum(1 for f in findings if priority(f) in levels) + sum(1 for x in chains + injections + matrix
                                                                    if x["priority"] in levels)
        if n:
            print(f"FAIL: {n} item(s) at {'/'.join(levels)}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
