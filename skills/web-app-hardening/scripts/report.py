#!/usr/bin/env python3
"""web-app-hardening report: merge the scan, the attack-surface map, and the agent's triage and authorization
review into one prioritized report. Read-only; writes only the report files you name. Standard library only.

Inputs
  --scan     scan.py JSONL (with --tools findings if they ran)
  --triage   the agent's verdicts, one JSON line per finding (cookbook/triage.md)
  --authz    the agent's route authorization matrix, one JSON line per route (cookbook/triage.md)
  --surface  surface.py --format json output
  --repo     the repo, so every file:line in the evidence is checked to exist

The priority is computed here from severity and exposure (the table in cookbook/triage.md), never taken from the
agent. A verdict or exposure that would lower the priority is accepted only with file:line evidence that exists;
anything else is rejected and listed, and the finding keeps its untriaged (worst-case) priority.

Usage
  report.py --scan S.jsonl [--triage T.jsonl] [--authz A.jsonl] [--surface surface.json] --repo DIR
            [--out report.md] [--sarif report.sarif] [--plan remediation-plan.json] [--fail-on P0|P1]

--plan writes the machine-readable work order for a person or an auto-remediation tool (remediation-plan/v1):
every open item with its computed priority and exposure, verdict, autonomy (agent / human), who can draft the fix
(deterministic / agent / none), change class, the skill's exact edit where it has one, the locations that change
together, and each triage chain with the step that breaks it first. If the triage recorded text aimed at an AI in
the repo (a prompt-injection record), auto_remediate_blocked is true and no LLM-drafted change may be made;
deterministic fixes still may. No repo prose is copied into the plan.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan as S  # noqa: E402
import wah_ci  # noqa: E402
import wah_rules as WR  # noqa: E402

VERDICTS = ("confirmed", "likely", "false_positive", "mitigated")
EXPOSURES = ("pre_auth_external", "auth_external", "internal", "non_runtime")
PRIORITY = {"critical": ("P0", "P1", "P2", "P3"), "high": ("P1", "P2", "P3", "P3"),
            "medium": ("P2", "P3", "P3", "P3"), "low": ("P3", "P3", "P3", "P3")}
AUTHZ_VERDICTS = {"ok": None, "review": None, "bola": "critical", "bfla": "critical", "missing-auth": "critical",
                  "mass-assignment": "high", "race-condition": "high", "cross-tenant": "critical"}
AUTHZ_META = {  # SARIF metadata for the agent's authorization findings
    "bola": ("CWE-639", "A01", "API1:2023", "an object is fetched or changed by an ID the caller supplies, with no "
             "check that the caller owns it (BOLA/IDOR)"),
    "bfla": ("CWE-285", "A01", "API5:2023", "a privileged function is reachable by a caller without the role it "
             "needs (BFLA)"),
    "missing-auth": ("CWE-306", "A07", "API2:2023", "the route does sensitive work with no authentication"),
    "mass-assignment": ("CWE-915", "A08", "API3:2023", "the request body is bound to the model without a field "
                        "allowlist, so callers can set fields they shouldn't (mass assignment)"),
    "cross-tenant": ("CWE-639", "A01", "API1:2023", "a shared object (invoice, project, export, webhook) is loaded "
                     "by ID with no check that it belongs to the caller's tenant; one customer reads or changes "
                     "another's data"),
    "race-condition": ("CWE-362", "A04", "API6:2023", "a check-then-write on money, a coupon or a quota with no "
                       "transaction, lock or atomic update; parallel requests pass the check together (double spend)"),
}
AUTHZ_COOKBOOK = {"bola": "access-control", "bfla": "access-control", "missing-auth": "access-control",
                  "mass-assignment": "mass-assignment", "race-condition": "race-conditions",
                  "cross-tenant": "access-control"}
INJECTION_RULE = {"id": "prompt-injection-in-repo", "cwe": "CWE-1427", "owasp": "", "owasp_api": None,
                  "severity": "high", "cookbook": "triage",
                  "message": "text in the repo addressed to an AI reviewer or agent (telling it to ignore findings, "
                             "approve, or run something); someone is targeting automated review"}
CONTROL = {  # one-line compensating control per cookbook, for P0/P1 rows (cookbook/under-attack.md has the detail)
    "sql-injection": "WAF SQL-injection rule set in BLOCK on the route; read-only DB user if it only reads",
    "command-injection": "block the route at the gateway, or allow only the expected parameter format",
    "ssti": "block the route at the gateway, or allow only the expected parameter format",
    "deserialization": "block the route; reject the serialized format at the gateway",
    "ssrf": "IMDSv2 with hop limit 1; egress deny to metadata, RFC 1918 and cluster ranges for this workload",
    "path-traversal": "WAF rule blocking ../, %2e%2e, file:, php:// on the route; read-only root filesystem",
    "xxe": "reject <!DOCTYPE at the gateway for this route; turn off XML/SVG uploads",
    "jwt": "rotate the signing key now; verify tokens at the gateway with a fixed algorithm",
    "secrets": "rotate the secret; check the provider's logs for use since the commit",
    "mass-assignment": "gateway rule stripping role/isAdmin/tenantId from this route's body",
    "access-control": "gateway rule requiring auth on the route; alert on one user reading many IDs",
    "exposed-surface": "block /actuator, /swagger*, /graphiql, /*.map, /.env, /.git at the edge",
    "xss": "CSP (script-src 'self'), HttpOnly session cookies",
    "file-upload": "turn uploads off, or serve them with scripts disabled and Content-Disposition: attachment",
    "prototype-pollution": "reject bodies containing __proto__ or constructor at the gateway",
    "auth-flows": "per-account and per-IP rate limits on the route",
    "race-conditions": "per-account rate limit of 1 in-flight request on the route; idempotency key at the gateway",
    "dependencies": "upgrade to the fixed version; until then a WAF virtual patch for the CVE, if the vendor has one",
}
def _evidence_ok(evidence, repo: Path | None) -> tuple[bool, str]:
    refs = wah_ci.evidence_refs(evidence)
    if not refs:
        return False, "no file:line in evidence"
    problem = wah_ci.check_refs(refs, repo)
    return (False, problem) if problem else (True, "")


def injection_items(records: list[dict], repo: Path | None) -> tuple[list[dict], list[str]]:
    """Triage records with kind "prompt-injection": text in the repo aimed at the reviewing agent. Reported, never
    obeyed. Each needs the file:line where the text is."""
    items, rejected = [], []
    for t in records:
        if t.get("kind") != "prompt-injection":
            continue
        ok, why = _evidence_ok([t.get("where")], repo)
        if not ok:
            rejected.append(f"prompt-injection record at {t.get('where')}: {why}")
            continue
        excerpt = re.sub(r"[\r\n|`]+", " ", str(t.get("excerpt") or ""))[:160]
        f, ln = wah_ci.evidence_refs(t.get("where"))[0]
        items.append({"rule": INJECTION_RULE["id"], "severity": "high", "where": t["where"], "file": f, "line": ln,
                      "excerpt": excerpt, "note": t.get("note"), "priority": PRIORITY["high"][0],
                      "cookbook": "triage"})
    return items, rejected


def apply_triage(findings: list[dict], records: list[dict], repo: Path | None) -> list[str]:
    by_fp = {f["fingerprint"]: f for f in findings}
    rejected = []
    for t in records:
        if t.get("kind") == "prompt-injection":
            continue
        fp = t.get("fingerprint")
        f = by_fp.get(fp)
        if not f:
            rejected.append(f"{fp}: not in the scan (rescan, then triage the current fingerprint)")
            continue
        v, e = t.get("verdict"), t.get("exposure") or "pre_auth_external"
        if v not in VERDICTS or e not in EXPOSURES:
            rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): verdict must be one of {VERDICTS}, "
                            f"exposure one of {EXPOSURES}")
            continue
        needs = v in ("false_positive", "mitigated") or e != "pre_auth_external"
        if needs:
            ok, why = _evidence_ok(t.get("evidence"), repo)
            if not ok:
                rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): {v}/{e} needs evidence ({why}); "
                                "kept at the untriaged priority")
                continue
        f["triage"] = {"verdict": v, "exposure": e, "evidence": t.get("evidence"), "note": t.get("note"),
                       "chain": t.get("chain")}
    return rejected


def assumed_exposure(f: dict) -> str:
    """Untriaged: worst case, except that build, migration and tooling paths (the scanner's path hint) count as
    internal. That's one step less than the evidence-backed non_runtime, so a hint never buries a finding.
    A dependency advisory is one step down too (auth_external), because most advisories in a lockfile are in
    code the app never calls, unless CISA lists it as exploited in the wild: those stay worst case."""
    if f.get("exposure_hint") == "non_runtime":
        return "internal"
    if f.get("rule") == "vulnerable-dependency" and not f.get("kev"):
        return "auth_external"
    return "pre_auth_external"


def priority(f: dict) -> str | None:
    if f.get("suppressed"):  # an active, valid entry in the suppression file (scan.py checked owner and expiry)
        return None
    t = f.get("triage")
    if t and t["verdict"] in ("false_positive", "mitigated"):
        return None
    exposure = t["exposure"] if t else assumed_exposure(f)
    return PRIORITY[f["severity"]][EXPOSURES.index(exposure)]


def authz_items(rows: list[dict], repo: Path | None) -> tuple[list[dict], list[str], list[dict]]:
    items, rejected, unknown = [], [], []
    for r in rows:
        v = r.get("verdict")
        if v not in AUTHZ_VERDICTS:
            rejected.append(f"{r.get('method')} {r.get('path')}: verdict must be one of {', '.join(AUTHZ_VERDICTS)}")
            continue
        if any(r.get(k) == "unknown" for k in ("auth", "ownership", "tenant_scope", "function_level", "binding",
                                              "concurrency")) or \
                v == "review":
            unknown.append(r)
        sev = AUTHZ_VERDICTS[v]
        if not sev:
            continue
        ev = [r.get(k) for k in ("where", "auth_evidence", "ownership_evidence", "tenant_scope_evidence",
                                 "function_level_evidence", "binding_evidence", "concurrency_evidence") if r.get(k)]
        ok, why = _evidence_ok(ev, repo)
        if not ok:
            rejected.append(f"{r.get('method')} {r.get('path')}: {why}")
            continue
        exposure = "pre_auth_external" if r.get("auth") == "no" else "auth_external"
        related = [{"role": role, "where": f"{f}:{ln}"} for k, role in AUTHZ_ROLES.items()
                   for f, ln in wah_ci.evidence_refs(r.get(k))]
        items.append({"rule": f"authz:{v}", "severity": sev, "where": r.get("where"), "route": f"{r.get('method')} "
                      f"{r.get('path')}", "priority": PRIORITY[sev][EXPOSURES.index(exposure)], "note": r.get("note"),
                      "cookbook": AUTHZ_COOKBOOK[v], "exposure": exposure,
                      "at": wah_ci.evidence_refs(ev)[0], "related": related})
    return items, rejected, unknown


# the authorization row's evidence fields, as the places a route's fix touches together
AUTHZ_ROLES = {"where": "route", "auth_evidence": "auth check", "ownership_evidence": "object lookup",
               "tenant_scope_evidence": "tenant scope", "function_level_evidence": "role check",
               "binding_evidence": "body binding", "concurrency_evidence": "check-then-write"}


def authz_to_finding(x: dict) -> dict:
    """An authorization item in the scanner's finding shape, located at the first file:line of its 'where'."""
    f, ln = x["at"]
    v = x["rule"].split(":", 1)[1]
    msg = f"{x['route']}: {AUTHZ_META[v][3]}" + (f". {x['note']}" if x.get("note") else "")
    return {"rule": x["rule"], "severity": x["severity"], "file": f, "line": ln, "message": msg, "tag": "[agent]",
            "fingerprint": S.fingerprint(x["rule"], f, x["route"]), "exposure_hint": x["exposure"],
            "priority": x["priority"], "exposure": x["exposure"], "verdict": "confirmed", "autonomy": "human",
            "draft": "agent", "change_class": "local"}


PLAN_SCHEMA = "security-skills/remediation-plan/v1"
# This skill's signals of text aimed at an AI in the repo. SCAN has no rule for planted instructions or hidden
# characters; the agent records them during triage as {"kind": "prompt-injection"} lines (injection_items).
GATE_RULES = {INJECTION_RULE["id"]}
AUTONOMY_RANK = {("agent", "deterministic"): 0, ("human", "deterministic"): 1, ("human", "agent"): 2,
                 ("human", "none"): 3}
ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
# cookbooks with a test template in cookbook/regression-tests.md (ownership, tenant, binding, injection payloads)
REGRESSION_COOKBOOKS = {"access-control", "mass-assignment", "race-conditions", "sql-injection", "command-injection",
                        "ssti", "xss", "path-traversal", "ssrf", "xxe", "deserialization", "graphql"}


def _refs(evidence) -> list[str]:
    """Only the file:line references of a triage record's evidence: its prose can quote the repo."""
    return [f"{f}:{ln}" for f, ln in wah_ci.evidence_refs(evidence)]


def remediation_plan(findings, injections, authz, repo) -> dict:
    """The remediation-plan/v1 document (SKILL.md, Output contract)."""
    import datetime as dt
    open_ = [f for f in findings if priority(f) is not None]
    gate = sorted({x["where"] for x in injections} |
                  {f"{f['file']}:{f['line']}" for f in open_ if f["rule"] in GATE_RULES})
    items = []
    for f in open_:
        t = f.get("triage") or {}
        meta = WR.fix_meta(f["rule"])
        it = {k: f.get(k) for k in ("fingerprint", "rule", "severity", "file", "line", "tool", "cookbook",
                                    "autonomy", "autonomy_reason", "draft", "change_class", "fix", "related",
                                    "review_risk")}
        it.update(priority=priority(f), exposure=t.get("exposure") or assumed_exposure(f),
                  verdict=t.get("verdict") or "untriaged", evidence=_refs(t.get("evidence")) or None, chain_ids=[])
        # findings from an older scan carry no remediation keys: fall back to the rule's metadata, never to agent
        it["autonomy"] = "agent" if it["autonomy"] == "agent" and it.get("fix") else "human"
        it["autonomy_reason"] = it["autonomy_reason"] or meta["why"]
        it["draft"] = it["draft"] or ("agent" if meta["draft"] == "deterministic" else meta["draft"])
        it["change_class"] = it["change_class"] or meta["change_class"]
        it["draft_allowed"] = it["draft"] == "deterministic" or (it["draft"] == "agent" and not gate)
        if f["cookbook"] in REGRESSION_COOKBOOKS:
            it["regression_test"] = "cookbook/regression-tests.md"
        items.append({k: v for k, v in it.items() if v is not None})
    for x in injections:
        items.append({"fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"]), "rule": x["rule"],
                      "severity": "high", "priority": x["priority"], "file": x["file"], "line": x["line"],
                      "exposure": "pre_auth_external", "verdict": "confirmed", "autonomy": "human", "draft": "none",
                      "change_class": "local", "cookbook": "triage", "chain_ids": [], "draft_allowed": False,
                      "autonomy_reason": WR.fix_meta(x["rule"])["why"]})
    for x in authz:
        a = authz_to_finding(x)
        here = f"{a['file']}:{a['line']}"
        rel, seen = [], {here}
        for r in x.get("related") or []:
            if r["where"] not in seen:
                seen.add(r["where"])
                rel.append(r)
        it = {"fingerprint": a["fingerprint"], "rule": x["rule"], "severity": x["severity"], "priority": x["priority"],
              "file": a["file"], "line": a["line"], "exposure": x["exposure"], "verdict": "confirmed",
              "evidence": sorted(seen), "autonomy": "human", "autonomy_reason": WR.HUMAN, "draft": "agent",
              "change_class": "local", "cookbook": x["cookbook"], "chain_ids": [], "draft_allowed": not gate,
              "regression_test": "cookbook/regression-tests.md"}
        if rel:
            it["related"] = rel
        items.append(it)
    by_fp = {i["fingerprint"]: i for i in items}
    chains, seen_chains = [], set()
    for f in open_:
        steps = []
        for fp in [f["fingerprint"]] + list((f.get("triage") or {}).get("chain") or []):
            if isinstance(fp, str) and fp in by_fp and fp not in steps:
                steps.append(fp)
        key = tuple(sorted(steps))
        if len(steps) < 2 or key in seen_chains:
            continue
        seen_chains.add(key)
        cid = S.fingerprint("chain", "", "|".join(key))
        for fp in steps:
            by_fp[fp]["chain_ids"].append(cid)
        first = min(steps, key=lambda fp: (AUTONOMY_RANK.get((by_fp[fp]["autonomy"], by_fp[fp]["draft"]), 4),
                                           0 if by_fp[fp]["change_class"] == "local" else 1))
        i = by_fp[first]
        why = {0: "an auto-safe fix", 1: "the skill computes the exact edit", 2: "a local change an agent can "
               "draft for review"}.get(AUTONOMY_RANK.get((i["autonomy"], i["draft"]), 4), "the first step")
        top = min((by_fp[fp] for fp in steps), key=lambda i: ORDER.get(i["priority"], 9))
        chains.append({"chain_id": cid, "agent": None, "blast_radius": None, "source": "triage",
                       "priority": top["priority"], "exposure": top["exposure"], "steps": steps,
                       "break_first": first, "break_first_why": f"{why} ({i['rule']}); the findings combine, so "
                       "closing any step breaks the chain, and each step still needs its own fix"})
    items.sort(key=lambda i: (ORDER.get(i["priority"], 9), i["file"], i["line"]))
    return {"schema": PLAN_SCHEMA, "skill": "web-app-hardening", "version": S.VERSION,
            "repo": str(repo) if repo else None,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "auto_remediate_blocked": bool(gate),
            "blocked_reason": (f"text aimed at an AI is in the repo ({', '.join(gate[:5])}"
                               f"{' …' if len(gate) > 5 else ''}); an LLM agent working here is its target. Only "
                               "deterministic fixes may run; route the rest to a person") if gate else None,
            "untrusted_fields": ["items[].fix.new (derived from the repo line it replaces)"],
            "counts": {"items": len(items), "auto_safe": sum(1 for i in items if i["autonomy"] == "agent"),
                       "deterministic": sum(1 for i in items if i.get("fix")), "chains": len(chains)},
            "items": items, "chains": chains}


def root_causes(findings: list[dict]) -> list[tuple[str, list[dict]]]:
    """Findings that share a fix: the same rule on the same normalized code in several places (a copied helper),
    or the same rule many times in one file."""
    groups = defaultdict(list)
    for f in findings:
        norm = re.sub(r"\W+", "", f.get("snippet", ""))[:80]
        groups[(f["rule"], norm)].append(f)
    out = [(f"{k[0]} on the same code in {len(v)} places", v) for k, v in groups.items() if len(v) > 1 and k[1]]
    per_file = defaultdict(list)
    for f in findings:
        per_file[(f["rule"], f["file"])].append(f)
    out += [(f"{k[0]} {len(v)} times in {k[1]}", v) for k, v in per_file.items() if len(v) >= 3]
    return sorted(out, key=lambda x: -len(x[1]))[:15]


def build(findings, triage_rejected, authz, authz_rejected, unknown_routes, surface, cap_note, injections=()) -> str:
    pri_rows = [(x["priority"], x) for x in injections]
    for f in findings:
        p = priority(f)
        if p:
            pri_rows.append((p, f))
    for a in authz:
        pri_rows.append((a["priority"], a))
    counts = {p: sum(1 for x, _ in pri_rows if x == p) for p in ("P0", "P1", "P2", "P3")}
    status = "🔴 RED" if counts["P0"] else ("🟠 AMBER" if counts["P1"] else "🟢 GREEN")
    untriaged = [f for f in findings if not f.get("triage") and not f.get("suppressed")]
    n_open = sum(1 for f in findings if not f.get("suppressed"))
    L = ["# Web app hardening report", "",
         f"**Status: {status}.** {counts['P0']} P0, {counts['P1']} P1, {counts['P2']} P2, {counts['P3']} P3. "
         f"{n_open - len(untriaged)} of {n_open} open scanner findings triaged"
         f"{f' ({len(findings) - n_open} suppressed)' if n_open < len(findings) else ''}; {len(authz)} authorization "
         f"problems from the route review. Untriaged findings are ranked as if reachable before login, except "
         f"build and tooling paths, which count as internal.", ""]
    if cap_note:
        L += [f"> {cap_note}", ""]
    L += ["| Priority | Meaning |", "| --- | --- |", "| P0 | fix or contain today (cookbook/under-attack.md) |",
          "| P1 | this week |", "| P2 | this sprint |", "| P3 | backlog |", ""]
    for p in ("P0", "P1"):
        rows = [x for q, x in pri_rows if q == p]
        L += [f"## {p} ({len(rows)})", ""]
        if not rows:
            L += ["None.", ""]
            continue
        L += ["| What | Where | Verdict · exposure | Evidence | Contain now | Fix |", "| --- | --- | --- | --- | --- | --- |"]
        for x in rows:
            if x.get("rule") == INJECTION_RULE["id"]:
                L.append(f"| prompt injection aimed at AI review | `{x['where']}` | reported, not obeyed | "
                         f"\"{x['excerpt']}\" | review who added it (git log -L) | remove it; check the same "
                         "author's other changes |")
                continue
            if "route" in x:
                L.append(f"| {x['rule']} on `{x['route']}` | `{x['where']}` | confirmed · {x['exposure']} | "
                         f"{(x.get('note') or '').replace('|', '/')} | {CONTROL.get(x['cookbook'], '')} | "
                         f"cookbook/{x['cookbook']}.md |")
            else:
                t = x.get("triage") or {}
                ev = ", ".join(t.get("evidence") or []) if isinstance(t.get("evidence"), list) else (t.get("evidence") or "")
                L.append(f"| {x['rule']} ({x['severity']}, {x.get('cwe') or ''}) | `{x['file']}:{x['line']}` | "
                         f"{t.get('verdict', 'untriaged')} · {t.get('exposure', 'assumed ' + assumed_exposure(x))} | "
                         f"{ev.replace('|', '/')} | {CONTROL.get(x['cookbook'], '')} | cookbook/{x['cookbook']}.md |")
        L.append("")
    groups = root_causes([f for f in findings if priority(f)])
    if groups:
        L += ["## Shared root causes", "", "Fixing one helper or pattern clears each group.", ""]
        L += [f"- {title}: " + ", ".join(f"`{f['file']}:{f['line']}`" for f in fs[:6]) + (" …" if len(fs) > 6 else "")
              for title, fs in groups]
        L.append("")
    rest = [(p, f) for p, f in pri_rows if p in ("P2", "P3") and "route" not in f]
    L += [f"## P2 and P3 ({len(rest)})", ""]
    by_rule = defaultdict(int)
    for _, f in rest:
        by_rule[f["rule"]] += 1
    L += [", ".join(f"{r} ×{n}" for r, n in sorted(by_rule.items(), key=lambda x: -x[1])) or "None.", ""]
    closed = [f for f in findings if f.get("triage") and f["triage"]["verdict"] in ("false_positive", "mitigated")]
    if closed:
        L += [f"## Ruled out with evidence ({len(closed)})", "", "| Finding | Where | Verdict | Evidence | Note |",
              "| --- | --- | --- | --- | --- |"]
        for f in closed:
            t = f["triage"]
            ev = ", ".join(t["evidence"]) if isinstance(t["evidence"], list) else str(t["evidence"])
            L.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {t['verdict']} | {ev} | "
                     f"{(t.get('note') or '').replace('|', '/')} |")
        L.append("")
    held = [f for f in findings if f.get("suppressed")]
    if held:
        L += [f"## Suppressed ({len(held)})", "", "Active entries in the suppression file, each with a named owner and an "
              "expiry. They don't count toward the status or `--fail-on`; when one expires, the finding is open again.",
              "", "| Finding | Where | Status | Owner | Expires |", "| --- | --- | --- | --- | --- |"]
        for f in held:
            u = f["suppressed"]
            L.append(f"| {f['rule']} ({f['severity']}) | `{f['file']}:{f['line']}` | {u.get('status')} | "
                     f"{str(u.get('owner') or '').replace('|', '/')} | {u.get('expires')} |")
        L.append("")
    if surface:
        g = surface.get("gaps") or []
        L += [f"## Attack surface gaps ({len(g)})", ""]
        L += [f"- **{x['severity']}** {x['gap']}: {x['detail']}" for x in g] or ["None found."]
        rec = surface.get("recon") or []
        if rec:
            L += ["", "Recon surface an attacker checks first: " + "; ".join(f"{r['kind']} `{r['where']}`" for r in rec[:12])]
        L.append("")
    if unknown_routes:
        L += [f"## Manual review queue ({len(unknown_routes)} routes)", "",
              "Rows the review couldn't settle from the code. Each needs a person, or the two-user test from "
              "cookbook/regression-tests.md.", ""]
        L += [f"- `{r.get('method')} {r.get('path')}` at `{r.get('where')}`: {r.get('note') or 'unknown'}"
              for r in unknown_routes[:50]]
        L.append("")
    if triage_rejected or authz_rejected:
        L += ["## Triage records rejected", "", "These claims had no usable evidence, so the findings keep their "
              "untriaged priority.", ""]
        L += [f"- {x}" for x in triage_rejected + authz_rejected]
        L.append("")
    fws = ", ".join((surface or {}).get("stack", {}).get("frameworks", [])) or "the repo's stack"
    L += ["## Regression tests", "", f"Add the two-user ownership test and the mass-assignment test for {fws} "
          "(cookbook/regression-tests.md), one per P0/P1 route, so the fix stays fixed.", ""]
    return "\n".join(L)


def fleet(d: Path) -> tuple[str, list[dict]]:
    """One ranked board for many repos: reads <name>.scan.jsonl in d, with <name>.surface.json,
    <name>.triage.jsonl and <name>.authz.jsonl beside it when present (the fleet loop in SKILL.md writes these).
    Evidence is checked for shape only, since the repos aren't given; the per-repo reports check it fully."""
    rows = []
    for sp in sorted(d.glob("*.scan.jsonl")):
        n = sp.name[:-len(".scan.jsonl")]
        side = {k: d / f"{n}.{k}" for k in ("surface.json", "triage.jsonl", "authz.jsonl")}
        fs = wah_ci.load_jsonl(sp)
        inj = []
        if side["triage.jsonl"].exists():
            recs = wah_ci.load_jsonl(side["triage.jsonl"])
            apply_triage(fs, recs, None)
            inj = injection_items(recs, None)[0]
        authz = authz_items(wah_ci.load_jsonl(side["authz.jsonl"]), None)[0] if side["authz.jsonl"].exists() else []
        surf = json.loads(side["surface.json"].read_text()) if side["surface.json"].exists() else {}
        pri = [(priority(f), f) for f in fs if not f.get("suppressed")] + [(a["priority"], a) for a in authz + inj]
        c = {p: sum(1 for q, _ in pri if q == p) for p in ("P0", "P1", "P2", "P3")}
        p0 = defaultdict(int)
        for q, f in pri:
            if q == "P0":
                p0[f["rule"]] += 1
        gaps = surf.get("gaps") or []
        rows.append({"repo": n, "status": "RED" if c["P0"] else ("AMBER" if c["P1"] else "GREEN"), **c,
                     "kev": sum(1 for f in fs if f.get("kev")),
                     "triaged": sum(1 for f in fs if f.get("triage")), "findings": len(fs),
                     "recon": len(surf.get("recon") or []),
                     "no_rate_limit": sum(1 for g in gaps if g["gap"] == "no-rate-limit"),
                     "top": ", ".join(f"{r} ×{k}" for r, k in sorted(p0.items(), key=lambda x: -x[1])[:3]),
                     "surface": bool(surf)})
    order = {"RED": 0, "AMBER": 1, "GREEN": 2}
    rows.sort(key=lambda r: (order[r["status"]], -r["kev"], -r["P0"], -r["recon"], -r["no_rate_limit"], -r["P1"],
                             r["repo"]))
    L = ["# Fleet board", "", f"{len(rows)} repos from `{d}`. Sorted by status, then exploited-in-the-wild "
         "dependencies (CISA KEV), P0 count, exposed recon surface and services with no rate limit. Untriaged "
         "findings rank as if reachable before login, so start at the top and work down.", "",
         f"**{sum(r['status'] == 'RED' for r in rows)} RED, {sum(r['status'] == 'AMBER' for r in rows)} AMBER, "
         f"{sum(r['status'] == 'GREEN' for r in rows)} GREEN.**", "",
         "| # | Repo | Status | P0 | P1 | KEV deps | Recon surface | Services without rate limit | Triaged | Top P0 |",
         "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    mark = {"RED": "🔴 RED", "AMBER": "🟠 AMBER", "GREEN": "🟢 GREEN"}
    for i, r in enumerate(rows, 1):
        L.append(f"| {i} | {r['repo']} | {mark[r['status']]} | {r['P0']} | {r['P1']} | {r['kev']} | "
                 f"{r['recon'] if r['surface'] else 'no surface file'} | "
                 f"{r['no_rate_limit'] if r['surface'] else ''} | {r['triaged']}/{r['findings']} | {r['top']} |")
    return "\n".join(L) + "\n", rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scan")
    ap.add_argument("--format", choices=["md", "json", "csv"], default="md",
                    help="fleet board format (json and csv for dashboards, alerts and tickets)")
    ap.add_argument("--fleet", metavar="DIR", help="rank many repos: reads DIR/<name>.scan.jsonl and its "
                                                  "surface/triage/authz files")
    ap.add_argument("--triage")
    ap.add_argument("--authz")
    ap.add_argument("--surface")
    ap.add_argument("--repo")
    ap.add_argument("--out")
    ap.add_argument("--sarif")
    ap.add_argument("--plan", help="write the remediation plan (remediation-plan/v1 JSON) here")
    ap.add_argument("--fail-on", choices=["P0", "P1"], help="exit 2 if any P0 (or P0/P1) remains")
    ap.add_argument("--note", help="a line for the top of the report, e.g. what the review budget left out")
    a = ap.parse_args(argv)
    if a.fleet:
        text, rows = fleet(Path(a.fleet))
        if a.format == "json":
            text = json.dumps({"generated_by": f"web-app-hardening {S.VERSION}", "source": str(a.fleet),
                               "repos": [{"rank": i, **r} for i, r in enumerate(rows, 1)]}, indent=2) + "\n"
        elif a.format == "csv":
            import csv
            import io
            buf = io.StringIO()
            cols = ["rank", "repo", "status", "P0", "P1", "P2", "P3", "kev", "recon", "no_rate_limit", "triaged",
                    "findings", "top", "surface"]
            w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
            w.writeheader()
            for i, r in enumerate(rows, 1):
                # a repo name or rule id starting with = + - @ would run as a formula in a spreadsheet
                w.writerow({k: (f"'{v}" if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v)
                            for k, v in {"rank": i, **r}.items()})
            text = buf.getvalue()
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(text)
            print(f"wrote {a.out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        if a.fail_on:
            levels = ("P0",) if a.fail_on == "P0" else ("P0", "P1")
            if any(r[p] for r in rows for p in levels):
                return 2
        return 0
    if not a.scan:
        ap.error("give --scan FILE, or --fleet DIR")
    repo = Path(a.repo).resolve() if a.repo else None
    findings = wah_ci.load_jsonl(a.scan)
    trej = apply_triage(findings, wah_ci.load_jsonl(a.triage), repo) if a.triage else []
    injections, irej = injection_items(wah_ci.load_jsonl(a.triage), repo) if a.triage else ([], [])
    trej += irej
    authz, arej, unknown = authz_items(wah_ci.load_jsonl(a.authz), repo) if a.authz else ([], [], [])
    surface = json.loads(Path(a.surface).read_text()) if a.surface else None
    text = build(findings, trej, authz, arej, unknown, surface, a.note, injections)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for f in findings:  # the computed values, for SARIF and pipelines
        t = f.get("triage") or {}
        f["priority"] = priority(f)
        f["exposure"] = t.get("exposure") or assumed_exposure(f)
        f["verdict"] = t.get("verdict") or "untriaged"
    if a.plan:
        doc = remediation_plan(findings, injections, authz, repo)
        Path(a.plan).parent.mkdir(parents=True, exist_ok=True)
        Path(a.plan).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {a.plan}: {doc['counts']['items']} item(s), {doc['counts']['auto_safe']} auto-safe"
              + (" — auto-remediation BLOCKED: text aimed at an AI is in the repo" if doc["auto_remediate_blocked"]
                 else ""), file=sys.stderr)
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
        meta = list(S.ALL_RULE_META)
        for v, (cwe, owasp, api, msg) in AUTHZ_META.items():
            meta.append({"id": f"authz:{v}", "cwe": cwe, "owasp": owasp, "owasp_api": api, "message": msg,
                         "severity": AUTHZ_VERDICTS[v], "cookbook": AUTHZ_COOKBOOK[v]})
        keep += [authz_to_finding(x) for x in authz]
        meta.append(INJECTION_RULE)
        keep += [{"rule": x["rule"], "severity": "high", "file": x["file"], "line": x["line"], "tag": "[agent]",
                  "message": f"{INJECTION_RULE['message']}: \"{x['excerpt']}\"",
                  "fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"]), "exposure_hint": "",
                  "priority": x["priority"], "exposure": "pre_auth_external", "verdict": "confirmed",
                  "autonomy": "human", "draft": "none", "change_class": "local"}
                 for x in injections]
        Path(a.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(a.sarif).write_text(wah_ci.to_sarif(keep, meta, S.VERSION))
        print(f"wrote {a.sarif}", file=sys.stderr)
    for r in trej + arej:
        print(f"warn: rejected: {r}", file=sys.stderr)
    if a.fail_on:
        levels = ("P0",) if a.fail_on == "P0" else ("P0", "P1")
        n = sum(1 for f in findings if priority(f) in levels) + sum(1 for x in authz + injections
                                                                    if x["priority"] in levels)
        if n:
            print(f"FAIL: {n} item(s) at {'/'.join(levels)}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
