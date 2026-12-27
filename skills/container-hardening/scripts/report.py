#!/usr/bin/env python3
"""container-hardening report: merge the scan, the surface map and the agent's triage into one prioritized
report, a SARIF file and a fleet board. Read-only; writes only the files you name. Standard library only.

Inputs
  --scan      scan.py JSONL (with --tools / --image findings if they ran)
  --surface   surface.py --format json (exposure, posture, blast radius, escape chains)
  --triage    the agent's verdicts, one JSON line per finding (cookbook/triage.md)
  --web-scan  optional web-app-hardening scan JSONL for the same repo: its RCE/SSRF/injection findings are
              linked to the workload whose build context holds the file, so a web P0 shows what it reaches next
  --repo      the repo, so every file:line in the evidence is checked to exist inside it

The priority is computed from severity and exposure (cookbook/triage.md), never taken from the agent. A verdict
or exposure that would lower it needs file:line evidence that exists in the repo; otherwise the record is
rejected and listed, and the finding keeps its untriaged (worst-case) priority. Escape chains from the surface
map are critical: an internet-exposed workload that can reach the host or the cluster is a P0, and a chain
breaks only when a step in it is closed with evidence.

Usage
  report.py --scan S.jsonl [--surface surface.json] [--triage T.jsonl] [--web-scan W.jsonl] --repo DIR
            [--out report.md] [--sarif report.sarif] [--plan remediation-plan.json] [--fail-on P0|P1]

--plan writes the machine-readable work order for a person or an auto-remediation tool (remediation-plan/v1, the
contract shared by the security skills): every open item with its computed priority and exposure, verdict,
autonomy (agent / human), who can draft the fix (deterministic / agent / none), change class, the skill's exact
edit where it has one, the locations that change together, and each escape or pivot chain with the step that
breaks it first. If the triage recorded text in the repo aimed at an AI (a prompt-injection record),
auto_remediate_blocked is true and no LLM-drafted change may be made; deterministic fixes still may. No repo prose
is copied into the plan.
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
import ch_ci  # noqa: E402
import scan as S  # noqa: E402

VERDICTS = ("confirmed", "likely", "false_positive", "mitigated")
EXPOSURES = ("internet_exposed", "internal_cluster", "dev_only", "build_only")
PRIORITY = {"critical": ("P0", "P1", "P2", "P3"), "high": ("P1", "P2", "P3", "P3"),
            "medium": ("P2", "P3", "P3", "P3"), "low": ("P3", "P3", "P3", "P3")}
INJECTION_RULE = {"id": "prompt-injection-in-repo", "cwe": "CWE-1427", "severity": "high", "cookbook": "triage",
                  "cis": [], "nsa": None,
                  "message": "text in the repo addressed to an AI reviewer or agent (telling it to skip a finding, "
                             "approve, or run something); someone is targeting automated review"}
CHAIN_RULE = {"id": "escape-chain", "cwe": "CWE-668", "severity": "critical", "cookbook": "under-attack", "cis": [],
              "nsa": None, "message": "an exposed workload can reach the host or take the cluster: the steps are "
                                      "each a finding, and together they are the attacker's path"}
WEB_RULE = {"id": "web-to-container", "cwe": "CWE-668", "severity": "critical", "cookbook": "under-attack", "cis": [],
            "nsa": None, "message": "a web-app-hardening RCE/SSRF finding runs inside a workload whose blast radius is "
                                    "the host or the cluster"}
WEB_ENTRY = {"command-injection", "code-eval", "ssti", "insecure-deserialization", "ssrf-fetch", "path-traversal-write",
             "zip-slip", "upload-no-validation", "lfi-include", "xxe", "prototype-pollution", "sqli-string-built"}
CONTROL = {  # one containment line per cookbook for P0/P1 rows (cookbook/under-attack.md has the commands)
    "privileges": "remove privileged / host namespaces / added caps on the running workload now (kubectl patch or "
                  "redeploy); cordon the node if it already ran untrusted code",
    "host-mounts": "remove the hostPath / socket mount and redeploy; treat the node as compromised if the "
                   "container was reachable",
    "non-root": "set runAsNonRoot / user: 10001 on the running workload; restart it",
    "secrets": "rotate the secret now and check the provider's audit log since the commit",
    "build-context": "rebuild without the leaked files and rotate anything that was in the context; delete old "
                     "image tags from the registry",
    "rbac": "delete or narrow the binding now (kubectl delete rolebinding/clusterrolebinding); revoke the "
            "account's tokens by deleting and recreating the service account",
    "kubernetes": "automountServiceAccountToken: false on the pod; delete the service account's token secrets",
    "network-policy": "apply a default-deny egress policy with an allow list; block 169.254.169.254 at the node "
                      "(IMDSv2, hop limit 1)",
    "network-exposure": "bind the port to 127.0.0.1 or close it in the security group now",
    "image-pinning": "pin the image digest in the running deployment",
    "supply-chain": "rebuild from a verified installer; compare the running image digest with a clean build",
    "cloud-identity": "detach or narrow the role's policy, or break the trust (remove the ServiceAccount "
                      "annotation or pod identity association); check CloudTrail / Cloud Audit Logs for the role",
    "under-attack": "contain the chain's first step (cookbook/under-attack.md); then fix every step",
    "filesystem": "readOnlyRootFilesystem / read_only on the running workload",
    "resources": "set memory and PID limits on the running workload",
    "images": "rebuild on a patched base; until then block the vulnerable component's exposed path",
}


def _evidence_ok(evidence, repo: Path | None) -> tuple[bool, str]:
    refs = ch_ci.evidence_refs(evidence)
    if not refs:
        return False, "no file:line in evidence"
    problem = ch_ci.check_refs(refs, repo)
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
        excerpt = re.sub(r"[\r\n|`]+", " ", str(t.get("excerpt") or ""))[:160]
        f, ln = ch_ci.evidence_refs(t.get("where"))[0]
        items.append({"rule": INJECTION_RULE["id"], "severity": "high", "where": t["where"], "file": f, "line": ln,
                      "excerpt": excerpt, "note": t.get("note"), "priority": "P1", "cookbook": "triage"})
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
        v, e = t.get("verdict"), t.get("exposure") or "internet_exposed"
        if v not in VERDICTS or e not in EXPOSURES:
            rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): verdict must be one of {VERDICTS}, "
                            f"exposure one of {EXPOSURES}")
            continue
        if v in ("false_positive", "mitigated") or e != "internet_exposed":
            ok, why = _evidence_ok(t.get("evidence"), repo)
            if not ok:
                rejected.append(f"{fp} ({f['rule']} {f['file']}:{f['line']}): {v}/{e} needs evidence ({why}); "
                                "kept at the untriaged priority")
                continue
        f["triage"] = {"verdict": v, "exposure": e, "evidence": t.get("evidence"), "note": t.get("note")}
    return rejected


def assumed_exposure(f: dict) -> str:
    """Untriaged: worst case, except dev overlays and build-only stages (the scanner's path hint), which count as
    internal: one step less than evidence-backed dev_only or build_only, so a hint never buries a finding. Image
    CVEs not on CISA's KEV list count as internal too: most are in packages the app never calls."""
    if f.get("exposure_hint") in ("dev_only", "build_only"):
        return "internal_cluster"
    if f.get("rule") == "image-vulnerability" and not f.get("kev"):
        return "internal_cluster"
    return "internet_exposed"


def closed(f: dict) -> bool:
    t = f.get("triage") or {}
    return bool(f.get("suppressed")) or t.get("verdict") in ("false_positive", "mitigated")


def priority(f: dict) -> str | None:
    if closed(f):
        return None
    t = f.get("triage")
    exposure = t["exposure"] if t else assumed_exposure(f)
    return PRIORITY[f["severity"]][EXPOSURES.index(exposure)]


def chain_items(surface: dict | None, findings: list[dict], records: list[dict], repo) -> tuple[list, list, list]:
    """(open chains, broken chains, rejected) from the surface map's chains and the agent's chain records."""
    by_fp = {f["fingerprint"]: f for f in findings}
    items, broken, rejected = [], [], []
    def step_closed(st):
        fps = [x for x in (st.get("fingerprints") or [st.get("fingerprint")]) if x]
        return bool(fps) and all(x in by_fp and closed(by_fp[x]) for x in fps)

    for c in (surface or {}).get("chains", []):
        # 'all': a serial chain (mounted token AND strong RBAC) breaks when any step is closed;
        # 'any': parallel escape primitives (privileged OR a socket OR a host mount) all have to be closed
        done = [s for s in c["steps"] if step_closed(s)]
        serial = c.get("requires") == "all"
        if (serial and done) or (not serial and c["steps"] and len(done) == len(c["steps"])):
            rules = sorted({by_fp[x]["rule"] for st in done for x in (st.get("fingerprints") or [st.get("fingerprint")])
                            if x in by_fp})
            broken.append({**c, "closed": done, "closed_rules": rules})
            continue
        exposure = c["exposure"] if c["exposure"] in EXPOSURES else "internet_exposed"
        sev = c.get("severity") or "critical"
        items.append({"rule": CHAIN_RULE["id"], "severity": sev, "workload": c["workload"],
                      "exposure": exposure, "entry": c["entry"], "radius": c["blast_radius"], "steps": c["steps"],
                      "where": c["where"], "priority": PRIORITY[sev][EXPOSURES.index(exposure)],
                      "cookbook": "under-attack", "source": "surface", "requires": c.get("requires")})
    for t in records:
        if t.get("kind") != "chain":
            continue
        ok, why = _evidence_ok(t.get("evidence"), repo)
        e = t.get("exposure") or "internet_exposed"
        if not ok or e not in EXPOSURES:
            rejected.append(f"chain record for {t.get('workload')}: {why or 'bad exposure'}")
            continue
        items.append({"rule": CHAIN_RULE["id"], "severity": "critical", "workload": t.get("workload"),
                      "exposure": e, "entry": t.get("entry") or "", "radius": t.get("blast_radius") or "?",
                      "steps": [{"what": x, "where": ""} for x in t.get("steps") or []],
                      "where": ch_ci.evidence_refs(t.get("evidence"))[0][0] + ":" +
                      str(ch_ci.evidence_refs(t.get("evidence"))[0][1]),
                      "priority": PRIORITY["critical"][EXPOSURES.index(e)], "cookbook": "under-attack",
                      "source": "agent", "note": t.get("note")})
    return items, broken, rejected


def web_links(surface: dict | None, web: list[dict]) -> list[dict]:
    """web-app-hardening findings in a workload's build context, joined with that workload's posture."""
    if not surface or not web:
        return []
    rows = [r for r in surface.get("workloads", []) if r.get("context")]
    out = []

    def depth(ctx):
        return 0 if ctx in (".", "") else ctx.count("/") + 1

    for w in web:
        if w.get("rule") not in WEB_ENTRY or w.get("suppressed"):
            continue
        f = str(w.get("file", ""))
        hits = [r for r in rows if (c := r["context"].rstrip("/")) in (".", "") or f == c or f.startswith(c + "/")]
        # the deepest build context wins: in a monorepo, services/api/x.js belongs to the services/api service,
        # not to a root service built from '.'
        best = max((depth(r["context"].rstrip("/")) for r in hits), default=0)
        for r in hits:
            if depth(r["context"].rstrip("/")) == best:
                out.append({"web_rule": w["rule"], "web_where": f"{f}:{w.get('line')}", "web_severity": w["severity"],
                            "workload": r["workload"], "radius": r["blast_radius"], "exposure": r["exposure"],
                            "posture": {k: r.get(k) for k in ("non_root", "read_only", "sa_token_mounted", "rbac",
                                                              "cloud_identity", "cloud_admin",
                                                              "egress", "privileged", "host_mounts")},
                            "linked_by": r.get("context_linked_by") or "build context"})
    return out


def root_causes(findings):
    """One fix that clears many findings: a missing baseline across many services or containers (an
    x-hardening anchor, a shared securityContext), or the same rule many times in one file."""
    groups = defaultdict(list)
    for f in findings:
        if f["rule"] in ("cap-drop-missing", "no-new-privileges-missing", "writable-rootfs", "seccomp-missing",
                         "allow-privilege-escalation", "run-as-non-root-missing", "resource-limits-missing",
                         "sa-token-automount"):
            groups[(f["rule"], f["file"].rsplit("/", 1)[0] if f.get("kind") == "k8s" else f["file"])].append(f)
    out = [(f"{r} on {len(v)} {'containers' if v[0].get('kind') == 'k8s' else 'services'} in `{w}`", v)
           for (r, w), v in groups.items() if len(v) >= 3]
    return sorted(out, key=lambda x: -len(x[1]))[:12]


PLAN_SCHEMA = "security-skills/remediation-plan/v1"
# What closes the gate. container-hardening has no scanner rule for planted instructions or hidden Unicode (the
# agent records them while triaging, cookbook/triage.md section 3); a prompt-injection-in-repo record or finding
# closes it.
GATE_RULES = {INJECTION_RULE["id"]}
AUTONOMY_RANK = {("agent", "deterministic"): 0, ("human", "deterministic"): 1, ("human", "agent"): 2,
                 ("human", "none"): 3}
HUMAN_REASON = "a person reviews the change: it can alter what the workload is able to do, or behavior it depends on"


def _step_fps(step) -> list:
    return [x for x in (step.get("fingerprints") or [step.get("fingerprint")]) if x]


def remediation_plan(findings, chains, injections, repo) -> dict:
    """The remediation-plan/v1 document (SKILL.md Output contract)."""
    import datetime as dt
    open_ = [f for f in findings if priority(f) is not None]
    gate = sorted({f"{f['file']}:{f['line']}" for f in open_ if f["rule"] in GATE_RULES} |
                  {x["where"] for x in injections})
    items = []
    for f in open_:
        t = f.get("triage") or {}
        it = {k: f.get(k) for k in ("fingerprint", "rule", "severity", "file", "line", "workload", "tool", "cookbook",
                                    "autonomy", "autonomy_reason", "draft", "change_class", "fix", "related",
                                    "review_risk")}
        it.update(priority=priority(f), exposure=t.get("exposure") or assumed_exposure(f),
                  verdict=t.get("verdict") or "untriaged", evidence=t.get("evidence"), chain_ids=[])
        if f.get("tag") != "[ch]":  # a companion scanner's finding: the skill's own wording, not the tool's
            it.pop("fix", None)
            it.update(autonomy="human", draft=it.get("draft") or "agent",
                      autonomy_reason=it.get("autonomy_reason") or HUMAN_REASON)
        it["autonomy"] = it["autonomy"] or "human"
        it["draft"] = it["draft"] or "agent"
        it["change_class"] = it["change_class"] or "local"
        it["autonomy_reason"] = it["autonomy_reason"] or HUMAN_REASON
        if it["autonomy"] == "agent" and not it.get("fix"):
            it.update(autonomy="human", draft="agent", autonomy_reason=HUMAN_REASON)
        it["draft_allowed"] = it["draft"] == "deterministic" or (it["draft"] == "agent" and not gate)
        items.append({k: v for k, v in it.items() if v is not None})
    for x in injections:
        items.append({"fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"]), "rule": x["rule"],
                      "severity": "high", "priority": "P1", "file": x["file"], "line": x["line"],
                      "exposure": "internet_exposed", "verdict": "confirmed", "autonomy": "human", "draft": "none",
                      "change_class": "local", "cookbook": "triage", "chain_ids": [], "draft_allowed": False,
                      "autonomy_reason": "text aimed at an AI was found in the repo: investigate who added it"})
    by_fp = {i["fingerprint"]: i for i in items}
    out_chains = []
    for c in chains:
        fl = (c["where"].rsplit(":", 1) + ["1"])[0]
        cid = S.fingerprint(c["rule"], fl, c["workload"] + c.get("entry", ""))
        steps = []
        for st in c.get("steps") or []:
            steps += [fp for fp in _step_fps(st) if fp in by_fp and fp not in steps]
        for fp in steps:
            by_fp[fp]["chain_ids"].append(cid)
        serial = c.get("requires") == "all"
        first, why = None, None
        if steps:
            first = min(steps, key=lambda fp: (AUTONOMY_RANK.get((by_fp[fp]["autonomy"], by_fp[fp]["draft"]), 4),
                                               0 if by_fp[fp]["change_class"] == "local" else 1))
            i = by_fp[first]
            why = {0: "an auto-safe fix", 1: "the skill computes the exact edit", 2: "a local change an agent can "
                   "draft for review"}.get(AUTONOMY_RANK.get((i["autonomy"], i["draft"]), 4), "the first step")
            why = f"{why} ({i['rule']}); " + ("closing this one step breaks the chain" if serial else
                                              "each step reaches the " + str(c.get("radius")) + " on its own, so "
                                              "the chain stays open until every step is closed")
        out_chains.append({"chain_id": cid, "workload": c["workload"], "agent": c["workload"],
                           "blast_radius": c.get("radius"), "priority": c["priority"], "exposure": c["exposure"],
                           "requires": c.get("requires"),
                           "source": c.get("source"), "steps": steps, "break_first": first,
                           "break_first_why": why})
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(key=lambda i: (order.get(i["priority"], 9), i["file"], i["line"]))
    return {"schema": PLAN_SCHEMA, "skill": "container-hardening", "version": S.VERSION,
            "repo": str(repo) if repo else None,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "auto_remediate_blocked": bool(gate),
            "blocked_reason": (f"text aimed at an AI is in the repo ({', '.join(gate[:5])}"
                               f"{' …' if len(gate) > 5 else ''}); an LLM agent working here is its target. Only "
                               "deterministic fixes may run; route the rest to a person") if gate else None,
            "untrusted_fields": ["items[].fix.new (derived from the repo line it replaces)",
                                 "items[].workload and chains[].workload (names from the repo's manifests)"],
            "counts": {"items": len(items), "auto_safe": sum(1 for i in items if i["autonomy"] == "agent"),
                       "deterministic": sum(1 for i in items if i.get("fix")),
                       "chains": len(out_chains)},
            "items": items, "chains": out_chains}


def _cell(x) -> str:
    return str(x or "").replace("|", "/").replace("\n", " ")


def build(findings, rejected, surface, chains, broken, injections, links, note=None) -> str:
    rows = [(x["priority"], x) for x in chains + injections]
    rows += [(p, f) for f in findings if (p := priority(f))]
    c = {p: sum(1 for q, _ in rows if q == p) for p in ("P0", "P1", "P2", "P3")}
    status = "🔴 RED" if c["P0"] else ("🟠 AMBER" if c["P1"] else "🟢 GREEN")
    open_ = [f for f in findings if not closed(f)]
    untriaged = [f for f in open_ if not f.get("triage")]
    L = ["# Container hardening report", "",
         f"**Status: {status}.** {c['P0']} P0, {c['P1']} P1, {c['P2']} P2, {c['P3']} P3. "
         f"{len(open_) - len(untriaged)} of {len(open_)} open findings triaged; {len(chains)} escape or pivot "
         "chain(s). Untriaged findings are ranked as if internet-exposed, except dev overlays and build-only "
         "stages, which count as internal.", ""]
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
            if x["rule"] in (CHAIN_RULE["id"], WEB_RULE["id"]):
                steps = " → ".join(f"{s['what']}" + (f" `{s['where']}`" if s.get("where") else "") for s in x["steps"])
                L.append(f"| **escape chain** to the {x['radius']} from `{x['workload']}` | `{x['where']}` | "
                         f"{x['source']} · {x['exposure']} | {_cell(x['entry'])}: {_cell(steps)} | "
                         f"{CONTROL['under-attack']} | cookbook/under-attack.md |")
            elif x["rule"] == INJECTION_RULE["id"]:
                L.append(f"| prompt injection aimed at AI review | `{x['where']}` | reported, not obeyed | "
                         f"\"{_cell(x['excerpt'])}\" | check who added it (git log -L) | remove it; review the same "
                         "author's other changes |")
            else:
                t = x.get("triage") or {}
                ev = t.get("evidence")
                ev = ", ".join(ev) if isinstance(ev, list) else (ev or "")
                cis = ", ".join(x.get("cis") or [])
                L.append(f"| {x['rule']} ({x['severity']}, {x.get('cwe') or ''}{', ' + cis if cis else ''}): "
                         f"{_cell(x.get('subject'))} | `{x['file']}:{x['line']}` | "
                         f"{t.get('verdict', 'untriaged')} · {t.get('exposure', 'assumed ' + assumed_exposure(x))} | "
                         f"{_cell(ev)} | {CONTROL.get(x.get('cookbook'), '')} | cookbook/{x.get('cookbook')}.md |")
        L.append("")
    if links:
        L += [f"## Web findings and what they reach ({len(links)})", "",
              "web-app-hardening findings that run inside a workload, with that workload's posture. A web RCE or SSRF "
              "in a workload with a host, cluster or cloud blast radius is one chain: fix or contain both.", "",
              "| Web finding | Workload | Blast radius | Non-root | RO rootfs | SA token | RBAC | Cloud identity | "
              "Egress | Linked by |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for k in links:
            p = k["posture"]
            L.append(f"| {k['web_rule']} ({k['web_severity']}) `{k['web_where']}` | {k['workload']} | "
                     f"**{k['radius']}** | {p['non_root']} | {'yes' if p['read_only'] else 'no'} | "
                     f"{p['sa_token_mounted']} | {_cell(p['rbac']) or '—'} | {_cell(p.get('cloud_identity')) or '—'} | "
                     f"{p['egress']} | {k['linked_by']} |")
        L.append("")
    if surface and surface.get("workloads"):
        import surface as SF
        ws = sorted(surface["workloads"], key=lambda r: (-SF.RADIUS_ORDER.index(r["blast_radius"]),
                                                         -SF.EXPOSURE_ORDER.index(r["exposure"]), r["workload"]))
        L += ["## Blast radius by workload", "", "What an attacker with code execution in each workload gets next.", "",
              "| Workload | Exposure | Blast radius | Non-root | RO rootfs | SA token | RBAC | Cloud identity | Egress |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for r in ws[:40]:
            L.append(f"| {r['workload']} | {r['exposure']} | **{r['blast_radius']}** | {r['non_root']} | "
                     f"{'yes' if r['read_only'] else 'no'} | {r['sa_token_mounted']} | {_cell(r.get('rbac')) or '—'} | "
                     f"{_cell(r.get('cloud_identity')) or '—'} | {r['egress']} |")
        if len(ws) > 40:
            L.append(f"| … {len(ws) - 40} more in the surface file | | | | | | | | |")
        L.append("")
    groups = root_causes(open_)
    if groups:
        L += ["## Shared root causes", "", "One shared baseline clears each group: an `x-hardening` anchor merged into "
              "every Compose service, or one securityContext block reused by every container "
              "(cookbook/privileges.md, cookbook/kubernetes.md).", ""]
        L += [f"- {t}: " + ", ".join(f"`{f['file']}:{f['line']}`" for f in fs[:5]) + (" …" if len(fs) > 5 else "")
              for t, fs in groups] + [""]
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
            what = ", ".join(b.get("closed_rules") or sorted({str(x.get("rule")) for x in b["closed"]})) + " closed"
            L.append(f"| escape chain from {b['workload']} | `{b['where']}` | broken | {what} | |")
        L.append("")
    held = [f for f in findings if f.get("suppressed")]
    if held:
        L += [f"## Suppressed ({len(held)})", "", "Owned, expiring entries in the suppression file. They don't count "
              "toward the status or --fail-on; when one expires, the finding is open again.", "",
              "| Finding | Where | Status | Owner | Expires |", "| --- | --- | --- | --- | --- |"]
        L += [f"| {f['rule']} ({f['severity']}) | `{f['file']}:{f['line']}` | {f['suppressed'].get('status')} | "
              f"{_cell(f['suppressed'].get('owner'))} | {f['suppressed'].get('expires')} |" for f in held] + [""]
    if surface:
        g = surface.get("gaps") or []
        inv = surface.get("inventory") or {}
        L += [f"## Surface gaps ({len(g)})", ""] + ([f"- **{x['severity']}** {x['gap']}: {x['detail']}" for x in g]
                                                    or ["None found."])
        if inv.get("helm_skipped"):
            L += [f"- {len(inv['helm_skipped'])} Helm template(s) weren't rendered or checked; render them with "
                  "`helm template` and scan the output."]
        if inv.get("dev_overlays"):
            L += [f"- Dev overlays (ranked as dev_only): {', '.join(inv['dev_overlays'][:8])}"]
        L.append("")
    if rejected:
        L += ["## Triage records rejected", "", "No usable evidence, so these keep their untriaged priority.", ""]
        L += [f"- {x}" for x in rejected] + [""]
    return "\n".join(L)


# ------------------------------------------------------------ fleet


def fleet(d: Path) -> tuple[str, list[dict]]:
    """One ranked board for many repos: DIR/<name>.scan.jsonl, with <name>.surface.json and <name>.triage.jsonl
    beside it when present. Evidence is checked for shape only here; the per-repo reports check it fully."""
    rows = []
    for sp in sorted(d.glob("*.scan.jsonl")):
        n = sp.name[:-len(".scan.jsonl")]
        fs = ch_ci.load_jsonl(sp)
        surf_p, tri_p = d / f"{n}.surface.json", d / f"{n}.triage.jsonl"
        surf = json.loads(surf_p.read_text()) if surf_p.exists() else None
        recs = ch_ci.load_jsonl(tri_p) if tri_p.exists() else []
        apply_triage(fs, recs, None)
        inj = injection_items(recs, None)[0]
        chains = chain_items(surf, fs, recs, None)[0]
        pri = [(priority(f), f) for f in fs] + [(x["priority"], x) for x in chains + inj]
        c = {p: sum(1 for q, _ in pri if q == p) for p in ("P0", "P1", "P2", "P3")}
        p0 = defaultdict(int)
        for q, f in pri:
            if q == "P0":
                p0[f["rule"]] += 1
        ws = (surf or {}).get("workloads") or []
        rows.append({"repo": n, "status": "RED" if c["P0"] else ("AMBER" if c["P1"] else "GREEN"), **c,
                     "chains": len(chains),
                     "host_escape": sum(1 for w in ws if w["blast_radius"] == "host"),
                     "cluster_takeover": sum(1 for w in ws if w["blast_radius"] == "cluster"),
                     "cloud_pivot": sum(1 for w in ws if w.get("cloud_identity")),
                     "internet_exposed": sum(1 for w in ws if w["exposure"] == "internet_exposed"),
                     "image_kev": sum(1 for f in fs if f.get("kev")),
                     "secrets": sum(1 for f in fs if (f["rule"].startswith("secret") or f["rule"] == "env-file-committed")
                                   and not closed(f)),
                     "triaged": sum(1 for f in fs if f.get("triage")), "findings": len(fs),
                     "top": ", ".join(f"{r} ×{k}" for r, k in sorted(p0.items(), key=lambda x: -x[1])[:3]),
                     "surface": surf is not None})
    order = {"RED": 0, "AMBER": 1, "GREEN": 2}
    rows.sort(key=lambda r: (order[r["status"]], -r["chains"], -r["image_kev"], -r["P0"], -r["host_escape"],
                             -r["cluster_takeover"], -r["cloud_pivot"], -r["P1"], r["repo"]))
    L = ["# Container fleet board", "", f"{len(rows)} repos from `{d}`. Sorted by status, then escape chains, "
         "images with CVEs on CISA's KEV list, P0 count, workloads that reach the host or the cluster, workloads with a "
         "cloud identity, and P1 count. "
         "Untriaged findings rank as if internet-exposed: start at the top.", "",
         f"**{sum(r['status'] == 'RED' for r in rows)} RED, {sum(r['status'] == 'AMBER' for r in rows)} AMBER, "
         f"{sum(r['status'] == 'GREEN' for r in rows)} GREEN.**", "",
         "| # | Repo | Status | P0 | P1 | Chains | Host escape | Cluster takeover | Cloud identity | Internet-exposed | "
         "KEV images | Secrets | Triaged | Top P0 |",
         "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    mark = {"RED": "🔴 RED", "AMBER": "🟠 AMBER", "GREEN": "🟢 GREEN"}
    for i, r in enumerate(rows, 1):
        s = r["surface"]
        L.append(f"| {i} | {r['repo']} | {mark[r['status']]} | {r['P0']} | {r['P1']} | {r['chains']} | "
                 f"{r['host_escape'] if s else 'no surface file'} | {r['cluster_takeover'] if s else ''} | "
                 f"{r['cloud_pivot'] if s else ''} | "
                 f"{r['internet_exposed'] if s else ''} | {r['image_kev']} | {r['secrets']} | "
                 f"{r['triaged']}/{r['findings']} | {r['top']} |")
    return "\n".join(L) + "\n", rows


def fleet_csv(rows) -> str:
    import csv
    import io
    buf = io.StringIO()
    cols = ["rank", "repo", "status", "P0", "P1", "P2", "P3", "chains", "host_escape", "cluster_takeover", "cloud_pivot",
            "internet_exposed", "image_kev", "secrets", "triaged", "findings", "top", "surface"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for i, r in enumerate(rows, 1):
        # a cell starting with = + - @ (or a tab/CR) would run as a formula in a spreadsheet
        w.writerow({k: (f"'{v}" if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v) for k, v in
                    {"rank": i, **r}.items()})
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
    ap.add_argument("--web-scan", help="web-app-hardening scan JSONL for the same repo")
    ap.add_argument("--repo")
    ap.add_argument("--out")
    ap.add_argument("--sarif")
    ap.add_argument("--plan", help="write the remediation plan (remediation-plan/v1 JSON) here")
    ap.add_argument("--fleet", metavar="DIR")
    ap.add_argument("--format", choices=["md", "json", "csv"], default="md", help="fleet board format")
    ap.add_argument("--fail-on", choices=["P0", "P1"])
    ap.add_argument("--note")
    a = ap.parse_args(argv)
    levels = None if not a.fail_on else (("P0",) if a.fail_on == "P0" else ("P0", "P1"))
    if a.fleet:
        text, rows = fleet(Path(a.fleet))
        if a.format == "json":
            text = json.dumps({"generated_by": f"container-hardening {S.VERSION}", "source": str(a.fleet),
                               "repos": [{"rank": i, **r} for i, r in enumerate(rows, 1)]}, indent=2) + "\n"
        elif a.format == "csv":
            text = fleet_csv(rows)
        _emit(text, a.out)
        return 2 if levels and any(r[p] for r in rows for p in levels) else 0
    if not a.scan:
        ap.error("give --scan FILE, or --fleet DIR")
    repo = Path(a.repo).resolve() if a.repo else None
    findings = ch_ci.load_jsonl(a.scan)
    records = ch_ci.load_jsonl(a.triage) if a.triage else []
    surface = json.loads(Path(a.surface).read_text()) if a.surface else None
    rejected = apply_triage(findings, records, repo)
    injections, irej = injection_items(records, repo)
    chains, broken, crej = chain_items(surface, findings, records, repo)
    rejected += irej + crej
    links = web_links(surface, ch_ci.load_jsonl(a.web_scan) if a.web_scan else [])
    for k in links:
        if k["radius"] in ("host", "cluster", "cloud"):
            exposure = k["exposure"] if k["exposure"] in EXPOSURES else "internet_exposed"
            sev = "high" if k["radius"] == "cloud" and not k["posture"].get("cloud_admin") else "critical"
            chains.append({"rule": WEB_RULE["id"], "severity": sev, "workload": k["workload"],
                           "exposure": exposure, "entry": f"web {k['web_rule']} at {k['web_where']}",
                           "radius": k["radius"], "steps": [{"what": f"{k['web_rule']} (web-app-hardening)",
                                                             "where": k["web_where"]}],
                           "where": k["web_where"], "priority": PRIORITY[sev][EXPOSURES.index(exposure)],
                           "cookbook": "under-attack", "source": "web-app-hardening"})
    _emit(build(findings, rejected, surface, chains, broken, injections, links, a.note), a.out)
    for f in findings:  # the computed values, for SARIF and pipelines
        t = f.get("triage") or {}
        f["priority"] = priority(f)
        f["exposure"] = t.get("exposure") or assumed_exposure(f)
        f["verdict"] = t.get("verdict") or "untriaged"
    if a.plan:
        doc = remediation_plan(findings, chains, injections, repo)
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
        meta = S.all_rule_meta() + [INJECTION_RULE, CHAIN_RULE, WEB_RULE]
        for x in chains:
            fl, ln = (x["where"].rsplit(":", 1) + ["1"])[:2]
            keep.append({"rule": x["rule"], "severity": x.get("severity") or "critical", "file": fl, "line": int(ln) if ln.isdigit() else 1,
                         "tag": "[agent]" if x.get("source") == "agent" else "[surface]",
                         "message": f"{x['workload']} ({x['exposure']}) reaches the {x['radius']}: " +
                                    " → ".join(s["what"] for s in x["steps"]),
                         "fingerprint": S.fingerprint(x["rule"], fl, x["workload"] + x.get("entry", "")),
                         "exposure_hint": x["exposure"], "workload": x["workload"], "priority": x["priority"],
                         "exposure": x["exposure"], "autonomy": "human", "draft": "agent",
                         "change_class": "local"})
        keep += [{"rule": x["rule"], "severity": "high", "file": x["file"], "line": x["line"], "tag": "[agent]",
                  "message": f"{INJECTION_RULE['message']}: \"{x['excerpt']}\"",
                  "fingerprint": S.fingerprint(x["rule"], x["file"], x["excerpt"]), "priority": "P1",
                  "exposure": "internet_exposed", "verdict": "confirmed", "autonomy": "human", "draft": "none",
                  "change_class": "local"} for x in injections]
        Path(a.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(a.sarif).write_text(ch_ci.to_sarif(keep, meta, S.VERSION))
        print(f"wrote {a.sarif}", file=sys.stderr)
    for r in rejected:
        print(f"warn: rejected: {r}", file=sys.stderr)
    if levels:
        n = sum(1 for f in findings if priority(f) in levels) + sum(1 for x in chains + injections
                                                                    if x["priority"] in levels)
        if n:
            print(f"FAIL: {n} item(s) at {'/'.join(levels)}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
