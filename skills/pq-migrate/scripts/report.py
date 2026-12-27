#!/usr/bin/env python3
"""pq-migrate report: merge the scan, the surface map, the wire probes and the agent's triage into one prioritized
report, a SARIF file, a remediation plan, an incident handoff, and a fleet board. Read-only; writes only the files
you name.

Inputs
  --scan     scan.py JSONL
  --surface  surface.py JSON (default: built now from --repo)
  --probe    probe.py JSONL (wire, local and client records)
  --triage   the agent's verdicts, one JSON line per finding, plus prompt-injection records (cookbook/triage.md)
  --repo     the repo, so every file:line in the evidence is checked to exist inside it

The priority (P0-P3) is computed from the bucket, the severity and the exposure (surface.py), never taken from the
agent: key exchange on an internet hop or ciphertext stored in git is P0 at high severity, a committed key is P0,
signatures and tokens rank lower because nothing recorded today helps forge them. A triage record that would lower
it (false_positive, mitigated, or a less exposed exposure) needs file:line evidence inside the repo. A record that
says the owner is `vendor` needs a probe.jsonl record for that host showing the hybrid-only offer explicitly
refused. Anything else is rejected and listed, and the finding keeps its computed priority.

The report keeps the scorecard view from SKILL.md: 🟢 pq verified on the wire, 🔴 classical and yours, 🟡 classical
and the vendor's (with proof), ⚪ unknown. A repo finding is never 🟢: only a probe proves `pq`.

Usage
  report.py --scan S.jsonl [--surface F.json] [--probe P.jsonl] [--triage T.jsonl] --repo DIR [--out report.md]
            [--sarif F] [--plan F] [--incident-handoff F] [--cnsa] [--fail-on P0|P1]
  report.py --fleet DIR [--format md|json|csv] [--out FILE] [--fail-on P0|P1]
            (DIR holds <repo>.scan.jsonl, and optionally <repo>.surface.json, .probe.jsonl, .triage.jsonl)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_ci  # noqa: E402
import pq_rules as R  # noqa: E402
import scan as S  # noqa: E402
import surface as SF  # noqa: E402

VERDICTS = ("confirmed", "likely", "false_positive", "mitigated")
EXPOSURES = SF.EXPOSURES[:4]
PLAN_SCHEMA = "security-skills/remediation-plan/v1"
HANDOFF_SCHEMA = "security-skills/incident-handoff/v1"
PRANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
LABEL = {"pq": "🟢", "you": "🔴", "vendor": "🟡", "unknown": "⚪"}
INJECTION_RULE = {"id": "prompt-injection-in-repo", "cwe": "CWE-1427", "severity": "high", "cookbook": "triage",
                  "bucket": "symmetric", "message": "text in the repo addressed to an AI reviewer or agent (telling it to "
                                                    "skip a finding, approve, or run something)"}
WIRE_RULE = {"id": "wire-classical", "cwe": "CWE-757", "severity": "high", "cookbook": "openssl",
             "bucket": "key-exchange", "message": "a host negotiated classical key exchange on the wire"}
LOCAL_TECH = {"openssl": "openssl", "ssh client": "openssh", "node": "nodejs", "python3": "python",
              "curl": "curl-git-https"}
PIN_RULES = {"tls-groups-pinned", "ssh-kex-pinned", "godebug-mlkem-off", "tls13-disabled"}
CRED_KIND = {"private-key-committed": "private key committed to the repo",
             "ciphertext-classical-recipient": "secrets stored in git wrapped to classical recipients (rotate the "
                                               "secrets: re-encrypting old ciphertext doesn't help)",
             "sealed-secret-rsa": "SealedSecret ciphertext in git, RSA-wrapped (rotate the secrets)",
             "jwe-classical": "secrets carried in RSA-OAEP / ECDH-ES encrypted tokens"}


# ============================================================ triage

def _evidence_ok(evidence, repo):
    refs = pq_ci.evidence_refs(evidence)
    if not refs:
        return False, "no file:line in evidence"
    problem = pq_ci.check_refs(refs, repo)
    return (False, problem) if problem else (True, "")


def _probe_proves_vendor(host: str, probes: list[dict]) -> bool:
    h = str(host or "").rsplit(":", 1)[0] if ":" in str(host or "") and not str(host).startswith("[") else str(host)
    return any(p.get("kind") == "wire" and p.get("host") in (host, h) and p.get("status") == "classical" and
               p.get("refusal_proof") for p in probes)


def apply_triage(findings, records, repo, probes) -> list[str]:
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
        where = f"{fp} ({f['rule']} {f['file']}:{f['line']})"
        v, e, owner = t.get("verdict") or "confirmed", t.get("exposure") or f.get("exposure"), t.get("owner")
        if v not in VERDICTS or e not in EXPOSURES or owner not in (None, "you", "vendor"):
            rejected.append(f"{where}: verdict must be one of {VERDICTS}, exposure one of {EXPOSURES}, owner you or "
                            "vendor")
            continue
        lowers = v in ("false_positive", "mitigated") or \
            SF.EXPOSURE_RANK[e] > SF.EXPOSURE_RANK.get(f.get("exposure") or "internet_long_lived", 0)
        if lowers:
            ok, why = _evidence_ok(t.get("evidence"), repo)
            if not ok:
                rejected.append(f"{where}: {v}/{e} lowers the priority and needs evidence ({why}); kept at the "
                                "computed priority")
                continue
        if owner == "vendor" and not _probe_proves_vendor(t.get("probe"), probes):
            rejected.append(f"{where}: owner vendor needs a probe.jsonl record for the host (probe field) showing "
                            "the hybrid-only offer explicitly refused; kept as yours")
            continue
        f["triage"] = {"verdict": v, "exposure": e, "owner": owner, "evidence": t.get("evidence"),
                       "probe": t.get("probe"), "note": t.get("note")}
    return rejected


def injection_items(records, repo):
    items, rejected = [], []
    for t in records:
        if t.get("kind") != "prompt-injection":
            continue
        ok, why = _evidence_ok([t.get("where")], repo)
        if not ok:
            rejected.append(f"prompt-injection record at {t.get('where')}: {why}")
            continue
        f, ln = pq_ci.evidence_refs(t.get("where"))[0]
        items.append({"rule": INJECTION_RULE["id"], "severity": "high", "where": t["where"], "file": f, "line": ln,
                      "excerpt": re.sub(r"[\r\n|`]+", " ", R.redact(str(t.get("excerpt") or "")))[:160],
                      "priority": "P1", "fingerprint": S.fingerprint(INJECTION_RULE["id"], f, str(ln))})
    return items, rejected


def closed(f) -> bool:
    t = f.get("triage") or {}
    return bool(f.get("suppressed")) or t.get("verdict") in ("false_positive", "mitigated")


def compute(findings, surface, cnsa=False):
    """exposure, priority, owner and verdict on every finding (triage first, then the surface map)."""
    exp = {x["fingerprint"]: x for x in (surface or {}).get("findings") or []}
    for f in findings:
        t = f.get("triage") or {}
        s = exp.get(f["fingerprint"])
        if s:
            for k in ("severity", "workload", "agent", "join_note"):
                if s.get(k):
                    f[k] = s[k]
            f["exposure_why"] = s.get("exposure_why")
        base = s["exposure"] if s else SF.exposure(f)[0]
        f["exposure"] = t.get("exposure") or base
        f["exposure_assumed"] = (not t.get("exposure")) and (s["exposure_assumed"] if s else SF.exposure(f)[2])
        f["priority"] = None if closed(f) else SF.priority(f, f["exposure"], cnsa)
        f["owner"] = t.get("owner") or "you"
        f["verdict"] = t.get("verdict") or "untriaged"
        if f["owner"] == "vendor":
            f.update(autonomy="human", draft="none", change_class="remote",
                     autonomy_reason="the vendor's side decides it (probe proof); record the owner and ask for a date")
            f.pop("fix", None)
            f.pop("review_risk", None)


# ============================================================ scorecard

def probe_items(probes) -> list[dict]:
    out = []
    for p in probes:
        k = p.get("kind")
        if k == "wire":
            tech = SF.PROTO_TECH.get(p.get("protocol"), "openssl")
            item = f"{p.get('host')}:{p.get('port')}" if p.get("host") else str(p.get("target"))
        elif k in ("local", "client"):
            tech = LOCAL_TECH.get(p.get("item"), str(p.get("item") or "local"))
            item = f"{p.get('item')} ({'this machine' if k == 'local' else 'client check'})"
        else:
            continue
        st = p.get("status")
        label = "pq" if st == "pq" else ("unknown" if st != "classical" else
                                         ("vendor" if p.get("owner") == "vendor" and p.get("refusal_proof") else "you"))
        out.append({"technology": tech, "item": item, "label": label, "status": st or "unknown",
                    "problem": p.get("problem"), "solution": p.get("solution"),
                    "blocked_by": p.get("blocked_by"), "evidence": p.get("evidence") or [], "kind": k,
                    "bucket": "key-exchange", "probed": p.get("probed", k != "wire")})
    return out


def scorecard(findings, pitems) -> list[dict]:
    rows: dict[str, dict] = {}
    for f in findings:
        if closed(f):
            continue
        r = rows.setdefault(f["technology"], {"technology": f["technology"], "bucket": f["bucket"], "pq": 0, "you": 0,
                                              "vendor": 0, "unknown": 0, "worst": None})
        lab = "vendor" if f.get("owner") == "vendor" else "you"
        r[lab] += 1
        if R.BUCKET_ORDER.get(f["bucket"], 9) < R.BUCKET_ORDER.get(r["bucket"], 9):
            r["bucket"] = f["bucket"]
        cand = (0 if lab == "you" else 2, PRANK.get(f["priority"], 9), f"{f['message'][:46]}")
        r["worst"] = min(r["worst"] or cand, cand)
    for x in pitems:
        r = rows.setdefault(x["technology"], {"technology": x["technology"], "bucket": x["bucket"], "pq": 0, "you": 0,
                                              "vendor": 0, "unknown": 0, "worst": None})
        r[x["label"]] += 1
        if x["label"] != "pq":
            rank = {"you": 0, "unknown": 1, "vendor": 2}[x["label"]]
            what = f"{x['item']}: {x.get('problem') or x.get('blocked_by') or x['status']}"[:46]
            cand = (rank, 1, what)
            r["worst"] = min(r["worst"] or cand, cand)
    for r in rows.values():
        r["status"] = "🔴" if r["you"] or r["unknown"] else ("🟡" if r["vendor"] else "🟢")
        r["worst_item"] = r["worst"][2] if r["worst"] and r["status"] != "🟢" else "-"
        r["requires_action"] = "YES" if r["status"] == "🔴" else "NO"
        r.pop("worst")
    order = {"🔴": 0, "🟡": 1, "🟢": 2}
    return sorted(rows.values(), key=lambda r: (order[r["status"]], R.BUCKET_ORDER.get(r["bucket"], 9), -r["you"],
                                                r["technology"]))


def _cell(x) -> str:
    return S.esc(str(x))


def build_md(findings, rejected, surface, pitems, injections, repo_name, notes=()) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ = sorted([f for f in findings if f.get("priority")], key=lambda f: (PRANK[f["priority"]], f["file"],
                                                                                f["line"]))
    rows = scorecard(findings, pitems)
    probed = [x for x in pitems if x["kind"] == "wire" and x["probed"]]
    L = [f"pq-migrate: report for {repo_name}", f"Date:       {now}",
         f"Scope:      repo {repo_name}" + (f"; {len(probed)} host(s) probed on the wire" if probed else
                                             "; no host probed (offline)"),
         f"Device:     detection by script (scan.py {S.VERSION}" + (", probe.py" if pitems else "") + ")", ""]
    L += [f"> {_cell(n)}" for n in notes]
    counts = {p: sum(1 for f in open_ if f["priority"] == p) for p in PRANK}
    L += ["## Scorecard", "", "```",
          f"   {'TECHNOLOGY':<16} {'BUCKET':<13} 🟢 GOOD  🔴 BAD  🟡 NO CONTROL  ⚪ UNKNOWN  {'WORST ITEM':<48} "
          "REQUIRES ACTION"]
    for r in rows:
        L.append(f"{r['status']} {r['technology'][:16]:<16} {r['bucket']:<13} {r['pq']:>5}  {r['you']:>6}  "
                 f"{r['vendor']:>11}  {r['unknown']:>9}  {R.redact(r['worst_item'])[:48]:<48} {r['requires_action']}")
    L += ["", "🟢 secured, verified on the wire   🔴 needs attention, you can fix it   🟡 out of your control, the "
              "vendor must fix it   ⚪ unknown, the check could not finish"]
    nis = (surface or {}).get("not_in_use") or []
    if nis:
        L.append("Not in use: " + ", ".join(sorted({f"{x['technology']} ({x['why'][:60]})" for x in nis})))
    L += ["```", "", "## Priorities", "",
          " · ".join(f"**{p}** {counts[p]}" for p in PRANK) + "  (P0: key exchange on an internet hop or ciphertext "
          "in git, or a committed key; P1: the same on a private hop, or text aimed at an agent; P2: signatures and "
          "tokens; P3: dev-only and low)", "",
          "| P | Rule | Technology | Exposure | Where | Lane | Finding |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for f in open_:
        lane = "auto-safe" if f.get("autonomy") == "agent" else ("review (exact edit)" if f.get("draft") ==
                                                                 "deterministic" else f"human, draft {f.get('draft')}")
        L.append(f"| {f['priority']} | {f['rule']} | {f['technology']} | {f['exposure']}"
                 f"{' (assumed)' if f.get('exposure_assumed') else ''} | `{f['file']}:{f['line']}` | {lane} | "
                 f"{_cell(f['message'])}{' (stale facts)' if f.get('stale') else ''} |")
    for x in injections:
        L.append(f"| P1 | {x['rule']} | triage | - | `{x['where']}` | human, draft none | text aimed at an agent "
                 f"(agent triage) |")
    chains = (surface or {}).get("chains") or []
    if chains:
        by_fp = {f["fingerprint"]: f for f in findings}
        L += ["", "## Chains", "", "A chain stays open while any hop is classical; every step has to close.", ""]
        for c in sorted(chains, key=lambda c: (PRANK.get(c["priority"], 9), c["name"])):
            left = [fp for fp in c["steps"] if not closed(by_fp.get(fp) or {})]
            if not left:
                continue
            L.append(f"- **{c['priority']} {c['kind']}: {_cell(c['name'])}** ({c['exposure']}), {len(left)} open "
                     f"step(s), {len(c['hops'])} hop(s). Fix first: {_cell(c['break_first_why'])}")
    L += ["", "## Breakdown", ""]
    for status, title in (("🔴", "🔴 NEEDS ATTENTION"), ("🟡", "🟡 OUT OF YOUR CONTROL"), ("🟢", "🟢 SUCCESSFULLY SECURED")):
        group = [r for r in rows if r["status"] == status]
        if not group:
            continue
        L += [title, ""]
        for r in group:
            fs = [f for f in open_ if f["technology"] == r["technology"]]
            px = [x for x in pitems if x["technology"] == r["technology"]]
            if status == "🟢":
                L.append(f"{r['technology']} ({r['bucket']})   " + "; ".join(
                    f"{x['item']} negotiates X25519MLKEM768" if x["kind"] == "wire" else f"{x['item']}: pq"
                    for x in px if x["label"] == "pq"))
                continue
            L.append(f"{r['technology']} ({r['bucket']})")
            for f in fs:
                L.append(f"  Problem:     {_cell(f['message'][:200])}")
                L.append(f"  Where:       {f['file']}:{f['line']} ({f['priority']}, {f['exposure']})"
                         + (f", workload {_cell(f['workload'])}" if f.get("workload") else ""))
                if f.get("join_note") or (f.get("exposure_why") and not f.get("exposure_assumed")):
                    L.append(f"  Why:         {_cell(f.get('join_note') or f['exposure_why'])}")
                if f.get("fix"):
                    L.append(f"  Next step:   [{f['change_class']}] exact edit: `{_cell(f['fix']['new'].strip())}`")
                    if f.get("review_risk"):
                        L.append(f"  Can break:   {_cell(f['review_risk'])}")
                else:
                    L.append(f"  Next step:   [{f['change_class']}] cookbook/{f['cookbook']}.md#fix "
                             f"({'a person drafts it' if f.get('draft') == 'agent' else 'no repo change: ' + f.get('autonomy_reason', '')[:100]})")
                if f.get("owner") == "vendor":
                    L.append(f"  Owner:       vendor. Proof: {_cell((f.get('triage') or {}).get('probe'))} refused "
                             "the hybrid-only offer")
            for x in px:
                if x["label"] == "pq":
                    continue
                if x["label"] == "unknown":
                    L.append(f"  Unknown:     {x['item']}: {_cell(x.get('blocked_by') or 'inconclusive')}")
                else:
                    L.append(f"  Wire:        {x['item']} negotiates {_cell(x.get('problem') or 'classical')}"
                             + (" (vendor: hybrid-only offer refused)" if x["label"] == "vendor" else ""))
            L.append(f"  Guide:       cookbook/{(fs[0]['cookbook'] if fs else r['technology'])}.md")
            L.append("")
    verified = [x for x in pitems if x["label"] == "pq"]
    stale = sorted({w for f in open_ for w in f.get("stale_why") or []})
    L += ["", f"Verified:   " + ("; ".join(f"{x['item']}" for x in verified) if verified else
                                 "not verified: no probe passed in this run (repo findings are never pq on their "
                                 "own; run probe.py --probe)"),
          "Stale:      " + ("; ".join(stale[:5]) if stale else "none"),
          "Next:       " + (f"{open_[0]['priority']} {open_[0]['rule']} at {open_[0]['file']}:{open_[0]['line']}"
                            if open_ else "nothing open")]
    if rejected:
        L += ["", "## Rejected triage", ""] + [f"- {_cell(r)}" for r in rejected]
    return "\n".join(L) + "\n"


# ============================================================ remediation plan

def remediation_plan(findings, surface, injections, pitems, repo) -> dict:
    open_ = [f for f in findings if f.get("priority")]
    gate = sorted({f"{f['file']}:{f['line']}" for f in open_ if f["rule"] in R.GATE_RULES} |
                  {x["where"] for x in injections})
    items = []
    for f in open_:
        t = f.get("triage") or {}
        it = {k: f.get(k) for k in ("fingerprint", "rule", "severity", "priority", "exposure", "file", "line",
                                    "cookbook", "technology", "bucket", "autonomy", "autonomy_reason", "draft",
                                    "change_class", "fix", "review_risk", "related")}
        it.update(verdict=f.get("verdict"), owner=f.get("owner"), evidence=t.get("evidence"), chain_ids=[],
                  hndl=f.get("hndl"), stale=f.get("stale"))
        it["autonomy"] = it["autonomy"] or "human"
        it["draft"] = it["draft"] or "agent"
        it["draft_allowed"] = it["draft"] == "deterministic" or (it["draft"] == "agent" and not gate)
        if f.get("bucket") == "key-exchange" and f["rule"] not in R.GATE_RULES:
            it["regression_test"] = "rerun probe.py against the deployed endpoint (cookbook/openssl.md#check)"
        items.append({k: v for k, v in it.items() if v is not None})
    for x in injections:
        items.append({"fingerprint": x["fingerprint"], "rule": x["rule"], "severity": "high", "priority": "P1",
                      "file": x["file"], "line": x["line"], "exposure": "internet_long_lived", "verdict": "confirmed",
                      "autonomy": "human", "draft": "none", "change_class": "local", "cookbook": "triage",
                      "chain_ids": [], "draft_allowed": False,
                      "autonomy_reason": "text aimed at an AI was found in the repo: investigate who added it"})
    by_fp = {i["fingerprint"]: i for i in items}
    chains = []
    for c in (surface or {}).get("chains") or []:
        steps = [fp for fp in c["steps"] if fp in by_fp]
        if not steps:
            continue
        for fp in steps:
            by_fp[fp]["chain_ids"].append(c["chain_id"])
        first = c["break_first"] if c["break_first"] in steps else steps[0]
        chains.append({"chain_id": c["chain_id"], "kind": c["kind"], "name": c["name"], "agent": c["name"],
                       "blast_radius": f"{c['kind']} path", "priority": c["priority"], "exposure": c["exposure"],
                       "source": "surface", "hops": [{"hop": h["hop"], "status": h["status"],
                                                      "steps": [s["fingerprint"] for s in h["client"] + h["server"]
                                                                if s["fingerprint"] in by_fp]} for h in c["hops"]],
                       "steps": steps, "breaks_with": steps if len(steps) == 1 else [], "via": c.get("via"),
                       "break_first": first, "break_first_why": c["break_first_why"] if first == c["break_first"]
                       else "the first open step"})
    wire = [{"host": x["item"], "technology": x["technology"], "status": x["status"], "owner":
             "vendor" if x["label"] == "vendor" else "you", "problem": x.get("problem"), "autonomy": "human",
             "draft": "none", "change_class": "remote"} for x in pitems if x["kind"] == "wire" and x["label"] in
            ("you", "vendor")]
    items.sort(key=lambda i: (PRANK.get(i["priority"], 9), i["file"], i["line"]))
    return {"schema": PLAN_SCHEMA, "skill": "pq-migrate", "version": S.VERSION,
            "repo": str(repo) if repo else None,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "auto_remediate_blocked": bool(gate),
            "blocked_reason": (f"text aimed at an AI is in the repo ({', '.join(gate[:5])}"
                               f"{' …' if len(gate) > 5 else ''}); an LLM agent working here is its target. Only "
                               "deterministic fixes may run; route the rest to a person") if gate else None,
            "untrusted_fields": ["items[].fix.new (derived from the repo line it replaces)"],
            "counts": {"items": len(items), "auto_safe": sum(1 for i in items if i["autonomy"] == "agent"),
                       "review": sum(1 for i in items if i["autonomy"] == "human" and i.get("fix")),
                       "deterministic": sum(1 for i in items if i.get("fix")), "chains": len(chains),
                       "wire": len(wire)},
            "items": items, "chains": chains, "wire": wire}


# ============================================================ incident handoff

def _ident(x, n=160) -> str:
    return re.sub(r"[^\w.:/@+\-{}*\[\]]", "_", str(x if x is not None else ""))[:n]


def incident_handoff(findings, surface, pitems, repo) -> dict:
    """incident-handoff/v1 for the incident-response skill: committed keys and identities, secrets stored in git
    behind a classical wrap, credentials that crossed a connection allowing plaintext, the P0/P1 chains, and hosts
    the user owns that refused the hybrid with nothing in the repo explaining it. Names and locations only."""
    hot = ("P0", "P1")
    creds = []
    for f in findings:
        p = f.get("priority")
        if not p:
            continue
        kind = CRED_KIND.get(f["rule"])
        if kind is None and f.get("credential_in_line"):
            kind = f"credential on a line with a classical or cleartext setting ({f['rule']})"
        if kind:
            creds.append({"kind": kind, "rule": f["rule"], "file": f["file"], "line": f["line"], "priority": p,
                          "why": f"cookbook/{f['cookbook']}.md"})
    chains = []
    for c in (surface or {}).get("chains") or []:
        if c["priority"] not in hot:
            continue
        chains.append({"chain_id": c["chain_id"], "agent": _ident(c["name"]), "blast_radius": f"{c['kind']} path",
                       "priority": c["priority"], "exposure": c["exposure"],
                       "where": next((s["where"] for h in c["hops"] for s in h["client"] + h["server"]
                                      if s["fingerprint"] == c["break_first"]), None),
                       "steps": [{"rule": s["rule"], "where": s["where"], "fingerprint": s["fingerprint"]}
                                 for h in c["hops"] for s in h["client"] + h["server"]][:30]})
    repo_hosts = {str(f.get("endpoint") or "").rsplit(":", 1)[0] for f in findings if f.get("endpoint")}
    for x in pitems:
        if x["kind"] == "wire" and x["label"] == "you" and x["status"] == "classical":
            host = x["item"].rsplit(":", 1)[0]
            if host not in repo_hosts:
                chains.append({"chain_id": S.fingerprint("wire-classical", host, x["item"]), "agent": _ident(host),
                               "blast_radius": "unexpected classical endpoint", "priority": "P1",
                               "exposure": "internet_long_lived", "where": x["item"],
                               "steps": [{"rule": "wire-classical", "where": x["item"]}]})
    types, envs = {}, {"web": "the services in this repo"}
    if creds:
        types["credential-compromise"] = "keys or secrets in the repo, or behind a classical wrap, to rotate"
        envs["github"] = "secrets and keys in source control"
    if any(c["blast_radius"] == "unexpected classical endpoint" for c in chains):
        types["web-compromise"] = ("a host you own negotiated classical key exchange and nothing in the repo "
                                   "explains it: check for a downgrade or a proxy in the path")
    techs = {s.get("technology") for c in (surface or {}).get("chains") or [] if c["priority"] in hot
             for h in c["hops"] for s in h["client"] + h["server"]}
    for t, e in (("aws", "aws"), ("gcp", "gcp")):
        if t in techs:
            envs[e] = "a P0/P1 chain runs through this cloud's load balancer"
    if techs & {"istio", "envoy-gateway", "ingress-nginx", "traefik", "cilium", "cert-manager"}:
        envs["kubernetes"] = "a P0/P1 chain runs through the cluster's ingress or mesh"
    logs = []
    if creds:
        logs += [{"source": "the git host's audit log (clones, forks, downloads, deploy keys)", "why": "who has had a "
                  "copy of the keys and ciphertext", "for": "github"},
                 {"source": "CI logs and artifacts", "why": "where the keys or secrets were used", "for": "github"},
                 {"source": "KMS and secret manager access logs", "why": "use of the rotated secrets", "for": "cloud"}]
    if chains:
        logs.append({"source": "load balancer, CDN and proxy access logs with TLS fields (protocol, cipher, group)",
                     "why": "which connections negotiated classical key exchange", "for": "web"})
    wl_rows = {w["workload"]: w for w in (surface or {}).get("workloads") or [] if w.get("source") ==
               "container-hardening"}
    workloads, seen = [], set()
    for f in findings:
        w = wl_rows.get(f.get("workload"))
        if w and f.get("priority") in hot and w["workload"] not in seen:
            seen.add(w["workload"])
            workloads.append({"workload": _ident(w["workload"]), "agents": [], "kind": w.get("kind"),
                              "blast_radius": w.get("blast_radius"), "egress": w.get("egress"),
                              "egress_class": None, "cloud_identity": _ident(w.get("cloud_identity"), 300) or None,
                              "non_root": w.get("non_root")})
            if w.get("kind") != "compose":
                envs["kubernetes"] = f"workload {w['workload']}"
    if workloads:
        logs.append({"source": "container stdout and stderr and the orchestrator's audit log for the workloads "
                               "listed", "why": "what ran with the classical or cleartext setting", "for": "kubernetes"})
    counts = {"chains": len(chains), "tools_to_disable": 0, "credentials_to_rotate": len(creds),
              "container_workloads": len(workloads), "mcp_servers_to_disable": 0, "log_sources": len(logs)}
    return {"schema": HANDOFF_SCHEMA, "skill": "pq-migrate", "version": S.VERSION,
            "repo": Path(str(repo)).name if repo else None,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": f"pq-migrate: {len(chains)} P0/P1 chain(s), {len(creds)} credential(s) or key(s) to rotate",
            "case_types": sorted(types), "case_types_why": types, "case_envs": sorted(envs), "case_envs_why": envs,
            "counts": counts, "chains": chains, "tools_to_disable": [], "credentials_to_rotate": creds,
            "container_workloads": workloads, "mcp_servers_to_disable": [], "log_sources": logs,
            "limits": "Static analysis of the repo and the probes listed: it names what is exposed, not what an "
                      "attacker recorded or did. Confirm each lead in the logs listed here."}


# ============================================================ fleet

def fleet(d: Path):
    rows = []
    for sp in sorted(d.glob("*.scan.jsonl")):
        n = sp.name[:-len(".scan.jsonl")]
        fs = pq_ci.load_jsonl(sp)
        surf_p, pr_p, tri_p = d / f"{n}.surface.json", d / f"{n}.probe.jsonl", d / f"{n}.triage.jsonl"
        surf = json.loads(surf_p.read_text()) if surf_p.exists() else None
        probes = pq_ci.load_jsonl(pr_p) if pr_p.exists() else []
        recs = pq_ci.load_jsonl(tri_p) if tri_p.exists() else []
        apply_triage(fs, recs, None, probes)
        compute(fs, surf)
        inj = injection_items(recs, None)[0]
        pri = [f["priority"] for f in fs if f.get("priority")] + ["P1"] * len(inj)
        c = {p: pri.count(p) for p in PRANK}
        pit = probe_items(probes)
        chains = [ch for ch in (surf or {}).get("chains") or []
                  if ch["exposure"] == "internet_long_lived" and any(not closed(next((f for f in fs if
                                                                                      f["fingerprint"] == fp), {}))
                                                                     for fp in ch["steps"])]
        top: dict = {}
        for f in fs:
            if f.get("priority") == "P0":
                top[f["rule"]] = top.get(f["rule"], 0) + 1
        rows.append({"repo": n, "status": "RED" if c["P0"] else ("AMBER" if c["P1"] else "GREEN"), **c,
                     "hndl_chains": len(chains) if surf else None,
                     "classical_pins": sum(1 for f in fs if f["rule"] in PIN_RULES and not closed(f)),
                     "vendor_blocked": sum(1 for x in pit if x["label"] == "vendor"),
                     "stored_ciphertext": sum(1 for f in fs if f["rule"] in SF.STORED_RULES and not closed(f)),
                     "keys": sum(1 for f in fs if f["rule"] == "private-key-committed" and not closed(f)),
                     "triaged": sum(1 for f in fs if f.get("triage")), "findings": len(fs),
                     "pq_verified": sum(1 for x in pit if x["label"] == "pq"),
                     "stale": sum(1 for f in fs if f.get("stale")),
                     "top": ", ".join(f"{r} ×{k}" for r, k in sorted(top.items(), key=lambda x: -x[1])[:3])})
    order = {"RED": 0, "AMBER": 1, "GREEN": 2}
    rows.sort(key=lambda r: (order[r["status"]], -(r["hndl_chains"] or 0), -r["P0"], -r["classical_pins"],
                             -r["vendor_blocked"], (r["triaged"] / r["findings"]) if r["findings"] else 1, r["repo"]))
    L = ["# pq-migrate fleet board", "", f"{len(rows)} repos from `{d}`. Sorted by status, open harvest-now-decrypt-"
         "later chains, P0 count, classical pins, vendor-blocked hops and how much is triaged. Untriaged findings "
         "rank as if internet-facing: start at the top.", "",
         f"**{sum(r['status'] == 'RED' for r in rows)} RED, {sum(r['status'] == 'AMBER' for r in rows)} AMBER, "
         f"{sum(r['status'] == 'GREEN' for r in rows)} GREEN.**", "",
         "| # | Repo | Status | P0 | P1 | HNDL chains | Classical pins | Vendor-blocked | Ciphertext in git | Keys | "
         "Verified pq | Triaged | Top P0 |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- "
         "| --- |"]
    mark = {"RED": "🔴 RED", "AMBER": "🟠 AMBER", "GREEN": "🟢 GREEN"}
    for i, r in enumerate(rows, 1):
        L.append(f"| {i} | {_cell(r['repo'])} | {mark[r['status']]} | {r['P0']} | {r['P1']} | "
                 f"{r['hndl_chains'] if r['hndl_chains'] is not None else 'no surface file'} | {r['classical_pins']} | "
                 f"{r['vendor_blocked']} | {r['stored_ciphertext']} | {r['keys']} | {r['pq_verified']} | "
                 f"{r['triaged']}/{r['findings']} | {r['top']} |")
    return "\n".join(L) + "\n", rows


def fleet_csv(rows) -> str:
    import csv
    import io
    buf = io.StringIO()
    cols = ["rank", "repo", "status", "P0", "P1", "P2", "P3", "hndl_chains", "classical_pins", "vendor_blocked",
            "stored_ciphertext", "keys", "pq_verified", "triaged", "findings", "stale", "top"]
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
    ap.add_argument("--probe")
    ap.add_argument("--triage")
    ap.add_argument("--repo")
    ap.add_argument("--out")
    ap.add_argument("--sarif")
    ap.add_argument("--plan", help="write the remediation plan (remediation-plan/v1 JSON) here")
    ap.add_argument("--incident-handoff", metavar="FILE", help="write the incident-response handoff "
                    "(incident-handoff/v1 JSON) here")
    ap.add_argument("--cnsa", action="store_true", help="the user sells to National Security Systems (CNSA 2.0)")
    ap.add_argument("--container-surface", help="container-hardening surface.json (when --surface isn't given)")
    ap.add_argument("--web-surface", help="web-app-hardening surface.json (when --surface isn't given)")
    ap.add_argument("--llm-surface", help="llm-app-hardening surface.json (when --surface isn't given)")
    ap.add_argument("--fleet", metavar="DIR")
    ap.add_argument("--format", choices=["md", "json", "csv"], default="md")
    ap.add_argument("--fail-on", choices=["P0", "P1"])
    ap.add_argument("--note")
    a = ap.parse_args(argv)
    levels = None if not a.fail_on else (("P0",) if a.fail_on == "P0" else ("P0", "P1"))
    if a.fleet:
        text, rows = fleet(Path(a.fleet))
        if a.format == "json":
            text = json.dumps({"generated_by": f"pq-migrate {S.VERSION}", "source": str(a.fleet),
                               "repos": [{"rank": i, **r} for i, r in enumerate(rows, 1)]}, indent=2) + "\n"
        elif a.format == "csv":
            text = fleet_csv(rows)
        _emit(text, a.out)
        return 2 if levels and any(r[p] for r in rows for p in levels) else 0
    if not a.scan:
        ap.error("give --scan FILE, or --fleet DIR")
    repo = Path(a.repo).resolve() if a.repo else None
    findings = pq_ci.load_jsonl(a.scan)
    probes = pq_ci.load_jsonl(a.probe) if a.probe else []
    records = pq_ci.load_jsonl(a.triage) if a.triage else []
    if a.surface:
        surface = json.loads(Path(a.surface).read_text())
    elif repo:
        warn: list[str] = []
        joins = {k: SF.load_join(getattr(a, k), skill, repo.name, warn) for k, skill in
                 (("container_surface", "container-hardening"), ("web_surface", "web-app-hardening"),
                  ("llm_surface", "llm-app-hardening"))}
        for w in warn:
            print(f"warn: {w}", file=sys.stderr)
        surface = SF.posture(str(repo), [dict(f) for f in findings], probes, cnsa=a.cnsa, **joins)
    else:
        surface = None
    for f in findings:  # the surface's exposure is the base that triage is compared with
        s = next((x for x in (surface or {}).get("findings") or [] if x["fingerprint"] == f["fingerprint"]), None)
        f["exposure"] = s["exposure"] if s else SF.exposure(f)[0]
    rejected = apply_triage(findings, records, repo, probes)
    injections, irej = injection_items(records, repo)
    rejected += irej
    compute(findings, surface, a.cnsa)
    pitems = probe_items(probes)
    notes = [a.note] if a.note else []
    if a.cnsa:
        notes.append("CNSA 2.0: the hybrids recommended here (X25519MLKEM768) don't meet CNSA 2.0, which needs "
                     "ML-KEM-1024 and ML-DSA-87; symmetric findings rank P2")
    _emit(build_md(findings, rejected, surface, pitems, injections,
                   (repo.name if repo else Path(a.scan).stem), notes), a.out)
    if a.plan:
        doc = remediation_plan(findings, surface, injections, pitems, repo)
        Path(a.plan).parent.mkdir(parents=True, exist_ok=True)
        Path(a.plan).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {a.plan}: {doc['counts']['items']} item(s), {doc['counts']['auto_safe']} auto-safe, "
              f"{doc['counts']['review']} for review" + (" — auto-remediation BLOCKED: text aimed at an AI is in the "
                                                          "repo" if doc["auto_remediate_blocked"] else ""),
              file=sys.stderr)
    if a.incident_handoff:
        doc = incident_handoff(findings, surface, pitems, repo)
        Path(a.incident_handoff).parent.mkdir(parents=True, exist_ok=True)
        Path(a.incident_handoff).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {a.incident_handoff}: {doc['summary']}. Open the case with: ir.py open --id CASE ... "
              f"--from-handoff {a.incident_handoff}", file=sys.stderr)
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
        keep += [{"rule": x["rule"], "severity": "high", "file": x["file"], "line": x["line"], "tag": R.TAG,
                  "message": f"{INJECTION_RULE['message']}: \"{x['excerpt']}\"", "fingerprint": x["fingerprint"],
                  "priority": "P1"} for x in injections]
        Path(a.sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(a.sarif).write_text(pq_ci.to_sarif(keep, S.all_rule_meta() + [INJECTION_RULE, WIRE_RULE], S.VERSION))
        print(f"wrote {a.sarif}", file=sys.stderr)
    for r in rejected:
        print(f"warn: rejected: {r}", file=sys.stderr)
    if levels:
        n = sum(1 for f in findings if f.get("priority") in levels) + (len(injections) if "P1" in levels else 0)
        if n:
            print(f"FAIL: {n} item(s) at {'/'.join(levels)}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
