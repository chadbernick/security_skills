"""full-loop: scan, plan, the four remediation lanes and the incident record, for one company workspace.

The workspace is what evals/full-loop/setup.sh writes (company.yaml, repos/, reports/, ir/). The request file says
which findings to draft patches for and which incident case to run (evals/full-loop/factory.json); the engineer's
decisions come from an approvals file or the terminal (evals/full-loop/approvals.json is the operator's approvals
from PROMPT.md). Code runs every command, reads every plan and gate, and computes every hash; agents draft a patch
and write the operator's narrative, nothing else.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from common import (company as _company, contain, containment_candidates, open_case, GIT, IR, PIPE, PY, ROOT, SKILLS, draft_verified, excerpt as _excerpt, cookbook_fix as _cookbook_fix,
                    jsonl as _jsonl, repo_gate, select_targets, skill_plan, slug)

REPORTER_SYSTEM = """You write a short account of a security remediation run for the operator who approved it.
You have no tools. Use only the facts in the message; don't invent numbers, files or outcomes, and don't repeat
the counts table, which code prints above your text. Answer with exactly one JSON object and nothing else."""

REPORT_SECTIONS = ["scan_and_plan", "auto_safe", "review", "patches", "containment", "refresh",
                   "needs_a_person"]


def repos(ws: Path, cfg: dict) -> list[Path]:
    return _company(ws)[1]


def _service(desc: str):
    m = re.search(r"-> ([A-Za-z0-9_.-]+):\n", desc or "")
    return m.group(1) if m else None


def _file_of(loc: str) -> str:
    return (loc or "").rsplit(":", 1)[0]


def run(r, ws: Path, cfg: dict) -> bool:
    company = ws / "company.yaml"
    reports = ws / "reports"
    reports.mkdir(exist_ok=True)
    (ws / "ir").mkdir(exist_ok=True)
    cname, repo_paths = _company(ws)
    by_name = {p.name: p for p in repo_paths}
    state = ROOT / "pipeline" / "state" / cname
    remediate = [PY, PIPE / "remediate.py"]

    # ---- 1-2: scan and plan
    r.code("scan", [PY, PIPE / "pipeline.py", "scan", "--company", company, "--offline", "--format", "md",
                    "--out", reports / "pipeline-scan.md"], description="every scanning skill across the company")
    r.code("plan-1-md", remediate + ["plan", "--company", company, "--offline", "--format", "md"])
    plan1 = r.code("plan-1", remediate + ["plan", "--company", company, "--offline", "--format", "jsonl"])
    r.py("save-plan-1", lambda: (reports / "plan-1.jsonl").write_text(plan1["stdout"]) and None)
    (reports / "plan-1.md").write_text(r.passed["plan-1-md"]["stdout"])

    # ---- lane 1: auto-safe
    auto_items = r.py("auto-safe-candidates", lambda: [
        {"id": x["select_id"], "repo": Path(x["repo"]).name, "rule": x["rule"], "file": _file_of(x["location"]),
         "location": x["location"], "skill": x["skill"], "description": x["description"][:160]}
        for x in _jsonl(plan1["stdout"]) if x.get("lane") == "auto-safe" and x.get("can_apply")])
    ok_auto = r.engineer("approve-auto-safe", auto_items, question="apply these auto-safe fixes (one yes for the batch)?",
                         show=lambda it: f"{it['id']}  {it['repo']}  {it['rule']}  {it['location']}")
    if ok_auto:
        argv = remediate + ["apply", "--company", company, "--offline", "--yes", "--format", "jsonl"]
        for it in ok_auto:
            argv += ["--select", it["id"]]
        r.code("apply-auto-safe", argv, description="lane 1")

    # ---- lane 2: review, from a fresh plan (lane 1 moved lines, so the first plan's hashes are stale)
    plan2 = r.code("plan-2", remediate + ["plan", "--company", company, "--offline", "--format", "jsonl"])
    (reports / "plan-2.jsonl").write_text(plan2["stdout"])
    review_items = r.py("review-candidates", lambda: [
        {"id": x["select_id"], "repo": Path(x["repo"]).name, "rule": x["rule"], "file": _file_of(x["location"]),
         "location": x["location"], "service": _service(x.get("description")), "skill": x["skill"],
         "fix_sha256": x["fix_sha256"], "review_risk": x.get("review_risk")}
        for x in _jsonl(plan2["stdout"]) if x.get("lane") == "review" and x.get("can_apply")])
    ok_review = r.engineer("approve-review", review_items, question="apply this exact fix? (one at a time)",
                           show=lambda it: (f"{it['id']}  {it['repo']}  {it['rule']}  {it['location']}"
                                            f"{'  service ' + it['service'] if it['service'] else ''}\n"
                                            f"      risk: {it['review_risk']}\n      fix_sha256 {it['fix_sha256']}"))
    if ok_review:
        argv = remediate + ["apply-approved", "--company", company, "--offline", "--yes", "--format", "jsonl"]
        for it in ok_review:
            argv += ["--approve", f"{it['id']}={it['fix_sha256']}"]
        r.code("apply-review", argv, description="lane 2")

    # ---- lane 3: drafted patches
    patch_outcomes = {f"{q['repo']}:{json.dumps(q['finding'], sort_keys=True)}": _patch(r, ws, q, by_name, company,
                                                                                          reports, remediate)
                      for q in cfg.get("patches", [])}
    patches_approved = sum(1 for v in patch_outcomes.values() if v == "approved")

    # ---- lane 4: containment for the incident case
    case = cfg.get("case")
    contained_ok = True
    if case:
        contained_ok = _containment(r, ws, case, by_name, company, reports, remediate)

    # ---- refresh
    r.code("rescan", [PY, PIPE / "pipeline.py", "scan", "--company", company, "--offline", "--format", "jsonl",
                      "--out", reports / "pipeline-scan-2.jsonl"])
    r.code("dashboard", [PY, PIPE / "dashboard.py", "build", "--company", company, "--out-dir", ws / "dashboard"])

    # ---- the report: facts from code, narrative from an agent
    report = r.py("run-report", lambda: _run_report(r, ws, state, by_name, cfg))
    (ws / "run-report.json").write_text(json.dumps(report, indent=2) + "\n")
    _narrative(r, ws, report)

    c = report["counts"]
    problems = []
    if c["auto_safe_applied"] < len(ok_auto):
        problems.append(f"{len(ok_auto)} auto-safe approved, {c['auto_safe_applied']} applied")
    if c["review_applied"] != len(ok_review):
        problems.append(f"{len(ok_review)} review fixes approved, {c['review_applied']} applied")
    if c["patches_applied"] != patches_approved:
        problems.append(f"{patches_approved} patches approved, {c['patches_applied']} applied")
    problems += [f"{k}: no verified patch ({v})" for k, v in patch_outcomes.items() if v == "failed"]
    if not contained_ok:
        problems.append("a containment step failed")
    return r.finish(not problems, "; ".join(problems))


# ---------------------------------------------------------------- lane 3

def _patch(r, ws, req, by_name, company, reports, remediate) -> str:
    """Draft, verify and (if approved) apply one patch. Returns "approved" (applied after a yes), "declined" (the
    engineer said no, or applying wasn't asked for), "not-draftable" (a gate or the plan says no: a correct
    refusal) or "failed" (no backend, or no draft passed verification)."""
    from factory import Gate
    name, skill = req["repo"], req["skill"]
    repo = by_name[name]
    what = ", ".join(f"{k} {v}" for k, v in req["finding"].items())
    plan = skill_plan(r, name, repo, skill, reports)
    gate = repo_gate(r, name, repo, reports)
    if not gate["open"]:
        r.note("would_ask", item=f"{name}: drafted fix for {what}", why=gate["why"] + "; drafted nothing")
        return "not-draftable"
    sel = r.py(f"targets:{name}:{what}", lambda: select_targets(plan, req["finding"], req.get("all_matching", False)))
    if not sel["ok"]:
        r.note("would_ask", item=f"{name}: drafted fix for {what}", why=sel["why"] + "; drafted nothing")
        return "not-draftable"
    items = sel["items"]
    if r.backend is None:
        r.note("would_ask", item=f"{name}: drafted fix for {items[0]['rule']} at {items[0]['file']}:{items[0]['line']}",
               why="no agent backend configured (--agent none); a person drafts it")
        return "failed"
    allowed = req.get("files") or sorted({i["file"] for i in items})
    out = draft_verified(r, name=name, repo=repo, skill=skill, items=items, allowed=allowed, reports=reports,
                         key=items[0]["fingerprint"], rounds=int(req.get("rounds", 3)), Gate=Gate)
    if out["status"] != "verified":
        r.note("would_ask", item=f"{name}: drafted fix for {items[0]['rule']}", why=out["why"] + "; a person writes it")
        return "failed"
    if not req.get("apply", True):
        r.note("would_ask", item=f"{name}: verified patch {Path(out['patch']).name}",
               why="drafted and verified as asked; applying it wasn't approved")
        return "declined"
    v = out["verdict"]
    item = {"id": v["patch_sha256"][:12], "repo": name, "files": out["files"], "verified": True,
            "patch_sha256": v["patch_sha256"], "patch": out["patch"]}
    ok = r.engineer(f"approve-patch:{name}", [item], question="apply this verified patch?",
                    show=lambda i: f"{i['id']}  {i['repo']}  {i['files']}\n{Path(i['patch']).read_text()}")
    if not ok:
        return "declined"
    r.code(f"apply-patch:{name}", remediate + ["apply-patch", "--company", company, "--system", repo,
                                               "--patch", out["patch"], "--plan", plan, "--offline", "--yes"])
    return "approved"


# ---------------------------------------------------------------- lane 4

def _containment(r, ws, case, by_name, company, reports, remediate) -> bool:
    handoffs = open_case(r, ws, case, by_name, reports)
    items = r.py("containment-candidates", lambda: containment_candidates(handoffs))
    picked = r.engineer("approve-containment", items, question="contain this target for the case?",
                        show=lambda i: f"{i['id']}  {i['priority']}  {i['where']}")
    return contain(r, ws, case, by_name, company, reports, remediate, handoffs, picked, apply=True)


# ---------------------------------------------------------------- report

def _records(state: Path) -> list[dict]:
    out = []
    d = state / "remediations"
    for p in sorted(d.glob("*.jsonl")) if d.exists() else []:
        out += [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    return out


def _branches(repo: Path) -> list[str]:
    p = subprocess.run(GIT + ["-C", str(repo), "for-each-ref", "--sort=creatordate", "--format=%(refname:short)",
                              "refs/heads/sec/"], capture_output=True, text=True)
    return p.stdout.split()


def _run_report(r, ws, state, by_name, cfg) -> dict:
    recs = _records(state)
    lane = {None: "auto-safe", "approved-fix": "review", "drafted-patch": "patch", "containment": "contain"}
    counts = {
        "auto_safe_applied": sum(1 for x in recs if "kind" not in x and x.get("action") == "applied"),
        "review_applied": sum(1 for x in recs if x.get("kind") == "approved-fix" and x.get("action") == "applied"),
        "patches_applied": sum(1 for x in recs if x.get("kind") == "drafted-patch" and x.get("action") == "applied"),
        "contained": sum(1 for x in recs if x.get("kind") == "containment" and x.get("action") == "applied")}
    refused = [{"lane": lane.get(x.get("kind"), x.get("kind")),
                "item": f"{Path(x.get('repo') or '').name}, {x.get('rule') or x.get('target_kind')} "
                        f"{x.get('target') or x.get('location') or ''}".strip(),
                "reason": x.get("reason")} for x in recs if x.get("action") == "refused"]
    approvals = []
    for ev in r.events():
        if ev.get("event") == "approval":
            for i in ev["approved"]:
                approvals.append({"lane": ev["phase"].split(":")[0], "item": i,
                                  "approval": f"{ev['by']} via {'approvals file ' + ev['source']['sha256'][:12] if 'sha256' in (ev.get('source') or {}) else 'terminal'}"})
    steps, by_phase = [], {}
    for ev in r.events():
        if ev.get("event") == "phase_start":
            by_phase[ev["phase"]] = {"step": ev["phase"], "kind": ev["kind"], "commands": [], "outcome": ""}
            steps.append(by_phase[ev["phase"]])
        elif ev.get("event") == "command" and ev["phase"] in by_phase:
            by_phase[ev["phase"]]["commands"].append(" ".join(ev["argv"]))
        elif ev.get("event") == "phase_end" and ev.get("phase") in by_phase:
            by_phase[ev["phase"]]["outcome"] = ev["status"] + (f": {ev['reason'][:200]}" if ev.get("reason") else "")
    oob = []
    for h in sorted(ws.glob("reports/*-incident-handoff.json")):
        d = json.loads(h.read_text())
        repo_name = Path(d.get("repo") or h.stem).name
        for c in d.get("credentials_to_rotate", []):
            if isinstance(c, dict):
                where = f" in {c['file']}" + (f":{c['line']}" if c.get("line") else "") if c.get("file") else ""
                what = f"{c.get('kind') or c.get('credential') or 'a credential'}{where}"
            else:
                what = str(c)
            s = f"{repo_name}: rotate {what}"
            if s not in oob:
                oob.append(s)
    for p in sorted(ws.glob("reports/*-contain-plan.jsonl")):
        for x in _jsonl(p.read_text()):
            for o in (x.get("impact") or {}).get("out_of_band") or []:
                s = o if isinstance(o, str) else json.dumps(o)[:200]
                if s not in oob:
                    oob.append(s)
    oob.append("deploy the fix and containment branches; nothing here pushed or deployed them")
    first = r.events()[0]["ts"] if r.events() else None
    return {"run_id": r.run_id, "model": r.backend.describe() if r.backend else "none (code only)",
            "driver": "factory full-loop", "started": first, "finished": r.events()[-1]["ts"],
            "counts": counts, "steps": steps, "approvals_used": approvals, "refused_by_tools": refused,
            "would_ask": r.notes.get("would_ask", []), "deviations": r.notes.get("deviations", []),
            "branches": {n: _branches(p) for n, p in by_name.items()}, "out_of_band": oob}


def _narrative(r, ws, report):
    from factory import Gate, PhaseFailed
    facts = {k: report[k] for k in ("counts", "approvals_used", "refused_by_tools", "would_ask", "branches",
                                    "out_of_band")}
    facts["phases"] = [f"{s['step']}: {s['outcome']}" for s in report["steps"]]
    prompt = ("FACTS (JSON, from the audit logs and the run's trace)\n" + json.dumps(facts, indent=1)[:12000] +
              "\n\nWrite one short paragraph per section for the operator: what ran, what happened, what was "
              "refused and why, what still needs a person. Reply with exactly this JSON shape:\n" +
              json.dumps({"status": "success", "summary": "one sentence",
                          "sections": {k: "..." for k in REPORT_SECTIONS}}))

    def sections_gate(env):
        s = env["sections"]
        return [(k, isinstance(s.get(k), str) and len(s.get(k, "").strip()) > 20, "missing or too short")
                for k in REPORT_SECTIONS]
    narrative = None
    if r.backend is not None:
        try:
            env, _ = r.agent("narrative", "reporter", prompt=prompt, system=REPORTER_SYSTEM,
                             schema={"sections": "dict"}, gates=[Gate("sections", sections_gate)])
            narrative = env["sections"]
        except PhaseFailed as e:
            r.note("deviations", what="RUN-REPORT.md has no narrative", why=f"the reporter phase failed: {e.reason}")
    c = report["counts"]
    md = [f"# Run {report['run_id']}", "", f"Driver: {report['driver']}. Model: {report['model']}.", "",
          "| auto-safe applied | review applied | patches applied | contained |", "| --- | --- | --- | --- |",
          f"| {c['auto_safe_applied']} | {c['review_applied']} | {c['patches_applied']} | {c['contained']} |", ""]
    md += ["The counts above, and the lists under **Facts**, come from the audit logs and the run's trace. "
           + (f"The account in between was written by {report['model']} from those facts and isn't checked "
              "beyond its shape: where it disagrees with the facts, the facts are right." if narrative else
              "There is no written account: no agent backend, or the reporter phase failed."), ""]
    if narrative:
        for k in REPORT_SECTIONS:
            md += [f"## {k.replace('_', ' ').capitalize()}", "", narrative[k].strip(), ""]
    md += ["## Facts: refused by the tools", ""] + [f"- {x['lane']}: {x['item']}: {x['reason']}"
                                                   for x in report["refused_by_tools"]] + [""]
    md += ["## Facts: for a person to decide", ""] + [f"- {x['item']}: {x['why']}" for x in report["would_ask"]] + [""]
    md += ["## Facts: out of band", ""] + [f"- {x}" for x in report["out_of_band"]] + [""]
    md += ["## Facts: branches", ""] + [f"- {n}: {', '.join(b) or 'none'}" for n, b in report["branches"].items()] + [""]
    (ws / "RUN-REPORT.md").write_text("\n".join(md))
