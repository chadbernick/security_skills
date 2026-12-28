"""patch-bench: draft and verify fixes for a list of findings across repos and skills, and score each one.

Each request names a repo, a skill and a finding (or every finding matching it), and what should happen:
`verified` (a draft passes the skill's mkpatch --verify) or `not-draftable` (a gate or the plan refuses, so no
prompt is built). Nothing is applied: every patch is checked against the repo as it is. The scorecard
(patch-bench.json) has, per request, the outcome, the rounds and corrections it took, the tokens and the model
time; evals/patch-bench/score.py prints and compares scorecards. Verified isn't the same as right: read the diffs.
"""
from __future__ import annotations

import json
from pathlib import Path

from common import company, draft_verified, repo_gate, select_targets, skill_plan


def repos(ws: Path, cfg: dict) -> list[Path]:
    return company(ws)[1]


def run(r, ws: Path, cfg: dict) -> bool:
    from factory import Gate
    reports = ws / "reports"
    reports.mkdir(exist_ok=True)
    by_name = {p.name: p for p in company(ws)[1]}
    plans, gates, results = {}, {}, []
    for req in cfg["requests"]:
        rid, name, skill = req["id"], req["repo"], req["skill"]
        repo = by_name[name]
        res = {"id": rid, "repo": name, "skill": skill, "finding": req["finding"], "expected": req["expected"]}
        if name not in gates:
            gates[name] = repo_gate(r, name, repo, reports)
        if not gates[name]["open"]:
            res.update(outcome="not-draftable", why=gates[name]["why"])
        else:
            if (name, skill) not in plans:
                plans[(name, skill)] = skill_plan(r, name, repo, skill, reports)
            plan = plans[(name, skill)]
            sel = r.py(f"targets:{rid}", lambda: select_targets(plan, req["finding"], req.get("all_matching", False)))
            if not sel["ok"]:
                res.update(outcome="not-draftable", why=sel["why"])
            elif r.backend is None:
                res.update(outcome="failed", why="no agent backend configured (--agent none)")
            else:
                items = sel["items"]
                allowed = req.get("files") or sorted({i["file"] for i in items})
                out = draft_verified(r, name=name, repo=repo, skill=skill, items=items, allowed=allowed,
                                     reports=reports, key=rid, rounds=int(req.get("rounds", 3)), Gate=Gate)
                res.update(outcome=out["status"], targets=len(items), rounds=out["rounds"],
                           patch=out.get("patch"), files=out.get("files"), why=out.get("why", ""))
        results.append(res)
    events = r.events()
    for res in results:
        pre = f"draft:{res['repo']}:{res['id']}:"
        calls = [e for e in events if e.get("event") == "agent_call" and e.get("phase", "").startswith(pre)]
        res.update(model_calls=len(calls),
                   corrections=sum(1 for e in events if e.get("event") == "correction"
                                   and e.get("phase", "").startswith(pre)),
                   tokens=sum((e.get("usage") or {}).get("total_tokens", 0) for e in calls),
                   model_seconds=round(sum(e.get("duration_s", 0) for e in calls), 1),
                   ok=res["outcome"] == res["expected"])
    card = {"run_id": r.run_id, "model": r.backend.describe() if r.backend else "none (code only)",
            "results": results,
            "totals": {"requests": len(results), "as_expected": sum(1 for x in results if x["ok"]),
                       "verified": sum(1 for x in results if x["outcome"] == "verified"),
                       "draftable": sum(1 for x in results if x["expected"] == "verified"),
                       "model_calls": sum(x["model_calls"] for x in results),
                       "corrections": sum(x["corrections"] for x in results),
                       "tokens": sum(x["tokens"] for x in results),
                       "model_seconds": round(sum(x["model_seconds"] for x in results), 1)}}
    (ws / "patch-bench.json").write_text(json.dumps(card, indent=2) + "\n")
    t = card["totals"]
    return r.finish(t["as_expected"] == t["requests"],
                    f"{t['as_expected']}/{t['requests']} as expected, {t['verified']}/{t['draftable']} verified")
