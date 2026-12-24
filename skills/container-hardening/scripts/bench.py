#!/usr/bin/env python3
"""container-hardening bench: measure the scanner and the surface map against repos with documented weaknesses.

For each app in bench/expected.json it runs SCAN and SURFACE on a local checkout at the pinned commit and
reports, per documented weakness, which layer found it: scan.py, the surface map (exposure, blast radius,
chains), a companion tool (with --tools), or nobody. Items marked 'agent' need something a manifest doesn't
show (the contents of a built image, a registry without auth); they're counted separately as the agent's work.
Known false positives are checked so a fix can't silently regress, and the synthetic ShopStack fixture's safe
twins must produce no finding of the class they mirror. Read-only; no network unless --tools.

Get the sources first:
  git clone https://github.com/madhuakula/kubernetes-goat && git -C kubernetes-goat checkout <commit>
  git clone https://github.com/OWASP/crAPI && git -C crAPI checkout <commit>
ShopStack is generated at run time by bench/shopstack_fixture.py.

Usage
  bench.py --root DIR_WITH_CHECKOUTS [--tools] [--format md|json] [--out FILE] [--app NAME]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scan as S  # noqa: E402
import surface  # noqa: E402

EXPECTED = HERE.parent / "bench" / "expected.json"


def _where(w: str):
    if ":" in w and w.rsplit(":", 1)[1].isdigit():
        f, ln = w.rsplit(":", 1)
        return f, int(ln)
    return w, None


def _hit(f, det, file, line, window):
    if not f["rule"].startswith(det):
        return False
    if f["file"] != file:
        return False
    if line is None:
        return True
    lo, hi = f.get("span") or (f["line"], f["line"])
    return abs(int(f["line"]) - line) <= window or (f.get("tag") != "[ch]" and lo <= line <= hi)


def _surface_hit(surf, det: str) -> bool:
    """surface:<field>:<workload>=<value>, e.g. surface:blast_radius:Deployment/shop/api=host,
    surface:chain:CronJob/shop/worker=cluster."""
    _, field, rest = det.split(":", 2)
    wl, _, val = rest.rpartition("=")
    if field == "chain":
        return any(c["workload"] == wl and c["blast_radius"] == val for c in surf["chains"])
    return any(r["workload"] == wl and str(r.get(field)) == val for r in surf["workloads"])


def evaluate(app: str, spec: dict, root: Path, tools: bool, window: int, fps: list[dict]) -> dict:
    tmp = None
    if spec.get("synthetic"):
        mod_path = EXPECTED.parent / f"{spec['synthetic']}.py"
        mspec = importlib.util.spec_from_file_location(spec["synthetic"], mod_path)
        mod = importlib.util.module_from_spec(mspec)
        mspec.loader.exec_module(mod)
        tmp = tempfile.TemporaryDirectory(prefix="ch-bench-")
        repo = mod.write(Path(tmp.name))
    else:
        repo = root / app
        if not repo.is_dir():
            return {"app": app, "error": f"no checkout at {repo}"}
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if spec.get("commit") and head != spec["commit"]:
            return {"app": app, "error": f"{repo} is at {head[:12]}, expected {spec['commit'][:12]}"}
    try:
        inv = S.collect(str(repo))
        findings = S.check(inv)
        if tools:
            import ch_tools
            extra, _ = ch_tools.run_all([str(repo)], None, tools=True, invs=[inv])
            findings = ch_tools.merge_duplicates(findings + extra)
        surf = surface.posture(str(repo), findings)
        rows = []
        for it in spec["items"]:
            file, line = _where(it["where"])
            found_by = None
            for det in it["detect"]:
                if det == "agent":
                    continue
                if det.startswith("surface:"):
                    if _surface_hit(surf, det):
                        found_by = "surface.py"
                        break
                    continue
                if any(_hit(f, det, file, line, window) for f in findings):
                    found_by = "scan.py" if ":" not in det else det.split(":")[0]
                    break
            agent = it["detect"] == ["agent"]
            rows.append({"id": it["id"], "class": it["class"], "where": it["where"],
                         "found_by": found_by or ("agent" if agent else None), "agent_only": agent})
        fp_hits = []
        for fp in fps:
            if fp.get("app") != app:
                continue
            file, line = _where(fp["where"])
            if any(_hit(f, fp["rule"], file, line, 0) for f in findings):
                fp_hits.append(fp)
        twins = []
        for tw in spec.get("twins", []):
            hits = [f for f in findings if f["file"] == tw["file"] and any(f["rule"].startswith(r) for r in tw["rules"])
                    and (not tw.get("workload") or f.get("workload") == tw["workload"])]
            twins.append({"file": tw["file"], "rules": tw["rules"], "workload": tw.get("workload"),
                          "false_positives": [f"{f['rule']}:{f['line']}" for f in hits]})
        return {"app": app, "rows": rows, "fp": fp_hits, "twins": twins, "findings": len(findings),
                "chains": len(surf["chains"]), "synthetic": bool(spec.get("synthetic"))}
    finally:
        if tmp:
            tmp.cleanup()


def summarize(results):
    real = [r for r in results if "rows" in r and not r["synthetic"]]
    det = [x for r in real for x in r["rows"] if not x["agent_only"]]
    return {"detectable": len(det), "found": sum(1 for x in det if x["found_by"] and x["found_by"] != "agent"),
            "agent_only": sum(1 for r in real for x in r["rows"] if x["agent_only"]),
            "known_fp_regressions": sum(len(r["fp"]) for r in results if "fp" in r),
            "twin_false_positives": sum(len(t["false_positives"]) for r in results for t in r.get("twins", []))}


def to_md(results, s) -> str:
    L = ["# container-hardening benchmark", "",
         f"Real apps: SCAN plus SURFACE find **{s['found']} of {s['detectable']}** documented weaknesses a manifest "
         f"shows; {s['agent_only']} more are for the agent. Known false positives back: {s['known_fp_regressions']}. "
         f"False positives on safe twins: {s['twin_false_positives']}.", ""]
    for r in results:
        if "error" in r:
            L += [f"## {r['app']}", "", f"skipped: {r['error']}", ""]
            continue
        det = [x for x in r["rows"] if not x["agent_only"]]
        hit = sum(1 for x in det if x["found_by"] and x["found_by"] != "agent")
        L += [f"## {r['app']}{' (synthetic)' if r['synthetic'] else ''}: {hit}/{len(det)}", "",
              f"{r['findings']} findings, {r['chains']} escape chain(s).", "",
              "| Weakness | Where | Found by |", "| --- | --- | --- |"]
        L += [f"| {x['class']} | `{x['where']}` | {x['found_by'] or '**missed**'} |" for x in r["rows"]]
        for t in r.get("twins", []):
            L.append(f"| safe twin: no {', '.join(t['rules'])} | `{t['file']}` | "
                     f"{'clean' if not t['false_positives'] else '**FP** ' + ', '.join(t['false_positives'])} |")
        L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--tools", action="store_true")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    ap.add_argument("--app")
    a = ap.parse_args(argv)
    exp = json.loads(EXPECTED.read_text())
    results = [evaluate(n, s, Path(a.root).expanduser(), a.tools, exp.get("window", 2), exp.get("known_false_positives", []))
               for n, s in exp["apps"].items() if not a.app or n == a.app]
    s = summarize(results)
    text = json.dumps({"summary": s, "results": results}, indent=2) + "\n" if a.format == "json" else to_md(results, s)
    if a.out:
        Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    missed = [x for r in results for x in r.get("rows", []) if not x["found_by"]]
    return 1 if (s["known_fp_regressions"] or s["twin_false_positives"] or missed and a.app) else 0


if __name__ == "__main__":
    sys.exit(main())
