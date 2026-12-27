#!/usr/bin/env python3
"""pq-migrate bench: measure the scanner against repos with documented classical choices.

For each app in bench/expected.json it runs the scanner and reports, per documented weakness, whether a finding
of the expected rule landed on that file and line, and (when the item pins one) whether it landed in the expected
remediation lane. Every safe twin must produce no finding of the class it mirrors, and known false positives are
checked so a fix can't silently regress. The synthetic pqc-fixture is written at run time by
bench/pqc_fixture.py. Read-only; no network.

Usage
  bench.py [--root DIR_WITH_CHECKOUTS] [--format md|json] [--out FILE] [--app NAME]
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

EXPECTED = HERE.parent / "bench" / "expected.json"


def lane(f: dict) -> str:
    if f.get("autonomy") == "agent":
        return "auto-safe"
    return {"deterministic": "review", "agent": "human-draft"}.get(f.get("draft"), "human-none")


def _where(w: str):
    if ":" in w and w.rsplit(":", 1)[1].isdigit():
        f, ln = w.rsplit(":", 1)
        return f, int(ln)
    return w, None


def _hit(f, rule, file, line, window):
    return f["rule"] == rule and f["file"] == file and (line is None or abs(int(f["line"]) - line) <= window)


def load_synthetic(name: str):
    spec = importlib.util.spec_from_file_location(name, EXPECTED.parent / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def evaluate(app: str, spec: dict, root: Path | None, window: int, fps: list[dict]) -> dict:
    tmp = None
    if spec.get("synthetic"):
        tmp = tempfile.TemporaryDirectory(prefix="pqm-bench-")
        repo = load_synthetic(spec["synthetic"]).write(Path(tmp.name))
    else:
        if root is None:
            return {"app": app, "error": "no --root given"}
        repo = root / app
        if not repo.is_dir():
            return {"app": app, "error": f"no checkout at {repo}"}
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                              text=True).stdout.strip()
        if spec.get("commit") and head != spec["commit"]:
            return {"app": app, "error": f"{repo} is at {head[:12]}, expected {spec['commit'][:12]}"}
    try:
        findings = S.check(S.collect(str(repo)))
        rows = []
        for it in spec["items"]:
            file, line = _where(it["where"])
            hits = [f for f in findings if any(_hit(f, d, file, line, window) for d in it["detect"])]
            row = {"id": it["id"], "class": it["class"], "where": it["where"], "found": bool(hits)}
            if it.get("lane"):
                got = lane(hits[0]) if hits else None
                row.update(lane=it["lane"], lane_got=got, lane_ok=got == it["lane"])
            rows.append(row)
        fp_hits = [fp for fp in fps if fp.get("app") == app and
                   any(_hit(f, fp["rule"], *_where(fp["where"]), 0) for f in findings)]
        twins = []
        for tw in spec.get("twins", []):
            bad = [f"{f['rule']}:{f['line']}" for f in findings if f["file"] == tw["file"] and f["rule"] in tw["rules"]]
            twins.append({"file": tw["file"], "rules": tw["rules"], "false_positives": bad})
        return {"app": app, "rows": rows, "fp": fp_hits, "twins": twins, "findings": len(findings),
                "synthetic": bool(spec.get("synthetic"))}
    finally:
        if tmp:
            tmp.cleanup()


def summarize(results):
    rows = [x for r in results if "rows" in r for x in r["rows"]]
    return {"items": len(rows), "found": sum(1 for x in rows if x["found"]),
            "lane_checks": sum(1 for x in rows if "lane" in x),
            "lane_wrong": sum(1 for x in rows if "lane" in x and not x["lane_ok"]),
            "known_fp_regressions": sum(len(r["fp"]) for r in results if "fp" in r),
            "twin_false_positives": sum(len(t["false_positives"]) for r in results for t in r.get("twins", []))}


def to_md(results, s) -> str:
    L = ["# pq-migrate benchmark", "",
         f"The scanner finds **{s['found']} of {s['items']}** documented classical choices. Lanes right: "
         f"{s['lane_checks'] - s['lane_wrong']} of {s['lane_checks']}. False positives on safe twins: "
         f"{s['twin_false_positives']}. Known false positives back: {s['known_fp_regressions']}.", ""]
    for r in results:
        if "error" in r:
            L += [f"## {r['app']}", "", f"skipped: {r['error']}", ""]
            continue
        hit = sum(1 for x in r["rows"] if x["found"])
        L += [f"## {r['app']}{' (synthetic)' if r['synthetic'] else ''}: {hit}/{len(r['rows'])}", "",
              f"{r['findings']} findings.", "", "| Weakness | Where | Found | Lane |", "| --- | --- | --- | --- |"]
        for x in r["rows"]:
            ln = "" if "lane" not in x else (x["lane"] if x["lane_ok"] else f"**{x['lane_got']}** (want {x['lane']})")
            L.append(f"| {x['class']} | `{x['where']}` | {'yes' if x['found'] else '**missed**'} | {ln} |")
        for t in r["twins"]:
            L.append(f"| safe twin: no {', '.join(t['rules'])} | `{t['file']}` | "
                     f"{'clean' if not t['false_positives'] else '**FP** ' + ', '.join(t['false_positives'])} | |")
        L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    ap.add_argument("--app")
    a = ap.parse_args(argv)
    exp = json.loads(EXPECTED.read_text())
    root = Path(a.root).expanduser() if a.root else None
    results = [evaluate(n, s, root, exp.get("window", 0), exp.get("known_false_positives", []))
               for n, s in exp["apps"].items() if not a.app or n == a.app]
    s = summarize(results)
    text = json.dumps({"summary": s, "results": results}, indent=2) + "\n" if a.format == "json" else to_md(results, s)
    if a.out:
        Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    missed = s["items"] - s["found"]
    return 1 if (missed or s["lane_wrong"] or s["twin_false_positives"] or s["known_fp_regressions"]) else 0


if __name__ == "__main__":
    sys.exit(main())
