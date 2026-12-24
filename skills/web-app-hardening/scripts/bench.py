#!/usr/bin/env python3
"""web-app-hardening bench: measure the scanners against intentionally vulnerable apps with documented weaknesses.

For each app in bench/expected.json it runs SCAN (and, with --tools, the vetted companion scanners) and SURFACE
on a local checkout, then reports, per documented weakness, which layer found it: scan.py alone, the surface map,
or a companion tool. Weaknesses marked 'agent' (authorization and business logic) can't be found by pattern
matching; they're counted separately, as the work the agent's triage stage must do. Known false positives are
checked so a fix can't silently regress. Read-only; no network unless --tools runs Semgrep's rule download.

Get the sources first (pinned commits are in bench/expected.json):
  git clone https://github.com/erev0s/VAmPI && git -C VAmPI checkout <commit>      (likewise crAPI, NodeGoat, DVGA)
NextShop, a small Next.js App Router + GraphQL app, is generated at run time by bench/nextjs_fixture.py and
scored separately because it's synthetic.

Usage
  bench.py --root DIR_WITH_CHECKOUTS [--tools] [--format md|json] [--out FILE] [--app NAME]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scan as S  # noqa: E402
import surface  # noqa: E402

EXPECTED = HERE.parent / "bench" / "expected.json"


def _where(w: str) -> tuple[str, int | None]:
    if ":" in w and w.rsplit(":", 1)[1].isdigit():
        f, ln = w.rsplit(":", 1)
        return f, int(ln)
    return w, None


def _hit(f: dict, det: str, file: str, line: int | None, window: int) -> bool:
    if not f["rule"].startswith(det):
        return False
    if f["file"] != file and not f["file"].endswith("/" + file):
        return False
    return line is None or abs(int(f["line"]) - line) <= window


def evaluate(app: str, spec: dict, root: Path, tools: bool, window: int, fps: list[dict]) -> dict:
    tmp = None
    if spec.get("synthetic"):
        # generated at run time (see bench/nextjs_fixture.py); never stored as files
        import importlib.util
        import tempfile
        mod_path = EXPECTED.parent / f"{spec['synthetic']}.py"
        mspec = importlib.util.spec_from_file_location(spec["synthetic"], mod_path)
        mod = importlib.util.module_from_spec(mspec)
        mspec.loader.exec_module(mod)
        tmp = tempfile.TemporaryDirectory(prefix="wah-bench-")
        repo = mod.write(Path(tmp.name))
    else:
        repo = root / app
    out = {"app": app, "items": [], "missing_checkout": not repo.exists(), "synthetic": bool(spec.get("synthetic"))}
    if not repo.exists():
        return out
    try:
        return _evaluate(app, spec, repo, tools, window, fps, out)
    finally:
        if tmp:
            tmp.cleanup()


def _evaluate(app: str, spec: dict, repo: Path, tools: bool, window: int, fps: list[dict], out: dict) -> dict:
    if out["synthetic"]:
        out["commit"], out["commit_matches"] = "generated", True
    else:
        try:
            head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                  text=True).stdout.strip()
        except OSError:
            head = ""
        out["commit"], out["commit_matches"] = head[:12], head == spec["commit"]
    findings, nfiles = S.scan([str(repo)])
    tool_findings, notes = [], []
    if tools:
        import wah_tools
        tool_findings, notes = wah_tools.run_all([str(repo)])
    sv = surface.survey(str(repo))
    gaps = {g["gap"] for g in sv["gaps"]}
    recon = sv["recon"]
    for it in spec["items"]:
        file, line = _where(it["where"])
        by = []
        for det in it["detect"]:
            if det == "agent":
                continue
            if det.startswith("surface:"):
                kind = det.split(":", 1)[1]
                if kind in gaps or any(r["kind"] == kind and (r["where"].split(":")[0] == file or not line) and
                                       (line is None or abs(int((r["where"].split(":") + ["0"])[1] or 0) - line) <= window)
                                       for r in recon):
                    by.append("surface")
                continue
            if any(_hit(f, det, file, line, window) for f in findings):
                by.append("scan.py")
            if any(_hit(f, det, file, line, window) for f in tool_findings):
                by.append(next(f["tag"].strip("[]") for f in tool_findings if _hit(f, det, file, line, window)))
        out["items"].append({**it, "found_by": sorted(set(by)),
                             "agent_only": it["detect"] == ["agent"] or (not by and "agent" in it["detect"])})
    still = [fp for fp in fps if fp["app"] == app and any(
        _hit(f, fp["rule"], *_where(fp["where"]), 0) for f in findings)]
    out.update({"files": nfiles, "findings": len(findings), "tool_findings": len(tool_findings),
                "by_rule": Counter(f["rule"] for f in findings).most_common(), "known_fp_present": still,
                "tool_notes": notes, "routes": len(sv["routes"]), "gaps": sorted(gaps)})
    return out


def summarize(results: list[dict], synthetic: bool = False) -> dict:
    """Totals over the real apps, or (synthetic=True) over the generated ones, which are never mixed in: their
    answer key was written by the same people as the scanner, so they show regressions, not recall."""
    tot = Counter()
    for r in results:
        if r.get("synthetic", False) != synthetic:
            continue
        for it in r.get("items", []):
            pattern = [d for d in it["detect"] if d != "agent"]
            if not pattern:
                tot["agent_only"] += 1
                continue
            tot["pattern_detectable"] += 1
            by = set(it["found_by"])
            tot["by_scan_py_or_surface"] += bool(by & {"scan.py", "surface"})
            tot["by_any"] += bool(by)
    return dict(tot)


def to_md(results: list[dict], summary: dict, tools: bool) -> str:
    L = ["# web-app-hardening benchmark", "", f"web-app-hardening {S.VERSION}; companion tools "
         f"{'on' if tools else 'off'}.", ""]
    pd = summary.get("pattern_detectable", 0) or 1
    L += [f"- Pattern-detectable weaknesses: {summary.get('pattern_detectable', 0)}. Found by scan.py or the surface map: "
          f"{summary.get('by_scan_py_or_surface', 0)} ({100 * summary.get('by_scan_py_or_surface', 0) // pd}%). "
          f"Found by any layer: {summary.get('by_any', 0)} ({100 * summary.get('by_any', 0) // pd}%).",
          f"- Authorization and logic weaknesses left for the agent's review: {summary.get('agent_only', 0)}."]
    syn = summarize(results, synthetic=True)
    if syn:
        sd = syn.get("pattern_detectable", 0) or 1
        L += [f"- Synthetic apps (scored separately; regression checks, not recall): "
              f"{syn.get('by_scan_py_or_surface', 0)} of {syn.get('pattern_detectable', 0)} found by scan.py or the "
              f"surface map ({100 * syn.get('by_scan_py_or_surface', 0) // sd}%), {syn.get('agent_only', 0)} for the "
              "agent."]
    L.append("")
    for r in results:
        if r.get("missing_checkout"):
            L += [f"## {r['app']}: checkout missing", ""]
            continue
        L += [f"## {r['app']} ({r['commit']}{'' if r['commit_matches'] else ', NOT the pinned commit'}"
              f"{', synthetic' if r.get('synthetic') else ''})", "",
              f"{r['files']} files, {r['findings']} scan.py findings, {r['tool_findings']} tool findings, "
              f"{r['routes']} routes; gaps: {', '.join(r['gaps']) or 'none'}.", "",
              "| Weakness | Where | Found by |", "| --- | --- | --- |"]
        for it in r["items"]:
            fb = ", ".join(it["found_by"]) or ("agent review" if it["agent_only"] else "**missed**")
            L.append(f"| {it['class']} | `{it['where']}` | {fb} |")
        if r["known_fp_present"]:
            L += ["", "Known false positives still reported: " + "; ".join(
                f"{fp['rule']} at `{fp['where']}`" for fp in r["known_fp_present"])]
        L += ["", "scan.py findings by rule: " + ", ".join(f"{k} ×{v}" for k, v in r["by_rule"]), ""]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True, help="folder with the app checkouts (VAmPI/, NodeGoat/, crAPI/)")
    ap.add_argument("--tools", action="store_true")
    ap.add_argument("--app", action="append")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    spec = json.loads(EXPECTED.read_text())
    apps = a.app or list(spec["apps"])
    results = [evaluate(n, spec["apps"][n], Path(a.root), a.tools, spec["window"], spec["known_false_positives"])
               for n in apps]
    summary = summarize(results)
    text = to_md(results, summary, a.tools) if a.format == "md" else json.dumps(
        {"summary": summary, "synthetic_summary": summarize(results, synthetic=True), "results": results}, indent=2,
        default=list) + "\n"
    if a.out:
        Path(a.out).write_text(text)
        print(f"wrote {a.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
