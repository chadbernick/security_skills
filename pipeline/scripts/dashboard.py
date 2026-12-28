#!/usr/bin/env python3
"""sec-lab dashboard: one page per portfolio company, each showing its systems (the repos it configures),
the findings and remediation owner per system, and a Kanban-style board split by whether a finding is safe
for an agent to remediate or needs a human in the loop.

Reads only pipeline/state/<company>/scans/*.jsonl (written by `pipeline.py scan`) and each company's config
for its system list. It makes no network calls and changes nothing; it is a read-only view over state the
pipeline already wrote. Standard library only: inline CSS, no JavaScript, no external request, no build step
— open any file in a browser.

Output (under --out-dir, default pipeline/dashboard/)
  index.html              portfolio overview: every company, its totals, links to its pages
  <company-slug>.html     one company: systems, findings per system, remediation owner, autonomy tag
  <company-slug>-board.html   the same company's findings as a Kanban board: Agent-safe | Human-in-the-loop |
                              Remediated, grouped by system within each column

Usage
  dashboard.py build [--dir PORTFOLIO_DIR] [--company ONE_COMPANY_YAML]... [--out-dir DIR]
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

import importlib.util
import json


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pipeline = _load_module("seclab_pipeline", HERE / "pipeline.py")
containment = _load_module("seclab_containment_dash", HERE / "containment.py")


CONTAIN_OVERDUE_DAYS = 7  # a tourniquet older than this is overdue for its real fix (and the guard's revert)


def active_containments(name, now=None):
    """Containments recorded for this company (remediate.py contain) that are still in the work tree, each with its
    age in days and whether it's overdue for the real fix."""
    now = now or dt.datetime.now()
    d = pipeline.STATE_DIR / name / "containments"
    out = []
    for p in sorted(d.glob("*.jsonl")) if d.exists() else []:
        for line in p.read_text().splitlines():
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if containment.still_active(m.get("repo", ""), m):
                try:
                    m["age_days"] = max(0, (now - dt.datetime.fromisoformat(m.get("ts", ""))).days)
                except (TypeError, ValueError):
                    m["age_days"] = None
                m["overdue"] = m["age_days"] is not None and m["age_days"] > CONTAIN_OVERDUE_DAYS
                out.append(m)
    return sorted(out, key=lambda m: -(m.get("age_days") or 0))


def _contained(f, marks):
    """A finding that went away only because a containment removed what it was about (an MCP server's entry)."""
    file = (f.get("location") or "").rsplit(":", 1)[0]
    return any(m.get("kind") == "mcp" and m.get("file") == file and str(m.get("name")) in (f.get("message") or "")
               and Path(m.get("repo", "")).resolve() == Path(f.get("repo") or "").resolve() for m in marks)

VERSION = "0.2.0"
SEV_ORDER = pipeline.SEV_ORDER
SEV_COLOR = {"critical": "#c0392b", "high": "#e67e22", "medium": "#d4ac0d", "low": "#7f8c8d"}
SKILL_COLOR = {"cve-triage": "#2c3e50", "llm-app-hardening": "#8e44ad", "container-hardening": "#16a085",
               "web-app-hardening": "#2980b9", "pipeline": "#7f8c8d"}
AUTONOMY_LABEL = {"agent": "🤖 Agent-safe", "human": "🧑 Human-in-the-loop"}
AUTONOMY_COLOR = {"agent": "#27ae60", "human": "#8e44ad"}


def slugify(name):
    return re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "company"


def company_summary(cfg):
    """One company's dashboard data: current findings, resolved-since-previous, and a per-scan history."""
    name = cfg["name"]
    snapshots = pipeline.load_snapshots(name)
    if not snapshots:
        return {"name": name, "slug": slugify(name), "repos": cfg["repos"], "scanned": False, "current": [],
                "resolved": [], "new": [], "history": []}
    stamp, current = snapshots[-1]
    prev = snapshots[-2][1] if len(snapshots) >= 2 else None
    resolved, new = [], []
    if prev is not None:
        cur_keys = {pipeline.finding_key(f) for f in current}
        prev_keys = {pipeline.finding_key(f) for f in prev}
        resolved = [f for f in prev if pipeline.finding_key(f) not in cur_keys]
        new = [f for f in current if pipeline.finding_key(f) not in prev_keys]
    history = [{"stamp": s, "counts": _sev_counts(recs)} for s, recs in snapshots]
    marks = active_containments(name)
    held = [f for f in resolved if _contained(f, marks)]
    resolved = [f for f in resolved if not _contained(f, marks)]
    return {"name": name, "slug": slugify(name), "repos": cfg["repos"], "scanned": True, "last_scan": stamp,
            "current": current, "resolved": resolved, "new": new, "history": history, "scan_count": len(snapshots),
            "contained": marks, "contained_findings": held}


def _sev_counts(findings):
    return {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}


def _skill_counts(findings):
    out = {}
    for f in findings:
        out[f["skill"]] = out.get(f["skill"], 0) + 1
    return out


def _autonomy_counts(findings):
    return {"agent": sum(1 for f in findings if f.get("autonomy") == "agent"),
            "human": sum(1 for f in findings if f.get("autonomy") == "human")}


def group_by_system(summary):
    """Every configured repo ("system") gets a group, in config order, even with zero findings — a system
    with nothing open is a real and worth-showing result, not an omission."""
    groups = {r["path"]: {"path": r["path"], "notes": r.get("notes", ""), "findings": []} for r in summary["repos"]}
    for f in summary["current"]:
        groups.setdefault(f.get("repo", ""), {"path": f.get("repo", ""), "notes": "", "findings": []})
        groups[f.get("repo", "")]["findings"].append(f)
    for g in groups.values():
        g["findings"].sort(key=lambda f: (SEV_ORDER[f["severity"]], f["skill"]))
    return list(groups.values())


# ---------------------------------------------------------------- HTML rendering (no JS, inline CSS only)

def _esc(s):
    return html.escape(str(s if s is not None else ""))


def _bar(counts, total_width=300):
    total = sum(counts.values()) or 1
    spans = []
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        if n:
            w = max(2, round(total_width * n / total))
            spans.append(f'<span style="display:inline-block;height:14px;width:{w}px;'
                         f'background:{SEV_COLOR[sev]}" title="{sev}: {n}"></span>')
    return "".join(spans) or '<span style="color:#999">no findings</span>'


def _pill(text, color):
    return f'<span class="pill" style="background:{color}">{_esc(text)}</span>'


def _autonomy_pill(f):
    level = f.get("autonomy", "human")
    return (f'<span class="pill" style="background:{AUTONOMY_COLOR.get(level, "#888")}" '
           f'title="{_esc(f.get("autonomy_reason", ""))}">{AUTONOMY_LABEL.get(level, level)}</span>')


def _findings_table(findings, limit=None, caption="", show_autonomy=True):
    rows = findings[:limit] if limit else findings
    cols = ["Severity", "Skill", "Location", "Finding", "Owner"]
    if show_autonomy:
        cols.insert(4, "Remediation path")
    out = [f'<p class="small">{caption}</p>' if caption else "",
           "<table><tr>" + "".join(f"<th>{c}</th>" for c in cols) + "</tr>"]
    for f in rows:
        loc = f.get("package") or f.get("location", "")
        cells = [
            _pill(f["severity"], SEV_COLOR[f["severity"]]),
            _pill(f["skill"], SKILL_COLOR.get(f["skill"], "#555")),
            f'<span class="mono">{_esc(loc)}</span>',
            _esc(f.get("message", ""))[:220],
        ]
        if show_autonomy:
            cells.append(_autonomy_pill(f))
        cells.append(_esc(f.get("owner", "")))
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    if limit and len(findings) > limit:
        out.append(f'<tr><td colspan="{len(cols)}" class="small">+ {len(findings) - limit} more '
                   "(see the full report via `pipeline.py scan --format md`)</td></tr>")
    out.append("</table>")
    return "\n".join(out)


CSS = """
body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, Helvetica, Arial, sans-serif; color: #1b1f23;
       max-width: 1200px; margin: 2rem auto; padding: 0 1rem; background: #fafafa; }
h1 { font-size: 1.6rem; } h2 { font-size: 1.25rem; border-bottom: 2px solid #eee; padding-bottom: .25rem; }
h3 { font-size: 1.05rem; margin-top: 1.25rem; } h4 { font-size: .95rem; color: #444; margin: 1rem 0 .25rem; }
.card, .company, .system { background: #fff; border: 1px solid #e1e4e8; border-radius: 8px; padding: 1.1rem 1.4rem;
          margin-bottom: 1.2rem; }
table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }
th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid #eee; font-size: 13px; vertical-align: top; }
th { color: #555; font-weight: 600; }
.pill { color: #fff; border-radius: 10px; padding: 1px 8px; font-size: 11px; white-space: nowrap; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.small { color: #666; font-size: 12.5px; }
.warn { background: #fff8e1; border-left: 4px solid #e67e22; padding: .5rem .75rem; margin: .5rem 0; }
.good { background: #eafaf1; border-left: 4px solid #27ae60; padding: .5rem .75rem; margin: .5rem 0; }
details summary { cursor: pointer; color: #555; }
.header-counts span, .nav span { display: inline-block; margin-right: 1.2rem; }
.swatch { display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:4px; }
footer { color: #888; font-size: 12px; margin-top: 2rem; }
a { color: #2980b9; text-decoration: none; } a:hover { text-decoration: underline; }
.nav { margin: .5rem 0 1.5rem; }
.board { display: flex; gap: 1rem; align-items: flex-start; }
.board-col { flex: 1; min-width: 0; background: #f1f2f4; border-radius: 8px; padding: .75rem; }
.board-col h3 { margin-top: 0; }
.board-count { float: right; color: #666; font-weight: normal; font-size: .85em; }
.board-system { font-weight: 600; font-size: .85em; color: #555; margin: .75rem 0 .25rem; }
.board-card { background: #fff; border: 1px solid #e1e4e8; border-left: 4px solid #999; border-radius: 6px;
             padding: .5rem .6rem; margin-bottom: .5rem; font-size: 12.5px; }
.board-card .msg { margin-top: 3px; }
"""


def render_board(summary, cards_per_system=20):
    """Agent-safe | Human-in-the-loop | Remediated, each grouped by system, sorted by severity within."""
    current, resolved = summary["current"], summary["resolved"]
    columns = [("agent", "🤖 Agent-safe to remediate", [f for f in current if f.get("autonomy") == "agent"]),
               ("human", "🧑 Needs a human in the loop", [f for f in current if f.get("autonomy") == "human"]),
               ("resolved", f"✅ Remediated since {summary.get('history', [{}])[-2]['stamp'] if len(summary.get('history', [])) > 1 else 'the first scan'}", resolved)]
    parts = ['<div class="board">']
    for key, title, items in columns:
        by_system = {}
        for f in items:
            by_system.setdefault(f.get("repo", "(unknown system)"), []).append(f)
        parts.append(f'<div class="board-col"><h3>{_esc(title)} <span class="board-count">{len(items)}</span></h3>')
        if not items:
            parts.append('<p class="small">Nothing here.</p>')
        for repo, fs in sorted(by_system.items()):
            parts.append(f'<div class="board-system">{_esc(Path(repo).name or repo)}</div>')
            for f in fs[:cards_per_system]:
                border = SEV_COLOR.get(f["severity"], "#999") if key != "resolved" else "#27ae60"
                parts.append(
                    f'<div class="board-card" style="border-left-color:{border}">'
                    f'{_pill(f["severity"], SEV_COLOR[f["severity"]])} {_pill(f["skill"], SKILL_COLOR.get(f["skill"], "#555"))}'
                    f'<div class="msg">{_esc(f.get("message", ""))[:160]}</div>'
                    f'<div class="small mono">{_esc(f.get("package") or f.get("location", ""))}</div>'
                    f'<div class="small">{_esc(f.get("autonomy_reason", "")) if key != "resolved" else ""}</div>'
                    "</div>")
            if len(fs) > cards_per_system:
                parts.append(f'<p class="small">+ {len(fs) - cards_per_system} more in {_esc(Path(repo).name or repo)} '
                             "(see the system page for the full list)</p>")
        parts.append("</div>")
    marks = summary.get("contained") or []
    if marks:
        parts.append('<div class="board-col"><h3>🟡 Contained (temporary, not fixed) <span class="board-count">'
                     f'{len(marks)}</span></h3>')
        for m in marks:
            age = m.get("age_days")
            when = "age unknown" if age is None else f"contained {age} day(s) ago"
            parts.append(f'<div class="board-card" style="border-left-color:{"#c0392b" if m.get("overdue") else "#d4ac0d"}">'
                         f'{_pill("case " + str(m.get("case")), "#d4ac0d")} '
                         + (_pill(f"overdue: over {CONTAIN_OVERDUE_DAYS} days", "#c0392b") + " " if m.get("overdue") else "")
                         + f'<div class="msg">{_esc(m.get("kind"))} {_esc(m.get("name"))} disabled, {_esc(when)}</div>'
                         f'<div class="small mono">{_esc(Path(m.get("repo") or "").name)}/{_esc(m.get("file"))}'
                         f' @ {_esc(m.get("commit") or "uncommitted")}</div>'
                         + ('<div class="small">overdue: ship the real fix, then revert the containment commit</div>'
                            if m.get("overdue") else
                            '<div class="small">a tourniquet: the weakness is still open until it is fixed</div>')
                         + '</div>')
        parts.append("</div>")
    parts.append("</div>")
    return "\n".join(parts)


def render_company_page(summary):
    name = summary["name"]
    nav = f'<p class="nav"><a href="index.html">&larr; Portfolio</a> · <a href="{summary["slug"]}-board.html">Board view</a></p>'
    if not summary["scanned"]:
        systems = "".join(f"<li class='mono'>{_esc(r['path'])} — {_esc(r.get('notes',''))}</li>"
                          for r in summary["repos"])
        return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{_esc(name)}</title>"
               f"<style>{CSS}</style></head><body>{nav}<h1>{_esc(name)}</h1>"
               f"<p class='warn'>Not yet scanned. Configured systems:</p><ul>{systems}</ul>"
               "<p class='small'>Run <code>pipeline.py scan --company ...</code> to populate this.</p>"
               "</body></html>")

    counts = _sev_counts(summary["current"])
    auto = _autonomy_counts(summary["current"])
    skill_counts = _skill_counts(summary["current"])
    skill_badges = "".join(_pill(f"{s}: {n}", SKILL_COLOR.get(s, "#555")) + " "
                           for s, n in sorted(skill_counts.items(), key=lambda kv: -kv[1]))

    # nested f-strings with the same quote need Python 3.12; the suite supports 3.11
    agent_label, human_label = f"🤖 agent-safe: {auto['agent']}", f"🧑 human-in-the-loop: {auto['human']}"
    parts = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{_esc(name)}</title>"
            f"<style>{CSS}</style></head><body>{nav}", f"<h1>{_esc(name)}</h1>",
            f'<p class="small">Last scan: {_esc(summary["last_scan"])} · {summary["scan_count"]} scan(s) in '
            f'history · {len(summary["repos"])} system(s) configured</p>',
            f'<p>{_bar(counts)}</p>', f"<p>{skill_badges}</p>",
            f'<p>{_pill(agent_label, AUTONOMY_COLOR["agent"])} '
            f'{_pill(human_label, AUTONOMY_COLOR["human"])}</p>']

    if summary["resolved"]:
        parts.append(f'<div class="good"><strong>✅ {len(summary["resolved"])} finding(s) remediated</strong> '
                     "since the previous scan.</div>")
    if summary["new"]:
        parts.append(f'<div class="warn"><strong>🆕 {len(summary["new"])} new finding(s)</strong> '
                     "since the previous scan.</div>")

    parts.append("<h2>Systems</h2>")
    for sys_group in group_by_system(summary):
        sys_counts = _sev_counts(sys_group["findings"])
        sys_auto = _autonomy_counts(sys_group["findings"])
        label = Path(sys_group["path"]).name or sys_group["path"]
        parts.append('<div class="system">')
        parts.append(f'<h3>{_esc(label)} <span class="small">({len(sys_group["findings"])} open)</span></h3>')
        if sys_group["notes"]:
            parts.append(f'<p class="small">{_esc(sys_group["notes"])} — <span class="mono">{_esc(sys_group["path"])}</span></p>')
        else:
            parts.append(f'<p class="small mono">{_esc(sys_group["path"])}</p>')
        if sys_group["findings"]:
            agent_pill = _pill("🤖 " + str(sys_auto["agent"]), AUTONOMY_COLOR["agent"])
            human_pill = _pill("🧑 " + str(sys_auto["human"]), AUTONOMY_COLOR["human"])
            parts.append(f'<p>{_bar(sys_counts, 200)} &nbsp; {agent_pill} {human_pill}</p>')
            parts.append(_findings_table(sys_group["findings"], limit=40))
        else:
            parts.append('<p class="good">No open findings on this system.</p>')
        parts.append("</div>")

    if len(summary["history"]) > 1:
        parts.append("<h2>Scan history</h2><table><tr><th>Scan</th><th>Severity mix</th></tr>")
        for h in summary["history"]:
            parts.append(f'<tr><td class="mono">{_esc(h["stamp"])}</td><td>{_bar(h["counts"], 200)}</td></tr>')
        parts.append("</table>")
    parts.append("</body></html>")
    return "\n".join(parts)


def render_board_page(summary):
    name = summary["name"]
    nav = f'<p class="nav"><a href="index.html">&larr; Portfolio</a> · <a href="{summary["slug"]}.html">System view</a></p>'
    if not summary["scanned"]:
        return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{_esc(name)} board</title>"
               f"<style>{CSS}</style></head><body>{nav}<h1>{_esc(name)}: board</h1>"
               "<p class='warn'>Not yet scanned.</p></body></html>")
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{_esc(name)} board</title>"
           f"<style>{CSS}</style></head><body>{nav}<h1>{_esc(name)}: board</h1>"
           '<p class="small">Grouped by system. "Agent-safe" is a mechanical, low-behavioral-risk change an '
           "agent may draft and apply under CI; everything else needs a human to review before it ships. See "
           "each card's reason, and override per rule in the company's policy "
           '(<code>autonomy_overrides</code>).</p>'
           f"{render_board(summary)}</body></html>")


def render_index(summaries):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    total_current = [f for s in summaries if s["scanned"] for f in s["current"]]
    totals = _sev_counts(total_current)
    legend = "".join(f'<span><span class="swatch" style="background:{SEV_COLOR[s]}"></span>{s}: {totals[s]}</span>'
                     for s in SEV_ORDER)
    rows = []
    for s in summaries:
        if not s["scanned"]:
            rows.append(f'<tr><td><a href="{s["slug"]}.html">{_esc(s["name"])}</a></td>'
                       f'<td colspan="3" class="small">not yet scanned ({len(s["repos"])} system(s) configured)</td></tr>')
            continue
        c = _sev_counts(s["current"])
        a = _autonomy_counts(s["current"])
        pills = (_pill("🤖 " + str(a["agent"]), AUTONOMY_COLOR["agent"]) + " " +
                 _pill("🧑 " + str(a["human"]), AUTONOMY_COLOR["human"]))
        rows.append(
            f'<tr><td><a href="{s["slug"]}.html">{_esc(s["name"])}</a> '
            f'(<a href="{s["slug"]}-board.html">board</a>)</td>'
            f'<td>{len(s["repos"])}</td><td>{_bar(c, 180)}</td>'
            f'<td>{pills}</td></tr>')
    body = ("<table><tr><th>Company</th><th>Systems</th><th>Findings</th><th>Autonomy</th></tr>"
           + "".join(rows) + "</table>") if summaries else "<p>No companies configured under the portfolio directory.</p>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>sec-lab portfolio</title><style>{CSS}</style></head>
<body>
<h1>sec-lab portfolio</h1>
<p class="small">Generated {_esc(now)} by dashboard {VERSION}. Read-only view over
<code>pipeline/state/&lt;company&gt;/scans/*.jsonl</code>, written by <code>pipeline.py scan</code>.
No network calls, no changes made. A skill identifies and reports; nothing here applies a fix.</p>
<p class="header-counts">{legend}</p>
{body}
<footer>sec-lab · {len(summaries)} compan(y/ies) · skills: cve-triage, llm-app-hardening, container-hardening,
web-app-hardening</footer>
</body></html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("build")
    s.add_argument("--dir", default=str(ROOT / "portfolio"))
    s.add_argument("--company", action="append", default=[])
    s.add_argument("--out-dir", default=str(ROOT / "pipeline" / "dashboard"))
    a = ap.parse_args(argv)

    if a.cmd == "build":
        paths = [Path(c) for c in a.company] if a.company else sorted(Path(a.dir).glob("*.yaml"))
        if not paths:
            print(f"no company configs found under {a.dir}", file=sys.stderr)
        summaries = [company_summary(pipeline.load_company(p)) for p in paths]
        out_dir = Path(a.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "index.html").write_text(render_index(summaries))
        for s in summaries:
            (out_dir / f"{s['slug']}.html").write_text(render_company_page(s))
            (out_dir / f"{s['slug']}-board.html").write_text(render_board_page(s))
        print(f"wrote {out_dir}/ ({len(summaries)} companies, "
              f"{sum(len(s['current']) for s in summaries if s['scanned'])} open findings)", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
