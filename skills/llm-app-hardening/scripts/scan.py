#!/usr/bin/env python3
"""llm-app-hardening scan: find the security weaknesses in an LLM, agent, RAG or MCP application's own code.

Read-only static analysis; it reads and reports, and changes nothing. Standard library only (Python 3.11+). It
opens no network connection unless you ask for the companion tools (--tools) or the dependency check (--deps);
--cve-triage reads cve-triage's saved scan instead of querying OSV.

How it reads a repo
  Once any file shows an LLM, agent or MCP signal (an SDK import, a manifest dependency, an MCP config), the whole
  repo is read, so tools in tools/*.py, prompts in prompts/*.md and MCP configs are covered even though they
  import no SDK. Tools are found by decorator (@tool, @function_tool, @mcp.tool, @agent.tool...), by constructor
  (Tool(func=...), StructuredTool, FunctionTool...), by JSON tool schema, by dispatch map, by BaseTool subclass,
  and in JS/TS (server.tool / registerTool, AI SDK tool({...}), LangChain.js). Each tool's handler is resolved
  across files, its model-facing parameters are compared with its schema, and the sink rules follow its
  arguments into the functions it calls (three levels, across modules).

Mappings: CWE, OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10) and OWASP Top 10 for Agentic Applications
2026 (ASI01-ASI10). Secrets are redacted in every output.

Usage
  scan.py --repo DIR [--format jsonl|md|sarif] [--out FILE] [--mode full|incident|pr] [--diff REF]
          [--baseline SCAN.jsonl] [--ignore FILE] [--fail-on SEV] [--include-tests] [--tools] [--deps]
          [--cve-triage CVE_SCAN.jsonl]
  scan.py --file agent.py
  scan.py suppress --scan S.jsonl --fingerprint FP --status accepted --reason ... --owner NAME --expires DATE
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lah_rules as R  # noqa: E402

VERSION = "0.9.1"
TEST_DIRS = {"tests", "test", "__tests__", "spec", "fixtures", "testdata", "evals", "integration_tests", "e2e",
             "test_data", "testing"}
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv", "env", "__pycache__",
             ".next", ".nuxt", ".svelte-kit", "bin", "obj", ".tox", ".mypy_cache", ".pytest_cache", "reports",
             "site-packages", ".cache", "coverage", ".turbo"} | TEST_DIRS
HIDDEN_OK = {".vscode", ".cursor", ".claude", ".gemini", ".continue", ".github", ".roo", ".kiro", ".windsurf",
             ".amazonq", ".clinerules"}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".json", ".md", ".txt", ".j2",
        ".jinja", ".jinja2", ".prompt", ".yaml", ".yml", ".mustache", ".hbs", ".toml", ".cfg", ".mdc")
DOTFILES = ("Pipfile", ".cursorrules", ".windsurfrules", ".clinerules")
MAX_BYTES = 1_500_000
INCIDENT_RULES = {"secret-in-prompt", "hardcoded-secret", "secret-in-mcp-config", "tool-no-authz",
                  "tool-identity-from-model", "tool-action-no-approval", "sql-string-built", "tool-command-exec",
                  "tool-code-exec", "tool-file-write", "path-join-unsafe", "unsafe-fetch-ssrf", "dangerous-agent-tool",
                  "llm-output-to-sink", "memory-unscoped", "mcp-server-unpinned", "mcp-remote-cleartext",
                  "mcp-overscoped", "mcp-auto-approve", "mcp-server-no-auth", "tool-poisoning", "model-remote-code",
                  "model-unsafe-load", "lethal-trifecta", "vector-query-unscoped", "vulnerable-dependency",
                  "mcp-localhost-rebinding", "model-endpoint-cleartext", "hidden-unicode", "rag-ingest-untrusted",
                  "agent-handoff-unguarded", "a2a-server-no-auth", "mcp-token-passthrough"}
SUPPRESSION_CHANGED = {"id": "suppression-file-changed", "cwe": "CWE-1188", "severity": "medium",
                       "cookbook": "triage", "owasp_llm": [], "owasp_agentic": [],
                       "message": "the pull request changes the suppression file; check that it isn't hiding its own "
                                  "findings"}
DEPS_RULE = {"id": "vulnerable-dependency", "cwe": "CWE-1395", "severity": "high", "cookbook": "dependencies",
             "owasp_llm": ["LLM03:2025"], "owasp_agentic": ["ASI04:2026"], "owasp": "", "owasp_api": None,
             "message": "a dependency version with a published advisory (LLM SDKs, agent frameworks and MCP "
                        "servers have had RCE and SSRF advisories)"}


def fingerprint(rule: str, rel: str, key: str) -> str:
    """Stable across line moves: rule, file and the finding's identity (tool and check, or normalized code)."""
    norm = re.sub(r"\s+", " ", str(key).strip())
    return hashlib.sha256(f"{rule}|{rel}|{norm}".encode()).hexdigest()[:16]


def number_repeats(findings):
    seen: dict = {}
    for f in sorted(findings, key=lambda f: (f["file"], f["line"])):
        k = f["fingerprint"]
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > 1:
            f["fingerprint"] = hashlib.sha256(f"{k}#{seen[k]}".encode()).hexdigest()[:16]
    return findings


def touched(f: dict, keep: set) -> bool:
    """Diff mode: the finding's line changed, or any line of its span (the tool function, so deleting an
    ownership check inside it counts), or, for file-scoped findings, anything in the file."""
    if f.get("scope") == "file":
        return bool(keep)
    lo, hi = f.get("span") or (f["line"], f["line"])
    return f["line"] in keep or any(lo <= n <= hi for n in keep)


def exposure_hint(rel: str, lang: str = "") -> str | None:
    return R.path_hint(rel)


# ============================================================ discovery

def iter_files(root: Path):
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in HIDDEN_OK))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if not fn.lower().endswith(EXTS) and fn not in DOTFILES:
                continue
            if p.is_symlink():
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p, os.path.relpath(p, root).replace(os.sep, "/")


def collect(target: str) -> R.Index:
    p = Path(target).resolve()
    root = p if p.is_dir() else p.parent
    files = list(iter_files(p))
    if p.is_file():
        files = [(p, p.name)]
    return R.build_index(root, files)


CODING_AGENT_RULES = {"prompt-injection-text", "hidden-unicode"}


def check_coding_agent_text(idx: R.Index) -> list[dict]:
    """In a repo with no LLM code, the one model that reads it is a coding agent (and any remediation agent):
    check its instruction files and the source for text aimed at it, and nothing else."""
    out = []
    for rel, text in idx.prompts.items():
        if R.INSTRUCTION_FILE.search(rel):
            out += [f for f in R.analyze_prompt(rel, text) if f["rule"] in CODING_AGENT_RULES]
    for rel in idx.py:
        out += R.analyze_hidden(rel, idx.py[rel][0])
    for rel in idx.js:
        out += R.analyze_hidden(rel, idx.js[rel][0])
    return out


def check(idx: R.Index) -> list[dict]:
    out = []
    if not idx.llm_signal:
        out = check_coding_agent_text(idx)
        for f in out:
            f["fingerprint"] = fingerprint(f["rule"], f["file"], f.pop("_key", ""))
            f.update(R.remediation(idx, f))
        return number_repeats(out)
    for rel, ln, msg in idx.errors:
        out.append(R.Finding("parse-error", rel, ln, f"could not parse: {msg}", key="parse"))
    for rel in idx.py:
        out += R.analyze_python(idx, rel) + R.analyze_hidden(rel, idx.py[rel][0])
    for rel in idx.js:
        out += R.analyze_js(idx, rel) + R.analyze_js_agents(idx, rel) + R.analyze_hidden(rel, idx.js[rel][0])
    for rel, text in idx.prompts.items():
        out += R.analyze_prompt(rel, text)
    for rel, text in idx.corpus.items():
        out += R.analyze_corpus(rel, text)
    for rel, text in idx.other.items():
        out += R.analyze_other(rel, text)
    for rel, (text, doc) in idx.mcp_configs.items():
        out += R.analyze_mcp_config(rel, text, doc) + R.analyze_hidden(rel, text, strict=True)
    for row in R.trifecta(idx, out):
        if row["complete"]:
            f, ln = row["where"].rsplit(":", 1)
            legs = row["legs"]
            out.append(R.Finding("lethal-trifecta", f, int(ln),
                                 f"agent '{row['agent']}' combines private data ({', '.join(legs['private_data'][:3])}),"
                                 f" untrusted content ({', '.join(legs['untrusted_input'][:3])}) and a way to send "
                                 f"data out ({', '.join(legs['exfil'][:3])}). One poisoned page, email or document "
                                 "can make it read the private data and send it. Break a leg: split the tools across "
                                 "agents, put a human in front of the outbound step, or allowlist where it can send",
                                 key=f"trifecta|{row['agent']}", scope="file", legs=legs))
    out += R.handoff_findings(idx, out)
    for f in out:
        f["fingerprint"] = fingerprint(f["rule"], f["file"], f.pop("_key", ""))
        f.update(R.remediation(idx, f))
    return number_repeats(out)


def scan(targets, only=None):
    findings, n, idxs = [], 0, []
    for t in targets:
        idx = collect(t)
        idxs.append(idx)
        n += idx.files if idx.llm_signal else 0
        fs = check(idx)
        if only is not None:
            fs = [f for f in fs if touched(f, only.get(str((idx.root / f["file"]).resolve()), set()))]
        findings += fs
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return findings, n, idxs


# ============================================================ output

def to_md(findings, scanned, targets, notes=()) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ = [f for f in findings if not f.get("suppressed")]
    sup = [f for f in findings if f.get("suppressed")]
    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in SEV_ORDER}
    out = ["# LLM app hardening scan", "",
           f"Generated {now} by llm-app-hardening {VERSION}. Read {scanned} file(s) in "
           f"{', '.join(Path(t).name for t in targets)}.",
           "Static analysis: every finding is a lead to confirm in context. Nothing was run, and secret values are "
           "redacted.", ""]
    out += [f"> {n}" for n in notes] + ([""] if notes else [])
    out += ["| Severity | Open |", "| --- | --- |"]
    out += [f"| {SEV_EMOJI[s]} {s} | {counts[s]} |" for s in reversed(list(SEV_ORDER)) if counts[s]]
    out += ["", "| Severity | Rule | OWASP LLM 2025 | Agentic 2026 | CWE | Location | Finding |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    for f in open_:
        out.append(f"| {SEV_EMOJI[f['severity']]} {f['severity']} | {f['rule']} | {', '.join(f.get('owasp_llm') or [])} | "
                   f"{', '.join(f.get('owasp_agentic') or [])} | {f.get('cwe') or ''} | `{f['file']}:{f['line']}` | "
                   f"{(f['message'] + (' **new**' if f.get('new') else '')).replace('|', chr(92) + '|')} |")
    if sup:
        out += ["", f"## Suppressed ({len(sup)})", "", "| Rule | Location | Status | Owner | Until | Reason |",
                "| --- | --- | --- | --- | --- | --- |"]
        for f in sup:
            s = f["suppressed"]
            out.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {s['status']} | {s['owner']} | {s['expires']} | "
                       f"{str(s['reason']).replace('|', '/')} |")
    out += ["", "## Raw findings", "", "```jsonl"] + [json.dumps(f) for f in findings] + ["```", ""]
    return "\n".join(out)


def breaches(findings, level):
    return [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[level] and not f.get("suppressed")
            and f.get("new", True)]


def all_rule_meta() -> list[dict]:
    meta = [{"id": k, "cwe": v["cwe"], "severity": v["severity"], "cookbook": v["cookbook"], "message": v["title"],
             "owasp_llm": v["owasp_llm"], "owasp_agentic": v["owasp_agentic"]} for k, v in R.RULES.items()]
    return meta + [SUPPRESSION_CHANGED, DEPS_RULE]


ALL_RULE_META = all_rule_meta()


def suppress_main(argv) -> int:
    import lah_ci
    ap = argparse.ArgumentParser(prog="scan.py suppress", description="record a reviewed finding in the suppression "
                                 "file, with a named owner and an expiry inside the policy limit")
    ap.add_argument("--scan", required=True)
    ap.add_argument("--fingerprint", required=True)
    ap.add_argument("--status", required=True, choices=lah_ci.STATUSES)
    ap.add_argument("--reason", required=True)
    ap.add_argument("--owner", required=True, help="the named person accountable for this, never a team alias")
    ap.add_argument("--expires", required=True, help="YYYY-MM-DD; critical 30, high 90, medium 180, low 365 days max")
    ap.add_argument("--evidence", help="file:line of the control (required for mitigated and false_positive)")
    ap.add_argument("--repo")
    ap.add_argument("--ignore-file", default=lah_ci.IGNORE_NAME)
    a = ap.parse_args(argv)
    e = lah_ci.add_suppression(a.ignore_file, a.scan, a.fingerprint, a.status, a.reason, a.owner, a.expires,
                               a.evidence, a.repo)
    print(f"recorded {e['status']} for {e['rule']} at {e['file']}:{e['line']} until {e['expires']} in {a.ignore_file}")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["suppress"]:
        return suppress_main(argv[1:])
    import lah_ci
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--format", choices=["jsonl", "md", "sarif"], default="jsonl")
    ap.add_argument("--out")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests/, fixtures/, evals/ ...")
    ap.add_argument("--mode", choices=["full", "incident", "pr"], default="full",
                    help="incident: the classes an attacker turns into data theft or code execution first, high and "
                         "critical; pr: changed lines only (needs --diff), fails on high by default")
    ap.add_argument("--diff", metavar="GIT_REF")
    ap.add_argument("--baseline", metavar="SCAN_JSONL")
    ap.add_argument("--ignore", metavar="FILE", help=f"suppression file (default: {lah_ci.IGNORE_NAME} in each repo)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER))
    ap.add_argument("--tools", action="store_true", help="also run the vetted companion scanners (tools.py doctor)")
    ap.add_argument("--deps", action="store_true", help="also check lockfiles against OSV.dev and CISA KEV (sends "
                                                        "package names and versions, never source)")
    ap.add_argument("--cve-triage", metavar="SCAN_JSONL", help="cve-triage's scan records for the same repo: "
                    "dependency findings take its priority, KEV, EPSS and fixed versions, and OSV isn't queried "
                    "(local files only)")
    ap.add_argument("--version", action="version", version=f"llm-app-hardening {VERSION}")
    a = ap.parse_args(argv)
    targets = a.repo + a.file
    if not targets:
        ap.error("give --repo DIR or --file FILE")
    if a.mode == "pr" and not a.diff:
        ap.error("--mode pr needs --diff GIT_REF (for example --diff origin/main...HEAD)")
    if a.include_tests:
        SKIP_DIRS.difference_update(TEST_DIRS)
    notes, only = [], None
    if a.diff:
        only = {}
        for r in a.repo:
            only.update(lah_ci.changed_lines(r, a.diff))
        notes.append(f"Diff mode: only findings on lines changed in `{a.diff}` ({len(only)} file(s)); a finding in a "
                     "tool counts when any line of the tool function changed.")
    findings, scanned, idxs = scan(targets, only)
    for idx in idxs:
        if not idx.llm_signal:
            notes.append(f"No LLM, agent or MCP code found in {idx.root.name} (no SDK import, manifest dependency or "
                         "MCP config): only coding-agent instruction files and hidden Unicode were checked.")
        else:
            notes.append(f"{idx.root.name}: {len(idx.tools)} tool(s), {len(idx.prompts)} prompt file(s), "
                         f"{len(idx.mcp_configs)} MCP config(s); signals at {', '.join(idx.llm_signal[:3])}"
                         + (" …" if len(idx.llm_signal) > 3 else ""))
    if a.diff:
        for r in a.repo:
            ig = str((Path(r) / lah_ci.IGNORE_NAME).resolve())
            if ig in only:
                m = SUPPRESSION_CHANGED
                findings.insert(0, {"rule": m["id"], "severity": m["severity"], "cwe": m["cwe"], "owasp_llm": [],
                                    "owasp_agentic": [], "file": lah_ci.IGNORE_NAME, "line": 1,
                                    "message": m["message"], "cookbook": "triage", "snippet": "", "tag": "[lah]",
                                    "fingerprint": fingerprint(m["id"], lah_ci.IGNORE_NAME, "")})
    if a.tools:
        import lah_tools
        extra, tool_notes = lah_tools.run_all(a.repo, only)
        before = len(findings) + len(extra)
        findings = lah_tools.merge_duplicates(findings + extra)
        notes += tool_notes
        if before > len(findings):
            notes.append(f"{before - len(findings)} duplicate finding(s) merged (same CWE within 2 lines, different "
                         "scanners; see also_found_by)")
    if a.deps or a.cve_triage:
        import deps
        if a.deps and a.cve_triage:
            notes.append("--cve-triage given: dependency findings come from cve-triage; the OSV check (--deps) "
                         "didn't run")
        for r in a.repo:
            try:
                dfs, dnotes = deps.from_cve_triage(Path(r), a.cve_triage) if a.cve_triage else deps.check(Path(r))
            except OSError as e:
                notes.append(f"dependency check failed for {Path(r).name}: OSV.dev unreachable ({type(e).__name__})")
                continue
            if only is not None:
                root = Path(r).resolve()
                dfs = [f for f in dfs if touched(f, only.get(str((root / f["file"]).resolve()), set()))]
            findings += dfs
            notes += dnotes
    min_sev = "high" if a.mode == "incident" and SEV_ORDER[a.min_severity] < SEV_ORDER["high"] else a.min_severity
    if a.mode == "incident":
        findings = [f for f in findings if f["rule"] in INCIDENT_RULES or f.get("tag") not in ("[lah]",)]
        notes.append("Incident mode: only the classes an attacker turns into data theft, code execution or actions "
                     "first, high and critical. For containment, see cookbook/under-attack.md; for the "
                     "incident-response case, report.py --incident-handoff FILE.")
    findings = [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[min_sev]]
    entries = []
    if a.ignore:
        entries = lah_ci.load_ignore(a.ignore)
    else:
        for r in a.repo:
            entries += lah_ci.load_ignore(Path(r) / lah_ci.IGNORE_NAME)
    for w in lah_ci.apply_ignore(findings, entries):
        print(f"warn: {w}", file=sys.stderr)
    if a.baseline:
        c = lah_ci.apply_baseline(findings, a.baseline)
        notes.append(f"Against the baseline: {c['new']} new, {c['known']} already known, {c['resolved']} resolved.")
    findings.sort(key=lambda f: (f.get("suppressed") is not None, -SEV_ORDER[f["severity"]], f["file"], f["line"]))
    if a.format == "md":
        text = to_md(findings, scanned, targets, notes)
    elif a.format == "sarif":
        text = lah_ci.to_sarif(findings, ALL_RULE_META, VERSION)
    else:
        text = "\n".join(json.dumps(f) for f in findings) + ("\n" if findings else "")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text)
        print(f"wrote {a.out} ({len(findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for n in notes:
        print(f"info: {n}", file=sys.stderr)
    print(f"info: {len(findings)} findings in {scanned} file(s)", file=sys.stderr)
    fail_on = a.fail_on or ("high" if a.mode == "pr" else None)
    if fail_on:
        b = breaches(findings, fail_on)
        if b:
            print(f"FAIL: {len(b)} open finding(s) at or above {fail_on}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
