#!/usr/bin/env python3
"""web-app-hardening scan: find common web-application security weaknesses in source code.

Read-only static analysis across PHP, Python, JavaScript/TypeScript (Node, React, Angular, Next.js), Java and
server-side templates (EJS, Handlebars, Pug, Twig, Jinja/Nunjucks, JSP). Each finding maps to the OWASP Top 10
(2021), a CWE, and the OWASP API Security Top 10 (2023) where one applies. It reads and reports; it changes
nothing. Standard library only.

This is a line-oriented pattern scan: broad and fast, lower precision than a data-flow analyzer. Comments are
removed by a small per-language lexer first (strings are kept, so a '/*' inside a string doesn't hide code).
Every finding is tagged [regex] and needs review in context. Lines that show a guard on the same line (a prepared
statement, an escape call) are skipped to cut noise. Secret values are redacted from every snippet.

Usage
  scan.py --repo DIR [--repo DIR2] [--format jsonl|md] [--out FILE] [--min-severity low|medium|high|critical]
  scan.py --file app.php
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

VERSION = "0.6.0"
TEST_DIRS = {"tests", "test", "__tests__", "spec", "fixtures"}
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv", "__pycache__",
             ".next", ".nuxt", ".angular", "bin", "obj", ".tox", "reports", "runs", "logs", "coverage"} | TEST_DIRS
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
R = re.I

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wah_rules import (RULES, SUPERSEDES, FILE_RULES, LANG_BY_EXT, lang_for, TAINT_SOURCES,  # noqa: E402,F401
                       SANITIZERS, CANON_INPUT, ASSIGN, FILE_RULE_META, SQL_VAR_RULE, BSON_RULE, GQL_PY_ARGS,
                       JS_ACTION_ARGS, remediation)


# ---- secret redaction ------------------------------------------------------------------------------------------

SECRET_RULES = {"hardcoded-secret", "jwt-hardcoded-secret", "private-key-in-source", "client-exposed-secret"}
STRLIT = re.compile(r"([\"'`])(?:\\.|(?!\1).)*\1")
SECRET_NAME = r"(secret|token|passw(or)?d|passwd|pwd|api[_-]?key|private[_-]?key|signing[_-]?key|credential|auth[_-]?key)"
SECRET_ASSIGN = re.compile(r"(?P<lhs>" + SECRET_NAME + r"\w*[\"']?\s*[:=]>?\s*)(?P<q>[\"'`])(?:\\.|(?!(?P=q)).)*(?P=q)", R)
TOKEN_FORMATS = re.compile(
    r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk_(live|test)_[A-Za-z0-9]{10,}|"
    r"\bAIza[0-9A-Za-z_-]{30,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
REDACTED = "[REDACTED]"


def redact(rule_id: str, line: str, secret_line: bool = False) -> str:
    """The snippet for a finding, with secret values removed.

    On a line a secret rule matched (`secret_line`), every string literal is masked, whichever rule the finding
    is for, so a second finding on the same line can't print the value.
    """
    s = line.strip()
    if rule_id == "private-key-in-source" or "PRIVATE KEY" in s:
        return "[REDACTED: private key]"
    s = TOKEN_FORMATS.sub(REDACTED, s)
    if secret_line or rule_id in SECRET_RULES:
        s = STRLIT.sub(lambda m: m.group(1) + REDACTED + m.group(1), s)
        # unquoted values (YAML, .env, properties): everything after the first = or : that isn't already masked
        s = re.sub(r"^([^=:]*?[=:]>?\s*)(?![\"'`])([^\s\"'`#;,]{4,})", lambda m: m.group(1) + REDACTED, s)
    else:
        s = SECRET_ASSIGN.sub(lambda m: m.group("lhs") + m.group("q") + REDACTED + m.group("q"), s)
    return s[:200]


# ---- comment removal -------------------------------------------------------------------------------------------

TPL_COMMENTS = re.compile(r"<%--.*?--%>|\{\{!--.*?--\}\}|\{\{![^}]*\}\}|\{#.*?#\}|<!--.*?-->|^\s*//-.*$", re.S | re.M)
HTML_COMMENTS = re.compile(r"<!--.*?-->", re.S)


def _blank(m):
    return re.sub(r"[^\n]", " ", m.group(0))


def code_lines(text: str, lang: str) -> list[str]:
    """The file's lines with comments blanked out and strings kept, so line numbers still match.

    A '/*' or '//' inside a string ('/api/*', 'image/*', 'https://...') is part of the string, not a comment.
    Unterminated single- or double-quoted strings end at the end of the line, so a stray quote (a regex literal,
    an apostrophe in a template) costs at most one line.
    """
    if lang == "tpl":
        return TPL_COMMENTS.sub(_blank, text).split("\n")
    if lang == "html":
        return HTML_COMMENTS.sub(_blank, text).split("\n")
    if lang == "key":
        return text.split("\n")
    line_c = {"py": ("#",), "php": ("//", "#"), "js": ("//",), "java": ("//",), "go": ("//",), "cfg": ("#",)}.get(lang, ())
    block = lang in ("js", "java", "php", "go")
    quotes = {"py": "'\"", "php": "'\"`", "js": "'\"`", "java": "'\"", "go": "'\"`"}.get(lang, "'\"")
    triple = lang in ("py", "java")
    out, i, n = [], 0, len(text)
    state, q = None, ""          # state: None (code), "line", "block", "str"
    while i < n:
        c = text[i]
        if state is None:
            if block and text.startswith("/*", i):
                state = "block"
                out.append("  ")
                i += 2
                continue
            hit = next((p for p in line_c if text.startswith(p, i)), None)
            if hit and not (lang == "php" and hit == "#" and text.startswith("#[", i)):
                state = "line"
                continue
            if c in quotes:
                if triple and text.startswith(c * 3, i):
                    q = c * 3
                else:
                    q = c
                state = "str"
                out.append(q)
                i += len(q)
                continue
            out.append(c)
            i += 1
        elif state == "line":
            if c == "\n":
                state = None
                out.append(c)
            else:
                out.append(" ")
            i += 1
        elif state == "block":
            if text.startswith("*/", i):
                state = None
                out.append("  ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
        else:  # string
            if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                out.append(text[i:i + 2])
                i += 2
                continue
            if text.startswith(q, i):
                out.append(q)
                i += len(q)
                state = None
                continue
            if c == "\n" and len(q) == 1 and q != "`":
                state = None
            out.append(c)
            i += 1
    return "".join(out).split("\n")


# ---- scanning --------------------------------------------------------------------------------------------------

NON_RUNTIME = re.compile(
    r"(^|/)(migrations?|seeds?|seeders|scripts?|tools?|cli|commands|management/commands|examples?|samples?|docs?|"
    r"benchmarks?|e2e|cypress|playwright|\.storybook|stories|mocks?|__mocks__)(/|$)|"
    r"(^|/)(setup\.py|manage\.py|conftest\.py|gulpfile\.\w+|Gruntfile\.\w+|webpack\.config\.\w+|"
    r"[\w.-]+\.(test|spec|stories)\.\w+)$", re.I)
CONFIG_FILE = re.compile(r"(^|/)(next|nuxt|vite|astro|svelte)\.config\.\w+$|(^|/)application[\w-]*\.(ya?ml|properties)$",
                         re.I)


def exposure_hint(rel: str, lang: str) -> str:
    """A path-only hint for triage: 'config', 'non_runtime' (build, migration, test and tooling code) or
    'runtime'. Whether runtime code is reachable before login is for the agent to establish, with evidence."""
    rel = rel.replace("\\", "/")
    if lang == "cfg" or CONFIG_FILE.search(rel):
        return "config"
    return "non_runtime" if NON_RUNTIME.search(rel) else "runtime"


def fingerprint(rule_id: str, rel: str, code: str) -> str:
    """Stable across line moves: the rule, the file and the normalized code of the line, not its number."""
    norm = re.sub(r"\s+", " ", code.strip())
    return hashlib.sha256(f"{rule_id}|{rel}|{norm}".encode()).hexdigest()[:16]


# File-level rules that fire on something missing anywhere in the file (an auth check, XXE hardening, a depth
# limit), so a pull request that deletes it anywhere in the file is the change that matters.
FILE_SCOPED = {FILE_RULE_META[k]["id"] for k in ("xxe-java", "server-action-no-auth", "graphql-no-limits", "zip-slip")}


def touched(f: dict, keep: set) -> bool:
    """Diff mode: whether the change touches this finding, meaning any line of its statement, the line its
    tainted input came from, or, for a file-level rule, any change at all in the file."""
    if f.get("scope") == "file":
        return True
    lines = range(f["line"], f.get("end_line", f["line"]) + 1)
    return any(n in keep for n in lines) or f.get("source_line") in keep


def number_repeats(findings: list[dict]) -> list[dict]:
    """Give repeated fingerprints (the same rule on identical lines of one file) an occurrence index, in line
    order, so triage, suppressions and baselines address each one. The first keeps its plain fingerprint.
    Run it on a whole file's findings before any diff filtering, so the numbering matches the baseline's."""
    seen: dict = {}
    for f in sorted(findings, key=lambda f: (f["file"], f["line"])):
        k = f["fingerprint"]
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > 1:
            f["fingerprint"] = hashlib.sha256(f"{k}#{seen[k]}".encode()).hexdigest()[:16]
    return findings


class Finding(dict):
    def __init__(self, r, file, line, raw_line, secret_line=False, lang="", code="", flow=None, multiline=False):
        super().__init__(rule=r["id"], owasp=r["owasp"], cwe=r["cwe"], owasp_api=r["owasp_api"],
                         severity=r["severity"], file=file, line=line, message=r["message"], cookbook=r["cookbook"],
                         snippet=redact(r["id"], raw_line, secret_line) + (" …" if multiline else ""),
                         tag="[regex]", fingerprint=fingerprint(r["id"], file, code or raw_line),
                         exposure_hint=exposure_hint(file, lang))
        if flow:
            self["flow"] = flow
        if multiline:
            self["multiline"] = True


STRLIT_ANY = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")


def _matches(r, text) -> bool:
    if not r["rx"].search(text):
        return False
    skip = r["skip"]
    return not (skip is not None and (skip(text) if callable(skip) else skip.search(text)))


def tainted_vars(code: list[str], lang: str) -> dict[str, int]:
    """name -> line where it was assigned from request input (first assignment wins). One hop of propagation per
    pass, up to three passes: `data = request.data` then `url = data["url"]` taints both."""
    out: dict[str, int] = {}
    for i, line in enumerate(code, 1):
        for rx in TAINT_SOURCES.get(lang, ()):
            m = rx.search(line)
            if not m or SANITIZERS.search(line):
                continue
            for part in m.group(1).split(","):
                name = part.split(":")[-1].split("=")[0].strip()
                if re.fullmatch(r"\$?[A-Za-z_]\w*", name) and name not in out:
                    out[name] = i
    if lang == "js" and any(re.match(r"^\s*[\"']use server[\"']", c) for c in code[:5]):
        for i, line in enumerate(code, 1):
            m = JS_ACTION_ARGS.match(line)
            if m:
                for part in re.split(r"[,{}]", m.group(1) or m.group(2) or ""):
                    name = part.split(":")[0].split("=")[0].strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", name) and name not in out:
                        out[name] = i
    if lang == "py":
        for i, line in enumerate(code, 1):
            m = GQL_PY_ARGS.match(line)
            if m:
                for part in m.group(1).split(","):
                    name = part.split(":")[0].split("=")[0].strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", name) and name not in out:
                        out[name] = i
    assign = ASSIGN.get(lang)
    for _ in range(3):
        if not out or not assign:
            break
        grew = False
        for i, line in enumerate(code, 1):
            m = assign.search(line)
            if not m or m.group(1) in out or SANITIZERS.search(line):
                continue
            rhs = m.group(2)
            for name, at in list(out.items()):
                if at >= i:
                    continue
                n = re.escape(name)
                if re.match(r"\s*\(?\s*" + n + r"\s*(\[|\.get\s*\(|\.\w+\b(?!\s*\()|\+|$|\)|;)", rhs) or \
                        re.search(r"(\+\s*" + n + r"\b|\{\s*" + n + r"\b|\$\{\s*" + n + r"\b)", rhs):
                    out[m.group(1)] = i
                    grew = True
                    break
        if not grew:
            break
    return out


def substitute(code: list[str], lang: str, tainted: dict[str, int]) -> tuple[list[str], list[str | None]]:
    """Each line with tainted variables replaced by the language's canonical request-input expression, and the
    variable that caused it, so input-driven rules see `include($_GET['page'])` for `include($page)`."""
    if not tainted:
        return code, [None] * len(code)
    pats = []
    for name, at in tainted.items():
        bare = name.lstrip("$")
        if lang == "php":
            rx = re.compile(re.escape(name) + r"\b(?!\s*=(?!=))")
        else:
            rx = re.compile(r"(?<![\w.$'\"])" + re.escape(name) + r"\b(?!\s*(=(?!=)|:(?!:)))")
        pats.append((name, at, rx, CANON_INPUT[lang].format(v=bare)))
    out, why = [], []
    for i, line in enumerate(code, 1):
        new, cause = line, None
        for name, at, rx, repl in pats:
            if i > at and rx.search(new):
                new = rx.sub(lambda _m, r=repl: r, new)
                cause = cause or f"{name} is request input (line {at})"
        out.append(new)
        why.append(cause)
    return out, why


def _statement(code: list[str], i: int, maxn: int = 12) -> tuple[str, int] | None:
    """If line i opens a bracket it doesn't close, the statement joined until it closes (or maxn lines)."""
    depth, end = 0, None
    for k in range(i, min(len(code), i + maxn)):
        for ch in STRLIT_ANY.sub('""', code[k]):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        if k == i and depth <= 0:
            return None
        if depth <= 0:
            end = k
            break
    end = end if end is not None else min(len(code), i + maxn) - 1
    return " ".join(x.strip() for x in code[i:end + 1]), end


def scan_text(rel, text, lang, rule_ids=None):
    """Findings for one file. `rule_ids`, when given, limits the scan to those rule ids (surface.py uses it)."""
    findings = []
    raw = text.split("\n")
    code = code_lines(text, lang)
    rules = [r for r in RULES if lang in r["langs"] and (rule_ids is None or r["id"] in rule_ids)]
    taint_rules = [r for r in rules if r["taint"]]
    sub, why = substitute(code, lang, tainted_vars(code, lang)) if taint_rules else (code, [None] * len(code))
    hit_at: dict[int, set] = {}

    def emit(hits, i, multiline=False, end=None):
        for rid in list(hits):
            for weaker in SUPERSEDES.get(rid, ()):
                hits.pop(weaker, None)
        secret_line = bool(SECRET_RULES & hits.keys())
        if end is None:  # a one-line hit can still open a statement that continues below
            st = _statement(code, i - 1)
            end = st[1] + 1 if st else None
        for r, flow in hits.values():
            f = Finding(r, rel, i, raw[i - 1], secret_line, lang, code[i - 1], flow, multiline)
            if end and end > i:
                f["end_line"] = end
            src = re.search(r"\(line (\d+)\)", flow or "")
            if src:
                f["source_line"] = int(src.group(1))
            findings.append(f)
        hit_at.setdefault(i, set()).update(hits)

    for i, line in enumerate(code, 1):
        if not line.strip():
            continue
        hits = {}
        for r in rules:
            if r["id"] in hits:
                continue
            if _matches(r, line):
                hits[r["id"]] = (r, None)
            elif r["taint"] and why[i - 1] and _matches(r, sub[i - 1]) and \
                    (r["taint_ctx"] is None or r["taint_ctx"].search(line)):
                hits[r["id"]] = (r, why[i - 1])
        if hits:
            emit(hits, i)
    # statements split over several lines
    ml_rules = [r for r in rules if r["ml"]]
    if ml_rules:
        for i in range(len(code)):
            st = _statement(code, i)
            if not st:
                continue
            joined, end = st
            seen = set().union(*(hit_at.get(k, set()) for k in range(i + 1, end + 2)))
            hits = {}
            for r in ml_rules:
                if r["id"] in seen or r["id"] in hits:
                    continue
                if _matches(r, joined):
                    hits[r["id"]] = (r, None)
                elif r["taint"] and any(why[i:end + 1]):
                    sj = _statement(sub, i)
                    if sj and _matches(r, sj[0]):
                        hits[r["id"]] = (r, next(w for w in why[i:end + 1] if w))
            if hits:
                emit(hits, i + 1, multiline=True, end=end + 1)
    for r, i in FILE_RULES(text, lang, code):
        if rule_ids is not None and r["id"] not in rule_ids:
            continue
        if r["id"] not in hit_at.get(i, set()):
            f = Finding(r, rel, i, raw[i - 1], False, lang, code[i - 1])
            built = re.search(r"built on line (\d+)", r["message"])
            if built:
                f["source_line"] = int(built.group(1))
            if r["id"] in FILE_SCOPED:
                f["scope"] = "file"
            findings.append(f)
    return findings


# A third-party library copied into the repo (static/jquery.js, vendor/bootstrap.js): its findings are the
# library's, not the app's, and its risk is its version. Recognized by name, by a /*! ... vX.Y license banner, or
# by being minified (no line break in the first 3,000 characters).
VENDORED_NAME = re.compile(r"^(jquery|bootstrap|popper|lodash|underscore|moment|angular|react(-dom)?|vue|d3|"
                           r"chart|highcharts|handlebars|backbone|knockout|axios|socket\.io|three|swagger-ui"
                           r"(-bundle|-standalone-preset)?)([.-][\w.]*)?\.(js|mjs|cjs)$", re.I)
VENDORED_BANNER = re.compile(r"^\s*/\*[!*]?[^\n]*\n?(?:[^\n]*\n){0,3}[^\n]*\bv?\d+\.\d+\.\d+", re.M)
VENDORED: list[str] = []  # files skipped as vendored libraries in the last scan, for the report notes


def vendored(fp: Path) -> bool:
    if fp.suffix not in (".js", ".mjs", ".cjs"):
        return False
    if VENDORED_NAME.match(fp.name):
        return True
    try:
        with open(fp, "rb") as fh:
            head = fh.read(4096).decode("utf-8", "ignore")
    except OSError:
        return False
    if len(head) >= 4000 and "\n" not in head[:3000]:
        return True  # minified: a bundle someone built or downloaded, not source anyone edits
    return head.lstrip().startswith("/*!") and bool(VENDORED_BANNER.match(head.lstrip()[:400]))


def iter_files(targets, skipped=None, only=None):
    for t in targets:
        p = Path(t).resolve()
        if p.is_file():
            if lang_for(p):
                yield p, p.name
            elif skipped is not None:
                skipped.append(str(t))
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                if fn.endswith((".min.js", ".d.ts", ".d.mts", ".d.cts", "-lock.yaml", ".lock.yml")) or \
                        (fn.endswith("_test.go") and "tests" in SKIP_DIRS):
                    continue
                fp = Path(dirpath) / fn
                if lang_for(fp):
                    if only is not None and str(fp) not in only:
                        continue  # diff mode: unchanged files aren't read, and aren't reported as vendored
                    if INCLUDE_VENDORED is False and vendored(fp):
                        VENDORED.append(str(fp.relative_to(p)))
                        continue
                    yield fp, str(fp.relative_to(p))


INCLUDE_VENDORED = False


def scan(targets, skipped=None, only=None, rule_ids=None):
    """Return (findings, files scanned). Files given by name in an unsupported language go to `skipped`.
    `only`, when given, maps a resolved file path to the set of line numbers to keep (diff mode)."""
    findings, n = [], 0
    VENDORED.clear()
    for path, rel in iter_files(targets, skipped, only):
        if only is not None and str(path) not in only:
            continue
        try:
            if path.stat().st_size > 1_500_000:
                continue
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        n += 1
        fs = number_repeats(scan_text(rel, text, lang_for(path), rule_ids))
        if only is not None:
            keep = only[str(path)]
            fs = [f for f in fs if touched(f, keep)]
        for f in fs:  # autonomy, draft, change class, the deterministic fix and related lines (SKILL.md)
            f.update(remediation(f, path))
        findings += fs
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return findings, n


INCIDENT_RULES = {"sqli-string-built", "nosql-injection", "command-injection", "code-eval", "lfi-include", "ssti",
                  "insecure-deserialization", "jwt-none-or-unverified", "jwt-kid-injection", "jwt-remote-key-url",
                  "jwt-hardcoded-secret", "private-key-in-source", "hardcoded-secret", "client-exposed-secret",
                  "ssrf-fetch", "path-traversal", "xxe", "exposed-debug-surface", "upload-no-validation",
                  "mass-assignment", "prototype-pollution", "server-action-no-auth", "path-traversal-write",
                  "zip-slip", "upload-client-filename", "cors-origin-reflected", "vulnerable-dependency"}
SUPPRESSION_CHANGED = {"id": "suppression-file-changed", "owasp": "A05", "cwe": "CWE-1188", "owasp_api": None,
                       "severity": "medium", "cookbook": "triage",
                       "message": "this change edits the suppression file; a pull request can hide its own findings "
                                  "this way. Review every added or extended suppression, and run CI with --ignore "
                                  "pointing at the base branch's copy"}
# Metadata for every rule id the scanner can emit, line rules and file-level rules alike (SARIF needs all of them).
DEPS_RULE = {"id": "vulnerable-dependency", "owasp": "A06", "cwe": "CWE-1395", "owasp_api": None, "severity": "high",
             "cookbook": "dependencies", "message": "a dependency version with a published vulnerability (OSV.dev)"}
ALL_RULE_META = RULES + list(FILE_RULE_META.values()) + [SQL_VAR_RULE, BSON_RULE, SUPPRESSION_CHANGED, DEPS_RULE]


def to_md(findings, scanned, targets, notes=()):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ = [f for f in findings if not f.get("suppressed")]
    sup = [f for f in findings if f.get("suppressed")]
    counts = {s: sum(1 for f in open_ if f["severity"] == s) for s in SEV_ORDER}
    out = ["# Web app hardening scan", "",
           f"Generated {now} by web-app-hardening {VERSION}. Scanned {scanned} source file(s) in "
           f"{', '.join(Path(t).name for t in targets)}.",
           "Pattern scan: every finding is a lead that needs review in context. It reports risk and changes nothing. "
           "Secret values are redacted.", ""]
    out += [f"> {n}" for n in notes] + ([""] if notes else [])
    out += ["| Severity | Open |", "| --- | --- |"]
    out += [f"| {SEV_EMOJI[s]} {s} | {counts[s]} |" for s in reversed(list(SEV_ORDER)) if counts[s]]
    out += ["", "| Severity | Rule | OWASP | CWE | Location | Finding |", "| --- | --- | --- | --- | --- | --- |"]
    for f in open_:
        owasp = f["owasp"] + (f" · {f['owasp_api']}" if f.get("owasp_api") else "")
        extra = (f" ({f['flow']})" if f.get("flow") else "") + (" **new**" if f.get("new") else "")
        out.append(f"| {SEV_EMOJI[f['severity']]} {f['severity']} | {f['rule']} | {owasp} | {f.get('cwe') or ''} | "
                   f"`{f['file']}:{f['line']}` | {(f['message'] + extra).replace('|', chr(92) + '|')} |")
    if sup:
        out += ["", f"## Suppressed ({len(sup)})", "", "| Rule | Location | Status | Owner | Until | Reason |",
                "| --- | --- | --- | --- | --- | --- |"]
        for f in sup:
            s = f["suppressed"]
            out.append(f"| {f['rule']} | `{f['file']}:{f['line']}` | {s['status']} | {s['owner']} | {s['expires']} | "
                       f"{str(s['reason']).replace('|', '/')} |")
    out += ["", "## Raw findings", "", "```jsonl"] + [json.dumps(f) for f in findings] + ["```", ""]
    return "\n".join(out)


def breaches(findings, level) -> list[dict]:
    """Open findings at or above `level` (new ones only when a baseline marked them)."""
    return [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[level] and not f.get("suppressed")
            and f.get("new", True)]


def suppress_main(argv) -> int:
    import wah_ci
    ap = argparse.ArgumentParser(prog="scan.py suppress", description="record a reviewed finding in the suppression "
                                 "file, with a named owner and an expiry inside the policy limit")
    ap.add_argument("--scan", required=True, help="the scan JSONL the fingerprint comes from")
    ap.add_argument("--fingerprint", required=True)
    ap.add_argument("--status", required=True, choices=wah_ci.STATUSES)
    ap.add_argument("--reason", required=True)
    ap.add_argument("--owner", required=True, help="the named person accountable for this, never a team alias")
    ap.add_argument("--expires", required=True, help="YYYY-MM-DD; critical 30, high 90, medium 180, low 365 days max")
    ap.add_argument("--evidence", help="file:line of the guard (required for mitigated and false_positive)")
    ap.add_argument("--repo", help="check that the evidence file:line exists in this repo")
    ap.add_argument("--ignore-file", default=wah_ci.IGNORE_NAME)
    a = ap.parse_args(argv)
    e = wah_ci.add_suppression(a.ignore_file, a.scan, a.fingerprint, a.status, a.reason, a.owner, a.expires,
                               a.evidence, a.repo)
    print(f"recorded {e['status']} for {e['rule']} at {e['file']}:{e['line']} until {e['expires']} in {a.ignore_file}")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["suppress"]:
        return suppress_main(argv[1:])
    import wah_ci
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--format", choices=["jsonl", "md", "sarif"], default="jsonl")
    ap.add_argument("--out")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests/fixtures directories")
    ap.add_argument("--include-vendored", action="store_true", help="also scan third-party libraries copied into the "
                                                                    "repo (jquery.js, files with a /*! vX.Y banner)")
    ap.add_argument("--mode", choices=["full", "incident", "pr"], default="full",
                    help="incident: only the classes an automated attacker turns into a breach first, high and "
                         "critical; pr: changed lines only (needs --diff), fails on high by default")
    ap.add_argument("--diff", metavar="GIT_REF", help="only report findings on lines changed since this ref or range "
                                                      "(origin/main...HEAD)")
    ap.add_argument("--baseline", metavar="SCAN_JSONL", help="mark findings already in this earlier scan as known; "
                                                             "--fail-on then counts new ones only")
    ap.add_argument("--ignore", metavar="FILE", help=f"suppression file (default: {wah_ci.IGNORE_NAME} in each repo)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 2 if an open finding is at or above this level")
    ap.add_argument("--tools", action="store_true", help="also run the vetted companion scanners (see tools.py "
                                                         "doctor) and merge their findings")
    ap.add_argument("--deps", action="store_true", help="also check lockfiles against OSV.dev and the CISA KEV list "
                                                        "(sends package names and versions, never source)")
    ap.add_argument("--version", action="version", version=f"web-app-hardening {VERSION}")
    a = ap.parse_args(argv)
    targets = a.repo + a.file
    if not targets:
        ap.error("give --repo DIR or --file FILE")
    if a.mode == "pr" and not a.diff:
        ap.error("--mode pr needs --diff GIT_REF (for example --diff origin/main...HEAD)")
    if a.include_tests:
        SKIP_DIRS.difference_update(TEST_DIRS)
    global INCLUDE_VENDORED
    INCLUDE_VENDORED = a.include_vendored
    notes = []
    only = None
    if a.diff:
        only = {}
        for r in a.repo:
            only.update(wah_ci.changed_lines(r, a.diff))
        notes.append(f"Diff mode: only lines changed in `{a.diff}` ({len(only)} file(s)).")
    skipped = []
    findings, scanned = scan(targets, skipped, only)
    if VENDORED:
        notes.append(f"{len(VENDORED)} vendored library file(s) skipped (e.g. {', '.join(VENDORED[:3])}): their risk "
                     "is their version, which no lockfile records. Check each against its advisories, or rescan with "
                     "--include-vendored.")
    if a.diff:
        for r in a.repo:
            ig = str((Path(r) / wah_ci.IGNORE_NAME).resolve())
            if ig in only:
                findings.insert(0, Finding(SUPPRESSION_CHANGED, wah_ci.IGNORE_NAME, 1, wah_ci.IGNORE_NAME))
    if a.tools:
        import wah_tools
        extra, tool_notes = wah_tools.run_all(a.repo, only)
        before = len(findings) + len(extra)
        findings = wah_tools.merge_duplicates(findings + extra)
        notes += tool_notes
        if before > len(findings):
            notes.append(f"{before - len(findings)} duplicate finding(s) merged: the same CWE within 2 lines in one "
                         f"file, from more than one scanner (see also_found_by)")
    if a.deps:
        import deps
        for r in a.repo:
            try:
                dfs, dnotes = deps.check(Path(r))
            except OSError as e:
                notes.append(f"dependency check failed for {Path(r).name}: OSV.dev unreachable ({type(e).__name__})")
                continue
            if only is not None:
                root = Path(r).resolve()
                dfs = [f for f in dfs if touched(f, only.get(str((root / f["file"]).resolve()), set()))]
            findings += dfs
            notes += dnotes
    for f in findings:  # companion-tool, dependency and suppression-file findings: the rule's metadata only
        if "autonomy" not in f:
            f.update(remediation(f))
    for s in skipped:
        print(f"warn: skipped {s}: not a supported language ({', '.join(sorted(set(LANG_BY_EXT)))})", file=sys.stderr)
    min_sev = "high" if a.mode == "incident" and SEV_ORDER[a.min_severity] < SEV_ORDER["high"] else a.min_severity
    if a.mode == "incident":
        findings = [f for f in findings if f["rule"] in INCIDENT_RULES or f.get("tag") != "[regex]"]
        notes.append("Incident mode: only the classes an automated attacker turns into a breach first (RCE, "
                     "injection, auth bypass, SSRF, file read, exposed secrets and debug surfaces), high and "
                     "critical. For containment while fixes ship, see cookbook/under-attack.md.")
    findings = [f for f in findings if SEV_ORDER[f["severity"]] >= SEV_ORDER[min_sev]]
    entries = []
    if a.ignore:
        entries = wah_ci.load_ignore(a.ignore)
    else:
        for r in a.repo:
            entries += wah_ci.load_ignore(Path(r) / wah_ci.IGNORE_NAME)
    for w in wah_ci.apply_ignore(findings, entries):
        print(f"warn: {w}", file=sys.stderr)
    if a.baseline:
        c = wah_ci.apply_baseline(findings, a.baseline)
        notes.append(f"Against the baseline: {c['new']} new, {c['known']} already known, {c['resolved']} resolved.")
    findings.sort(key=lambda f: (f.get("suppressed") is not None, -SEV_ORDER[f["severity"]], f["file"], f["line"]))
    if a.format == "md":
        text = to_md(findings, scanned, targets, notes)
    elif a.format == "sarif":
        text = wah_ci.to_sarif(findings, ALL_RULE_META, VERSION)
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
    print(f"info: {len(findings)} findings in {scanned} source files", file=sys.stderr)
    fail_on = a.fail_on or ("high" if a.mode == "pr" else None)
    if fail_on:
        b = breaches(findings, fail_on)
        if b:
            print(f"FAIL: {len(b)} open finding(s) at or above {fail_on}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
