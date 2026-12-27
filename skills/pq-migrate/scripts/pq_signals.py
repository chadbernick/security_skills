"""pq-migrate signals: read signals.tsv (the one list of what a sweep looks for) and run its `file` and `pattern`
rows over a repo, the way scripts/detect.sh does, without a shell.

The rows say which technologies a repo uses, so the agent knows which cookbooks to open. They are inventory, not
findings: a row that matches `ssl_ecdh_curve` routes to cookbook/nginx.md, and pq_rules decides whether that line
is classical. Evidence is file:line only, never file contents.

The `pattern` rows are POSIX extended regular expressions (grep -E). to_python() turns the bracket classes
([[:space:]] ...) into Python syntax; tests/test_p0.py compiles every row.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent
SIGNALS = SKILL / "signals.tsv"
KINDS = ("bin", "file", "pattern", "check")
FINDING_TECH = {"pins", "key-material"}  # rows that are findings, routed to the cookbook that owns the setting
POSIX = {"[:space:]": r"\s", "[:alpha:]": "a-zA-Z", "[:digit:]": "0-9", "[:alnum:]": "a-zA-Z0-9",
         "[:upper:]": "A-Z", "[:lower:]": "a-z", "[:xdigit:]": "0-9A-Fa-f", "[:punct:]": r"!-/:-@\[-`{-~",
         "[:blank:]": r" \t"}
# the files the repo pass skips, as detect.sh does
SKIP_EXT = (".lock", ".min.js", ".map", ".md", ".html", ".svg")


def rows(path: Path = SIGNALS) -> list[dict]:
    out = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        cols = line.split("\t")
        cols += [""] * (5 - len(cols))
        out.append({"line": n, "technology": cols[0], "kind": cols[1], "value": cols[2], "args": cols[3],
                    "note": cols[4]})
    return out


def to_python(ere: str) -> str:
    out = ere
    for k, v in POSIX.items():
        out = out.replace(k, v)
    return out


def compile_row(r: dict) -> re.Pattern:
    return re.compile(to_python(r["value"]), re.M)


def inventory(root: Path, files: dict[str, str]) -> list[dict]:
    """detect.sh's repo pass over already-read files: {technology, source, evidence} per matching row, evidence up
    to three file:line hits (pattern rows) or three file names (file rows)."""
    out = []
    src = f"repo:{root.name}"
    rels = sorted(files)
    for r in rows():
        if r["kind"] == "file":
            pats = r["value"].split()
            hits = [rel for rel in rels if rel.count("/") < 6 and
                    any(fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], p) for p in pats)][:3]
            if hits:
                out.append({"technology": r["technology"], "source": src,
                            "evidence": " ".join(hits) + (f" ({r['note']})" if r["note"] else "")})
        elif r["kind"] == "pattern":
            try:
                pat = compile_row(r)
            except re.error:
                continue
            hits = []
            for rel in rels:
                if rel.endswith(SKIP_EXT):
                    continue
                m = pat.search(files[rel])
                if m:
                    hits.append(f"{rel}:{files[rel].count(chr(10), 0, m.start()) + 1}")
                    if len(hits) == 3:
                        break
            if hits:
                out.append({"technology": r["technology"], "source": src, "evidence": " ".join(hits)})
    return out
