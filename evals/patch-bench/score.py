#!/usr/bin/env python3
"""Print patch-bench scorecards side by side.

usage: score.py RUN_DIR [RUN_DIR ...]     each a workspace a `factory.py run patch-bench` wrote patch-bench.json in
Standard library only. Read-only.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def cell(x):
    if not x:
        return "-"
    mark = {"verified": "V", "not-draftable": "gate", "failed": "FAIL"}.get(x["outcome"], x["outcome"])
    extra = f" r{x['rounds']}" if x.get("rounds") else ""
    extra += f" c{x['corrections']}" if x.get("corrections") else ""
    return ("" if x["ok"] else "!") + mark + extra


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    cards = []
    for d in argv:
        p = Path(d) / "patch-bench.json"
        if not p.exists():
            print(f"error: {p} not found", file=sys.stderr)
            return 2
        cards.append((Path(d).name, json.loads(p.read_text())))
    ids = list(dict.fromkeys(x["id"] for _, c in cards for x in c["results"]))
    names = [n for n, _ in cards]
    w = max(len(i) for i in ids + ["request"])
    print(f"{'request':<{w}}  {'expected':<13}  " + "  ".join(f"{n:<16}" for n in names))
    for i in ids:
        exp = next(x["expected"] for _, c in cards for x in c["results"] if x["id"] == i)
        row = [cell(next((x for x in c["results"] if x["id"] == i), None)) for _, c in cards]
        print(f"{i:<{w}}  {exp:<13}  " + "  ".join(f"{v:<16}" for v in row))
    print()
    for n, c in cards:
        t = c["totals"]
        print(f"{n}: {c['model']}: {t['as_expected']}/{t['requests']} as expected, {t['verified']}/{t['draftable']} "
              f"verified, {t['model_calls']} model calls, {t['corrections']} corrections, {t['tokens']} tokens, "
              f"{t['model_seconds']}s of model time")
    print("\nV verified, gate refused by a gate (no prompt built), FAIL no draft passed; rN rounds of verify, "
          "cN corrections; ! not what was expected. Verified isn't the same as right: read the patches.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
