#!/usr/bin/env python3
"""Write the example company's demo repos: the vulnerable fixtures the hardening skills' own tests and benchmarks
generate at run time (nothing that looks like a vulnerable app or a credential is stored in git). Each one has the
weaknesses its skill finds, next to safe twins written the hardened way; fake secrets are assembled from pieces.

usage: python3 pipeline/scripts/make_demo.py [OUT_DIR]     (default .cache/demo, relative to the current folder)
Run it from the repo root, then `pipeline.py scan --company portfolio/example-company.yaml`.
Standard library only. Writes only under OUT_DIR.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = {
    # name under OUT_DIR: (fixture module, how to call its write())
    "web-app-vulnerable": ("skills/web-app-hardening/tests/fixture_src.py", "web"),
    "llm-helpdesk": ("skills/llm-app-hardening/bench/helpdesk_fixture.py", "root"),
    "container-shopstack": ("skills/container-hardening/bench/shopstack_fixture.py", "root"),
    "pq-fixture": ("skills/pq-migrate/bench/pqc_fixture.py", "parent"),
}


def _load(rel: str):
    spec = importlib.util.spec_from_file_location("demo_" + Path(rel).stem, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write(out: Path) -> dict[str, Path]:
    written = {}
    for name, (rel, style) in FIXTURES.items():
        mod = _load(rel)
        dest = out / name
        if style == "web":
            mod.write(dest, mod.VULNERABLE)
        elif style == "root":
            mod.write(dest)
        else:  # pqc_fixture.write(root) writes root/pqc-fixture; put it at dest instead
            tmp = mod.write(out / (name + ".tmp"))
            if dest.exists():
                raise FileExistsError(f"{dest} exists; delete it first")
            tmp.rename(dest)
            tmp.parent.rmdir()
        written[name] = dest
    return written


def main(argv: list[str]) -> int:
    if len(argv) > 2 or (len(argv) == 2 and argv[1].startswith("-")):
        print(__doc__.strip())
        return 0 if argv[1:] in (["-h"], ["--help"]) else 2
    out = Path(argv[1] if len(argv) > 1 else ".cache/demo")
    existing = [n for n in FIXTURES if (out / n).exists()]
    if existing:
        print(f"error: {', '.join(str(out / n) for n in existing)} already exist; delete them first "
              "(they are generated, so nothing is lost)", file=sys.stderr)
        return 1
    for name, path in write(out).items():
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
