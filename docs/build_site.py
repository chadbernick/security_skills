#!/usr/bin/env python3
"""Build the GitHub Pages site: the suite guide as the home page and each skill's explainer at /<skill>/.

    python3 docs/build_site.py [OUT_DIR]      (default _site; refuses to write into an existing folder)

The pages are the same files you open from a clone. The build makes three changes so they work on the site:
links from the guide to an explainer (../skills/<skill>/explainer/index.html) become /<skill>/; links from an
explainer to a file in the repo (../SKILL.md, ../cookbook/x.md) become github.com links; and each explainer's
section bar gets an "All skills" link back to the home page. Then it checks every page it wrote: the
Content-Security-Policy and referrer meta tags are there, nothing is loaded from another origin, and every
relative link and image resolves inside the site. Standard library only.
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/chadbernick/security_skills/blob/main/"
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; "
       "base-uri 'none'; form-action 'none'")
ATTR = re.compile(r'\b(href|src)="([^"]*)"')


def explainers() -> list[str]:
    return sorted(p.parent.parent.name for p in (ROOT / "skills").glob("*/explainer/index.html"))


def build_home(text: str, skills: list[str]) -> str:
    """Explainer links, in attributes and in the router's script alike, become /<skill>/."""
    def fix(m):
        return f"{m.group(1)}/" if m.group(1) in skills else m.group(0)
    return re.sub(r"\.\./skills/([\w-]+)/explainer/index\.html", fix, text)


def build_explainer(text: str, skill: str) -> str:
    def fix(m):
        attr, url = m.groups()
        if url.startswith("../"):
            target = (ROOT / "skills" / skill / url[3:]).resolve()
            if not target.exists():
                raise SystemExit(f"error: {skill} explainer links to {url}, which isn't in the repo")
            return f'{attr}="{REPO}{target.relative_to(ROOT).as_posix()}"'
        return m.group(0)
    text = ATTR.sub(fix, text)
    nav = re.search(r'<nav class="top"[^>]*>', text)
    if not nav:
        raise SystemExit(f"error: the {skill} explainer has no <nav class=\"top\"> to add the home link to")
    text = text[:nav.end()] + '\n  <a href="../">All skills</a>' + text[nav.end():]
    return text.replace("</title>", '</title>\n<link rel="icon" href="../images/favicon.svg" type="image/svg+xml">', 1)


def check(site: Path) -> list[str]:
    problems = []
    for page in sorted(site.rglob("*.html")):
        text, rel = page.read_text(), page.relative_to(site)
        if f'content="{CSP}"' not in text or 'name="referrer" content="no-referrer"' not in text:
            problems.append(f"{rel}: missing the CSP or referrer meta tag")
        for m in re.finditer(r"<(script|link|img|iframe|source|image)\b[^>]*\b(src|href)=\"(https?:|//)", text):
            problems.append(f"{rel}: loads from another origin: {m.group(0)[:80]}")
        left = re.search(r"""["'`](\.\./)+(skills|docs|pipeline|evals|factory)/[^"'`]*""", text)
        if left:  # a path into the repo, in an attribute or a script string, that only works from a clone
            problems.append(f"{rel}: a repo path is left: {left.group(0)[:80]}")
        if re.search(r"@import|url\(\s*['\"]?(https?:|//)", text):
            problems.append(f"{rel}: CSS loads from another origin")
        for attr, url in ATTR.findall(text):
            if not url or url.startswith(("#", "https://", "http://", "mailto:", "data:")):
                continue
            target = (page.parent / url.split("#")[0])
            if target.is_dir():
                target = target / "index.html"
            if not target.resolve().is_relative_to(site.resolve()) or not target.exists():
                problems.append(f"{rel}: {attr}={url} doesn't resolve inside the site")
    return problems


def build(out: Path) -> list[str]:
    skills = explainers()
    (out / "images").mkdir(parents=True)
    (out / "index.html").write_text(build_home((ROOT / "docs" / "index.html").read_text(), skills))
    for img in sorted((ROOT / "docs" / "images").glob("*")):
        if img.suffix in (".svg", ".png"):
            shutil.copy2(img, out / "images" / img.name)
    for skill in skills:
        src = ROOT / "skills" / skill / "explainer"
        shutil.copytree(src, out / skill, ignore=shutil.ignore_patterns(".*"))
        (out / skill / "index.html").write_text(build_explainer((src / "index.html").read_text(), skill))
    return check(out)


def main(argv):
    out = Path(argv[1] if len(argv) > 1 else "_site")
    if out.exists():
        print(f"error: {out} exists; remove it or pick another folder", file=sys.stderr)
        return 2
    problems = build(out)
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    if problems:
        return 1
    print(f"wrote {out}/: the guide and {len(explainers())} explainers ({', '.join(explainers())})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
