"""docs/index.html, the suite guide, stays true: its gate simulator's constants match remediate.py, every command
and flag it shows exists, and it loads nothing from anywhere else.
Run: python3 -m unittest discover -s pipeline/tests"""
import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PAGE = ROOT / "docs" / "index.html"
sys.path.insert(0, str(HERE.parent / "scripts"))
import remediate  # noqa: E402

TEXT = PAGE.read_text()
SCRIPT = TEXT[TEXT.rindex("<script>"):]
AR_PAGE = ROOT / "skills" / "auto-remediate" / "explainer" / "index.html"
AR_TEXT = AR_PAGE.read_text()
AR_SCRIPT = AR_TEXT[AR_TEXT.rindex("<script>"):]


def strings(script):
    return [m.group(1).replace("\\'", "'") for m in re.finditer(r"'((?:[^'\\\n]|\\.)*)'", script)]


STRINGS = strings(SCRIPT) + strings(AR_SCRIPT)


def js_list(name):
    m = re.search(r"const " + name + r" = \[([^\]]*)\]", SCRIPT)
    return re.findall(r"'([^']*)'", m.group(1))


_HELP = {}


def help_text(script, sub=None, pre=()):
    key = (script, sub, pre)
    if key not in _HELP:
        argv = [sys.executable, str(ROOT / script), *pre] + ([sub] if sub else []) + ["--help"]
        p = subprocess.run(argv, capture_output=True, text=True, cwd=ROOT, timeout=60)
        _HELP[key] = p.stdout + p.stderr
    return _HELP[key]


class GateSimulator(unittest.TestCase):
    def test_gate_rules_match_remediate(self):
        self.assertEqual(set(js_list("GATE_RULES")), remediate.GATE_RULES)

    def test_lanes_and_blocks(self):
        self.assertEqual(js_list("LANES"), ["auto-safe", "review", "drafted-patch", "containment"])
        # gather_candidates() and apply_patch() skip a repo with a malicious package; contain doesn't
        self.assertEqual(js_list("MALICIOUS_BLOCKS"), ["auto-safe", "review", "drafted-patch"])
        self.assertIn("malicious package finding", Path(remediate.__file__).read_text())
        # text aimed at an AI blocks only what a model drafted
        self.assertEqual(js_list("AI_TEXT_BLOCKS"), ["drafted-patch"])
        self.assertIn("Not blocked by text aimed at an AI", remediate.apply_approved_cli.__doc__)


class AutoRemediateExplainer(unittest.TestCase):
    def logic(self, script):
        return script[script.index("/* LOGIC:BEGIN"):script.index("/* LOGIC:END */")]

    def test_gate_logic_is_the_guides(self):
        self.assertEqual(self.logic(AR_SCRIPT), self.logic(SCRIPT))

    def test_page_safety(self):
        self.assertIn("Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'", AR_TEXT)
        self.assertIn('<meta name="referrer" content="no-referrer">', AR_TEXT)
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(bad, AR_SCRIPT, bad)
        self.assertNotRegex(AR_TEXT, r"<(script|link|img|iframe)[^>]+(src|href)=\"https?:")

    def test_quoted_reasons_are_the_tools(self):
        """The stepper quotes remediate.py's audit-log reasons; each must appear in the code."""
        code = (ROOT / "pipeline" / "scripts" / "remediate.py").read_text()
        code = re.sub(r'"\s*\n\s*"', "", code)  # join implicitly concatenated string literals
        for reason in re.findall(r"fail: \['\w+', '((?:[^'\\]|\\.)*)'\]", AR_SCRIPT):
            reason = reason.replace("\\'", "'")
            core = re.sub(r"\b1 uncommitted", "{len(dirty)} uncommitted", reason)
            want = core.split(": ", 1)[-1] if core.startswith("rescan: ") else core
            self.assertTrue(want in code, f"the page quotes a reason remediate.py doesn't write: {reason}")

    def test_links_resolve(self):
        for href in re.findall(r'href="(\.\./[^"#]+)"', AR_TEXT):
            self.assertTrue((AR_PAGE.parent / href).resolve().exists(), href)
        self.assertTrue((AR_PAGE.parent / "auto-remediate-hero.svg").is_file())


class Commands(unittest.TestCase):
    def commands(self):
        return [x.split("  # ")[0] for x in STRINGS if x.startswith("python3 ")]

    def test_every_command_and_flag_exists(self):
        cmds = self.commands()
        self.assertGreaterEqual(len(cmds), 20)
        for cmd in cmds:
            words = cmd.split()
            script = words[1]
            with self.subTest(cmd=cmd):
                self.assertTrue((ROOT / script).is_file(), script)
                pre = tuple(w for w in words[2:3] if w.startswith("--"))  # triage.py --offline brief
                rest = words[2 + len(pre):]
                sub = rest[0] if rest and not rest[0].startswith("-") else None
                if not pre and not any(w.startswith("--") for w in rest):
                    continue  # no flags to check (make_demo.py, ir.py first-hour): don't run it at all
                text = help_text(script, sub, ())
                if pre:
                    self.assertIn(pre[0], help_text(script))
                for flag in [w for w in rest if w.startswith("--")]:
                    self.assertRegex(text, re.escape(flag) + r"\b", f"{flag} isn't in {script} {sub or ''} --help")

    def test_map_flags_exist(self):
        skills = {"cve": "cve-triage", "web": "web-app-hardening", "llm": "llm-app-hardening",
                  "ctr": "container-hardening", "pq": "pq-migrate"}
        edges = re.findall(r"\['(\w+)', '(\w+)', '([^']*)', '([jc])'\]", SCRIPT)
        self.assertGreaterEqual(len(edges), 20)
        for a, b, label, _ in edges:
            m = re.match(r"(\w+\.py) (--[\w-]+)$", label)
            if not m:
                continue
            script, flag = m.groups()
            owners = [skills[x] for x in (a, b) if x in skills]
            with self.subTest(edge=(a, b, label)):
                self.assertTrue(any(re.search(re.escape(flag) + r"\b", help_text(f"skills/{o}/scripts/{script}"))
                                    for o in owners), f"{flag} isn't in {script} of {owners}")

    def test_slash_commands_are_skills(self):
        for name in re.findall(r"slash: '/([\w-]+)'", SCRIPT):
            self.assertTrue((ROOT / "skills" / name / "SKILL.md").is_file(), name)


class MakeDemoHelp(unittest.TestCase):
    def test_help_writes_nothing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, str(ROOT / "pipeline/scripts/make_demo.py"), "--help"],
                               capture_output=True, text=True, cwd=d, timeout=60)
            self.assertEqual(p.returncode, 0)
            self.assertIn("usage", p.stdout)
            self.assertEqual(list(Path(d).iterdir()), [])


class PageSafety(unittest.TestCase):
    def test_csp_and_referrer(self):
        self.assertIn("Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'", TEXT)
        self.assertIn('<meta name="referrer" content="no-referrer">', TEXT)

    def test_no_html_strings_or_eval(self):
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(bad, SCRIPT, bad)

    def test_nothing_loaded_from_elsewhere(self):
        self.assertNotRegex(TEXT, r"<(script|link|img|iframe)[^>]+(src|href)=\"https?:")
        self.assertNotRegex(TEXT, r"@import|url\(\s*['\"]?https?:")

    def test_repo_links_resolve(self):
        """Links into the repo go to github.com (relative ../ links break on GitHub Pages, whose root is docs/);
        each has to name a file that exists."""
        base = "https://github.com/chadbernick/security_skills/blob/main/"
        links = re.findall(r'href="' + re.escape(base) + r'([^"#]+)"', TEXT)
        self.assertGreaterEqual(len(links), 6)
        for path in links:
            self.assertTrue((ROOT / path).exists(), path)
        # the one relative kind: an explainer, which the site build turns into /<skill>/
        for rel in re.findall(r"""(?:href="|')(\.\./[^"']+)""", TEXT):
            self.assertRegex(rel, r"^\.\./skills/[\w-]+/explainer/index\.html$")
            self.assertTrue((PAGE.parent / rel).resolve().is_file(), rel)


class SiteBuild(unittest.TestCase):
    def test_the_site_builds_clean(self):
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location("build_site", ROOT / "docs" / "build_site.py")
        bs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bs)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "site"
            self.assertEqual(bs.build(out), [])
            skills = bs.explainers()
            self.assertEqual(len(skills), 7)
            home = (out / "index.html").read_text()
            for sk in skills:
                self.assertIn(f'href="{sk}/"', home)
                page = (out / sk / "index.html").read_text()
                self.assertIn('<a href="../">All skills</a>', page)
                ups = set(re.findall(r'href="(\.\./[^"]*)"', page))
                self.assertLessEqual(ups, {"../", "../images/favicon.svg"}, sk)  # home and the icon only
            self.assertTrue((out / "images" / "favicon.svg").exists())

    def test_the_check_catches_a_page_that_loads_from_elsewhere(self):
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location("build_site", ROOT / "docs" / "build_site.py")
        bs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bs)
        with tempfile.TemporaryDirectory() as d:
            site = Path(d)
            (site / "index.html").write_text('<script src="https://cdn.example/x.js"></script><a href="gone/">x</a>')
            problems = bs.check(site)
            self.assertTrue(any("CSP" in x for x in problems))
            self.assertTrue(any("another origin" in x for x in problems))
            self.assertTrue(any("gone/" in x for x in problems))


if __name__ == "__main__":
    unittest.main()
