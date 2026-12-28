#!/usr/bin/env python3
"""Draw the suite diagram (docs/images/suite.svg) and auto-remediate's hero
(skills/auto-remediate/images/01_auto_remediate_hero.svg) in the style of the other skills' SVG heroes: dark
background, the same palette and fonts. Standard library only.

usage: python3 docs/images/make_diagrams.py [REPO_ROOT]     (default: the repo this file is in)
"""
from __future__ import annotations

import sys
from pathlib import Path
from xml.sax.saxutils import escape

SANS = "ui-sans-serif, -apple-system, Segoe UI, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
BG, CARD, EDGE, FG, SUB, DIM = "#0d0d0d", "#1a1a19", "#33332f", "#f2f2f0", "#c9c9c5", "#8f8f8a"
RED, AMBER, GREEN, BLUE, VIOLET = "#d03b3b", "#e0a526", "#0ca30c", "#3987e5", "#a78bfa"
COLORS = {"g": DIM, "r": RED, "a": AMBER, "G": GREEN, "b": BLUE, "v": VIOLET}


class Svg:
    def __init__(self, w, h, label):
        self.w, self.h, self.out = w, h, []
        m = "".join(f'<marker id="ar{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                    f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
                    for k, c in COLORS.items())
        self.out += [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
                     f'role="img" aria-label="{escape(label, {chr(34): "&quot;"})}">', f"<title>{escape(label)}</title>",
                     f"<defs>{m}</defs>", f'<rect width="{w}" height="{h}" rx="16" fill="{BG}"/>']

    def text(self, x, y, s, size=13, color=SUB, weight=400, anchor="middle", font=SANS):
        self.out.append(f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{color}" '
                        f'font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')

    def box(self, x, y, w, h, stroke=EDGE, sw=1.5, fill=CARD, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" '
                        f'stroke-width="{sw}"{d}/>')

    def card(self, x, y, w, h, title, sub=None, stroke=EDGE, sw=1.5, mono=False, title_color=FG):
        self.box(x, y, w, h, stroke, sw)
        cy = y + h / 2 + (-4 if sub else 6)
        self.text(x + w / 2, cy, title, 16 if not mono else 15, title_color, 700, font=MONO if mono else SANS)
        if sub:
            self.text(x + w / 2, cy + 20, sub, 12.5, SUB)

    def pill(self, x, y, w, label, color):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="24" rx="12" fill="{color}" fill-opacity="0.16" '
                        f'stroke="{color}" stroke-width="1.2"/>')
        self.text(x + w / 2, y + 17, label, 12.5, color, 600)

    def arrow(self, d, color="g", width=2, dash=None):
        dd = f' stroke-dasharray="{dash}"' if dash else ""
        self.out.append(f'<path d="{d}" fill="none" stroke="{COLORS[color]}" stroke-width="{width}"{dd} '
                        f'marker-end="url(#ar{color})"/>')

    def done(self):
        return "\n".join(self.out + ["</svg>"]) + "\n"


def suite() -> str:
    s = Svg(1200, 660, "How the security skills fit together: five scanning skills read your repos, containers and "
                       "machines and write the same remediation plan; auto-remediate applies the fixes a person "
                       "approves, on a local branch; llm-app-hardening and pq-migrate write incident handoffs that "
                       "incident-response opens a case from, and cve-triage starts one for a KEV or malicious "
                       "package; the pipeline runs it all per company with a dashboard; the factory runs the loop "
                       "as code-sequenced phases with people approving")
    s.text(600, 50, "Five scanners, two contracts, one person saying yes", 26, FG, 600)
    s.text(600, 80, "Every skill reads and reports. auto-remediate writes only what a skill computed and a person "
                    "approved, on a local branch.", 15, DIM)
    # column 1: what gets read
    s.text(110, 124, "WHAT IS READ", 12, DIM, 700)
    for i, (t, sub) in enumerate([("Repos", "code · lockfiles · configs"), ("Containers", "Dockerfile · Compose · K8s"),
                                  ("Machines", "--host · endpoints (opt-in)")]):
        s.card(30, 150 + i * 100, 160, 70, t, sub)
        s.arrow(f"M192 {185 + i * 100} L 236 {185 + i * 100}")
    s.card(30, 460, 160, 70, "Exported logs", "web · cloud · identity")
    # column 2: the scanners, in one frame (any of them reads any input it applies to)
    s.text(355, 124, "FIVE SCANNING SKILLS", 12, DIM, 700)
    s.box(240, 134, 230, 408, EDGE, 1.2, fill=BG, dash="5 5")
    names = [("cve-triage", "dependencies · KEV · EPSS"), ("web-app-hardening", "routes · injection · authz"),
             ("llm-app-hardening", "agents · tools · MCP"), ("container-hardening", "escapes · RBAC · egress"),
             ("pq-migrate", "classical crypto · HNDL")]
    ys = [144 + i * 76 for i in range(5)]
    for (t, sub), y in zip(names, ys):
        s.card(250, y, 210, 60, t, sub, stroke=BLUE, sw=1.8)
    s.text(355, 534, "joined by each other's surface maps", 12, DIM)
    # column 3: the contracts
    s.text(640, 124, "SHARED CONTRACTS", 12, DIM, 700)
    s.card(540, 150, 200, 92, "remediation-plan/v1", None, stroke=GREEN, sw=1.8, mono=True)
    s.text(640, 218, "auto-safe · review · draft", 12.5, SUB)
    s.card(540, 330, 200, 80, "incident-handoff/v1", None, stroke=RED, sw=1.8, mono=True)
    s.text(640, 392, "chains · tools · keys to rotate", 12.5, SUB)
    s.card(540, 450, 200, 60, "SARIF · fleet board", "for CI and dashboards", mono=False)
    for y in ys:
        s.arrow(f"M462 {y + 30} C 500 {y + 30}, 500 196, 538 196", "G", 1.6)
    s.arrow(f"M462 {ys[2] + 30} C 505 {ys[2] + 30}, 505 362, 538 362", "r", 1.6)
    s.arrow(f"M462 {ys[4] + 30} C 505 {ys[4] + 30}, 505 380, 538 380", "r", 1.6)
    # column 4: who acts
    s.text(990, 124, "WHO ACTS", 12, DIM, 700)
    s.box(810, 140, 360, 170, GREEN, 2)
    s.text(990, 172, "auto-remediate", 20, FG, 700)
    for i, (lane, who, c) in enumerate([("auto-safe", "one yes for the batch", GREEN), ("review", "a yes per fix, by hash", AMBER),
                                        ("drafted patch", "a yes per verified patch", BLUE),
                                        ("containment", "the IC, per target", RED)]):
        y = 190 + i * 28
        s.pill(830, y, 120, lane, c)
        s.text(966, y + 17, who, 13, SUB, anchor="start")
    s.arrow("M742 196 L 808 196", "G", 2)
    s.box(810, 330, 360, 104, RED, 2)
    s.text(990, 360, "incident-response", 20, FG, 700)
    s.text(990, 383, "case file · log sweep · gated plan · sitreps", 13, SUB)
    s.text(990, 404, "ir.py open --from-handoff", 13, DIM, font=MONO)
    s.text(990, 424, "cve-triage starts one for a KEV or malicious package", 11.5, DIM)
    s.arrow("M742 370 L 808 370", "r", 2)
    s.arrow("M990 312 L 990 328", "r", 1.6)
    s.text(1000, 324, "containment result", 11.5, DIM, anchor="start")
    s.card(810, 452, 360, 60, "pipeline + dashboard", "runs it all per company · a board by lane", stroke=EDGE)
    # logs go only to incident-response: route along the bottom and up the right margin
    s.out.append(f'<path d="M192 495 L 215 495 Q 222 495 222 502 L 222 560 Q 222 567 229 567 L 1176 567 '
                 f'Q 1186 567 1186 557 L 1186 392 Q 1186 382 1176 382" fill="none" stroke="{DIM}" '
                 'stroke-width="1.4" stroke-dasharray="4 4" marker-end="url(#arg)"/>')
    s.text(700, 586, "exported logs → ir.py sweep", 12, DIM, font=MONO)
    # bottom band: the factory and people
    s.box(30, 610 - 0, 1140, 40, VIOLET, 1.5, fill="#16141d")
    s.text(600, 636, "factory: code sequences the loop · a model gets one bounded phase, no tools · people approve "
                     "in engineer phases", 14, FG, 600)
    return s.done()


def hero() -> str:
    s = Svg(1200, 430, "auto-remediate takes the remediation plans, verified patches and incident handoffs the other "
                       "skills write, and applies them in four lanes, each with its own rule for who says yes: the "
                       "auto-safe batch, review-lane fixes approved one at a time by hash, verified drafted patches, "
                       "and containment the incident commander picks. It rescans before every write, commits each fix "
                       "on a local branch with a PR description and an audit log, and never pushes")
    s.text(600, 52, "Applies what the skills computed, and nothing it wrote itself", 26, FG, 600)
    s.text(600, 82, "Rescans before every write. One commit per fix on a local branch. Never pushes.", 15, DIM)
    ins = [("remediation-plan/v1", "from the five scanners", GREEN), ("patch + verify.json", "mkpatch --verify passed", BLUE),
           ("incident-handoff/v1", "tools · MCP servers to cut", RED)]
    for i, (t, sub, c) in enumerate(ins):
        y = 120 + i * 92
        s.box(40, y, 260, 72, c, 1.6)
        s.text(170, y + 32, t, 15, FG, 700, font=MONO)
        s.text(170, y + 54, sub, 12.5, SUB)
        s.arrow(f"M302 {y + 36} C 340 {y + 36}, 340 {226 + (i - 1) * 40}, 378 {226 + (i - 1) * 40}")
    s.box(380, 112, 440, 300, GREEN, 2)
    s.text(600, 146, "auto-remediate", 22, FG, 700)
    lanes = [("auto-safe", "the skill's exact change", "one yes for the batch", GREEN),
             ("review", "exact change + review_risk", "a person, per fix, bound to its hash", AMBER),
             ("drafted patch", "verified by the skill", "a person, per patch", BLUE),
             ("containment", "tool or MCP server off", "the incident commander, per target", RED)]
    for i, (lane, what, who, c) in enumerate(lanes):
        y = 166 + i * 60
        s.pill(400, y, 124, lane, c)
        s.text(540, y + 11, what, 13.5, FG, 600, anchor="start")
        s.text(540, y + 30, who, 12.5, SUB, anchor="start")
    s.arrow("M822 262 L 878 262")
    s.box(880, 112, 280, 300, EDGE, 1.5)
    s.text(1020, 146, "On a local branch", 17, FG, 700)
    outs = [("sec/auto-remediate-<run>", "one commit per fix", True), ("PR description", "findings · risks · checklist", False),
            ("audit log (.jsonl)", "every edit's hash and result", False), ("containment result", "for ir.py update", False),
            ("nothing pushed", "you open the PR", False)]
    for i, (t, sub, mono) in enumerate(outs):
        y = 176 + i * 46
        s.text(900, y, t, 14, FG, 600, anchor="start", font=MONO if mono else SANS)
        s.text(900, y + 18, sub, 12, SUB, anchor="start")
    return s.done()


def main(argv):
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent.parent
    targets = {root / "docs" / "images" / "suite.svg": suite(),
               root / "skills" / "auto-remediate" / "images" / "01_auto_remediate_hero.svg": hero(),
               # the explainer loads images only from its own folder (img-src 'self' on the site)
               root / "skills" / "auto-remediate" / "explainer" / "auto-remediate-hero.svg": hero()}
    for p, text in targets.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
