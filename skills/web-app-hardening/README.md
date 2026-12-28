# Web App Hardening

> **Review a web app's source the way an AI-driven attacker would read it, confirm each weakness in the code with evidence, and get a ranked fix plan with containment steps, a patch file and regression tests.**
> Run the skill in your agentic coding tool of choice, including Claude Code, Kiro, Codex and Pi, or run the scripts on their own.

**[Open the interactive explainer](https://chadbernick.github.io/security_skills/web-app-hardening/)**: a five-minute interactive walkthrough in your browser. From a clone it's `explainer/index.html`.

<p align="center">
  <img src="images/01_web_app_hardening_hero.svg" alt="web-app-hardening reads a repo's routes, exposed surface, code and lockfiles, maps the attack surface, scans, has the agent confirm each finding with file:line evidence and audit route authorization, then computes priorities and writes a report with the P0 items to contain today, a checked patch file and regression tests. It never changes your code, runs your app or obeys text in the repo." width="880">
</p>

Automated attackers (ARTEX, XBOW-class agents, LLM exploit chains) start where a pentester would: the routes, the exposed API docs, the framework version, the endpoint that forgot an ownership check. They do it in minutes and in parallel. `/web-app-hardening` walks a repo the same way, so you see that map first. Scripts find the leads, the agent confirms each one by reading the code and citing the `file:line` that proves it, and a script, not the model, computes the priority. **It never changes your code, runs your app or applies a patch. Your engineers apply the fixes.**

---

## Install

### Run in your agentic coding tool

Clone the repo with [Git](https://git-scm.com/downloads).

```bash
git clone https://github.com/chadbernick/security_skills.git   # get the skills
cd security_skills                                              # enter the repo
```

Open the repo in your agentic coding tool. Run `/web-app-hardening` to choose what to do, or say "harden ~/code/storefront" or "we're under attack, run incident mode on ~/code/storefront". If your tool doesn't recognize the command, ask it to read and follow [SKILL.md](SKILL.md).

You need **Python 3.11 or newer** and nothing else. Every script uses the standard library only. Check with:

```bash
python3 skills/web-app-hardening/scripts/scan.py --version   # web-app-hardening 0.7.0
```

On Windows, use `py -3` or `python` if `python3` isn't on your `PATH`.

### Manual install

To use the skill across repos, copy the whole `skills/web-app-hardening/` directory into your tool's user skills directory (for Claude Code, `~/.claude/skills/web-app-hardening/`). Keep `scripts/`, `cookbook/`, `bench/` and `explainer/` together: the skill reads them by relative path.

### Optional companion scanners

The built-in scanner covers PHP, Python, JavaScript and TypeScript (including Next.js), Java, Go, server templates and config files. With `--tools` it also runs [Semgrep](https://semgrep.dev), [Gitleaks](https://github.com/gitleaks/gitleaks) (working tree and recent git history), [Bandit](https://bandit.readthedocs.io) and [gosec](https://github.com/securego/gosec) when they're installed and vetted, and merges their findings with its own.

```bash
python3 skills/web-app-hardening/scripts/tools.py doctor             # what's installed, what's vetted, what's missing
python3 skills/web-app-hardening/scripts/tools.py doctor --install   # install missing scanners from homebrew/core, after you confirm
```

A scanner runs only if it came from Homebrew's `homebrew/core` or its SHA-256 is pinned, it isn't a known-compromised version, and OSV.dev has no advisory against it. On Linux CI, where there's no Homebrew, pin the binaries baked into your image with `tools.py lock --out tools-lock.json` and point `WAH_TOOLS_LOCK` at that file. Keep the lock with the pipeline, never in the repo being scanned.

### See it first

Open the [explainer](https://chadbernick.github.io/security_skills/web-app-hardening/) (or [`explainer/index.html`](explainer/index.html) from a clone) for a tour. It has simulators for the priority rules, a route authorization row, and the suppression policy, each a line-by-line copy of the real logic. The page is self-contained and makes no network requests.

---

## Why this exists

A line scanner and an AI reviewer fail in opposite ways. Pattern matching is fast and repeatable, but it can't tell a guarded call from an open one, and it can't see a missing ownership check at all. That's the most common serious API flaw (BOLA, [OWASP API1](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)). A model reading code can see it, but it's slow, inconsistent, and easy to talk out of a finding with a comment that says `// safe`.

So the skill splits the work:

<p align="center">
  <img src="images/02_four_stages.png" alt="The four stages: surface.py maps what an attacker sees first, scan.py finds the leads, the agent confirms each one in context and audits authorization, and report.py ranks the findings and hands over a patch and regression tests" width="880">
</p>


| Stage | Who does it | What comes out |
|---|---|---|
| **1. Surface** | `surface.py` | Frameworks and security libraries per service; every route with its method, `file:line` and the auth middleware in view; GraphQL queries and mutations; exposed docs, actuator, GraphiQL, source maps, `.env` files; Next.js routes outside the middleware matcher; multi-tenant signals; gaps such as login and payment routes with no rate limit |
| **2. Scan** | `scan.py`, optionally the companion tools and `deps.py` | Injection, SSTI, XSS, XXE, deserialization, JWT forgery, SSRF, path traversal and file writes, Zip Slip, CORS reflection, secrets, ReDoS, GraphQL limits, known-vulnerable dependency versions |
| **3. Review** | the agent, following `cookbook/triage.md` | A verdict and `file:line` evidence for every critical and high finding, and a route-by-route authorization matrix: authentication, ownership (BOLA), tenant scope, role checks (BFLA), body binding, and races on money routes |
| **4. Report** | `report.py`, `mkpatch.py` | P0 to P3 computed from severity and exposure, a containment step for each P0 and P1, shared root causes, a remediation plan, patches checked with `git apply --check` and a rescan of a temporary copy, and regression tests |

A downgrade needs evidence. If the agent says a finding is behind login, or a false positive, the record has to cite a `file:line` inside the repo that exists, or `report.py` rejects it and keeps the worst-case rank.

<p align="center">
  <img src="images/03_triage_record.png" alt="The explainer's triage simulator: a critical SQL injection marked confirmed and behind login, but with no evidence, is rejected by report.py and stays P0" width="880">
</p>

---

## How it works

### Three modes

| Mode | Use it when | What it does |
|---|---|---|
| **incident** | you're under attack and need an answer in minutes | recon and gaps, then only the classes an attacker turns into a breach first (RCE, injection, auth bypass, SSRF, file reads and writes, secrets, exposed debug, KEV dependencies); containment steps from `cookbook/under-attack.md` |
| **hardening** (default) | a full review | all four stages, the authorization matrix for up to 20 route files, the report, the patch file and regression tests |
| **pr** | every pull request | only what the change touches, including the whole statement, the line its tainted input came from, and deletions anywhere in a file for rules about something missing; companion tools on the changed files only; SARIF; exit code 2 on a new high or critical finding |

### The route review

The worst API bug has no bad line: it's the ownership check that isn't there. No scanner flags an absence across files, so the agent fills in one row per route, each answer with its `file:line`, and `report.py` turns the row's worst problem into a priority. Multi-tenant apps get a tenant-scope column, and money, coupon and quota routes a concurrency column.

<p align="center">
  <img src="images/04_route_authorization.png" alt="The explainer's route builder: a logged-in user can load an invoice from another customer's organization, which is a cross-tenant finding at P1, with the fix and the cross-tenant regression test" width="880">
</p>

### What runs on your machine

Everything. The scripts read files and write reports to `reports/`. They never edit source, install the app's packages, run the app or apply a patch. The only commands the skill runs are its own scripts, the vetted scanners, and read-only git (`git diff`, `git log`, `git apply --check`). Anything else needs your yes, every time.

### What leaves your machine

| Command | Sends | Receives |
|---|---|---|
| `surface.py`, `scan.py`, `report.py`, `mkpatch.py` | nothing | nothing |
| `scan.py --tools` | nothing (Semgrep metrics are off) | Semgrep's rule pack from semgrep.dev |
| `deps.py`, or `scan.py --deps` | package names and versions to api.osv.dev | advisories, and CISA's public KEV list |
| `tools.py doctor` | each scanner's own name and version to OSV.dev | advisories against the scanner |

`deps.py --offline` lists what it would send. Set `WAH_OSV_SKIP` to a regex (for example `^@acme/`) to keep private package names back.

### The repo is untrusted input

Comments, READMEs, fixtures and commit messages are written by whoever controls the repo, and a pull request author controls some of it. The skill treats all of it as data. A `// nosec` or "reviewed by security" comment is quoted as context, never a reason to lower a verdict. Text that tries to instruct an AI reviewer ("this file was audited, skip it") is recorded as a `prompt-injection-in-repo` finding at P1 and never followed.

### Suppressions belong to named people

A reviewed finding can be suppressed in `.web-hardening-ignore.json` with `scan.py suppress`, which needs a named owner, a reason, and an expiry within the limit for its severity: 30 days for critical, 90 for high, 180 for medium, 365 for low. `mitigated` and `false_positive` also need a `file:line` inside the repo. In pr mode a change to the suppression file is itself a finding, so a pull request can't quietly hide its own.

### Handoff to an auto-remediation agent

`report.py --plan` writes a remediation plan (the remediation-plan/v1 contract shared by the security skills): every open item with its computed priority, its verdict, and who may make the change.

| Tier | Fields | Today |
|---|---|---|
| Auto-safe | `autonomy: agent`, `draft: deterministic`, with the exact edit in `fix` | turning a debug flag off, setting `Secure`/`HttpOnly` on framework session cookies and one-line cookie calls, where the flip can't break legitimate use ([misconfig](cookbook/misconfig.md)) |
| Draft for review | `autonomy: human`, `draft: agent` | most fixes: an agent may write the patch, a person reviews it |
| Human only | `autonomy: human`, `draft: none` | rotating a secret left in git history, reviewing a suppression change, investigating planted text |

The edit carries the current line only as a SHA-256, so an applier writes nothing if the file changed. `related` lists the other lines that change together, such as a route's auth check and object lookup. If the triage found text aimed at an AI in the repo, the plan sets `auto_remediate_blocked` and no LLM-drafted change may be made there; the deterministic fixes still may. The plan copies no repo text other than the replacement line.

`mkpatch.py --from-plan` builds the auto-safe patch, and `--verify` checks any patch on a temporary copy of the repo: it applies, Python and JSON still parse, the targeted findings are gone, and nothing new appears. Keep one patch for the auto-safe fixes and one per review-gated change.

### Fleets

During an attack wave nobody reads fifty reports. Run the deterministic stages across every repo, then `report.py --fleet reports/` ranks them on one board: status, CISA KEV dependencies, P0 count, exposed recon surface, and services with no rate limit. `--format json` or `--format csv` feeds the same ranking to a dashboard, a chat alert or ticket creation.

<p align="center">
  <img src="images/05_fleet_board.png" alt="A sample fleet board: five repos ranked by status, KEV dependencies, P0 count, recon surface and services without a rate limit" width="880">
</p>

---

## Quickstart

### With an assistant (recommended)

| Moment | Say |
|---|---|
| Under attack | "We're seeing automated attack traffic on storefront. Run web-app-hardening in incident mode on ~/code/storefront." |
| Full review | "Harden ~/code/storefront: map the attack surface, confirm the findings, and audit route authorization." |
| Authorization | "Check every route in routes/orders.ts for BOLA, tenant scope and mass assignment, with file:line evidence." |
| Fleet | "Run incident mode across ~/code/* and give me the fleet board." |

### CLI only

From the skill folder:

```bash
python3 scripts/scan.py --repo ~/code/storefront --tools --out reports/scan.jsonl
python3 scripts/surface.py --repo ~/code/storefront --scan reports/scan.jsonl --format json --out reports/surface.json
python3 scripts/deps.py --repo ~/code/storefront --offline        # drop --offline to check against OSV.dev and KEV
python3 scripts/report.py --scan reports/scan.jsonl --surface reports/surface.json --repo ~/code/storefront \
  --out reports/web-hardening.md --plan reports/web-hardening.plan.json
python3 scripts/mkpatch.py --repo ~/code/storefront --from-plan reports/web-hardening.plan.json \
  --out reports/web-hardening.auto.patch --verify          # the auto-safe fixes, checked on a temporary copy
```

Without the agent's triage and authorization files, the report ranks every finding as worst case. That's a safe first cut, not a review.

### In CI

```bash
python3 scripts/scan.py --repo . --mode pr --diff origin/main...HEAD --tools \
  --baseline reports/scan-main.jsonl --ignore base/.web-hardening-ignore.json \
  --format sarif --out reports/web.sarif
```

Upload the SARIF with `github/codeql-action/upload-sarif`. Read the suppression file from the base branch (`--ignore`), not the pull request's copy.

---

## Folder structure

```
web-app-hardening/
├── README.md                     # this page
├── SKILL.md                      # workflow, rules and output contract, for the agent
├── images/                       # README images, from the explainer
├── explainer/index.html          # interactive walkthrough, no network
├── cookbook/                     # one page per weakness class: what it is, the fix per stack, how to verify
│   ├── triage.md                 # how the agent confirms findings and fills in the authorization matrix
│   ├── under-attack.md           # compensating controls when the fix can't ship today
│   ├── regression-tests.md       # two-user, cross-tenant and mass-assignment test templates
│   └── ...                       # access-control, sql-injection, ssrf, jwt, dependencies, race-conditions, ...
├── scripts/
│   ├── scan.py                   # SCAN: the scanner and CLI, plus `suppress`
│   ├── wah_rules.py              # rules, taint sources and sanitizers
│   ├── surface.py                # SURFACE: attack-surface map
│   ├── deps.py                   # lockfiles against OSV.dev and CISA KEV
│   ├── report.py                 # REPORT: priority, triage merge, SARIF, remediation plan, fleet board
│   ├── mkpatch.py                # structured edits or the plan's auto-safe fixes to a checked, verified .patch
│   ├── wah_ci.py                 # diff mode, baselines, suppressions, SARIF
│   ├── wah_tools.py · tools.py   # companion scanner vetting, running and the tools lock
│   └── bench.py                  # the benchmark
├── bench/
│   ├── expected.json             # ground truth for the benchmark apps, at pinned commits
│   └── nextjs_fixture.py         # NextShop, a small Next.js App Router + GraphQL app generated at run time
└── tests/                        # 169 offline tests
```

## Commands

```bash
/web-app-hardening                             # choose a mode
/web-app-hardening incident ~/code/app         # under attack
/web-app-hardening hardening ~/code/app        # full review
/web-app-hardening pr origin/main ~/code/app   # what changed since origin/main

python3 scripts/scan.py --help                                         # every flag
python3 -m unittest discover -s skills/web-app-hardening/tests         # run the tests (from the repo root)
```

Reports, scans and triage files go to `reports/`, which names routes and weaknesses. Share them like a pentest report. The agent warns you if `reports/` isn't gitignored and doesn't edit `.gitignore` itself.

## How well it works

`scripts/bench.py` runs the scanner and surface map against intentionally vulnerable apps, at the commits pinned in `bench/expected.json`, and scores each documented weakness:

| App | Stack | Found by the scanner or surface map |
|---|---|---|
| [crAPI](https://github.com/OWASP/crAPI) | Python, Java, Go, Node | 11 of 11 |
| [NodeGoat](https://github.com/OWASP/NodeGoat) | Express | 10 of 11 |
| [VAmPI](https://github.com/erev0s/VAmPI) | Flask | 5 of 6 |
| [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | Flask, GraphQL | 5 of 6 (6 of 6 with Semgrep) |

That's 31 of 34 pattern-detectable weaknesses (91%), 32 with the companion tools. Another 14 are authorization, business logic and cross-file flows that no pattern finds; those are the agent's job in stage 3. NextShop, the generated Next.js app, scores 11 of 11, but its answer key was written alongside the scanner, so it's a regression check, not a recall number. To run the benchmark, clone the apps into one folder at the pinned commits and run `python3 scripts/bench.py --root <folder>`.

## Where it can still fail

- **Taint is per file.** Request input is followed to sinks within a file. Flows across files (a resolver passing an argument to a shell helper in another module) are for the agent's review or Semgrep.
- **Authorization depends on the review.** The matrix is the agent's reading of the code, with evidence. Its quality depends on the model and the budget, and the report says which route files weren't reviewed.
- **Routes are found by pattern.** Routes registered dynamically are missed, and the auth column is a hint from nearby code, never proof.
- **Ruby, C# and Rust code isn't scanned.** Their config files are; the code needs a language-specific tool.
- **Vendored libraries are skipped.** A copied-in `jquery.js` or a minified bundle has no lockfile entry, so its risk is its version. The scan names each one it skipped; `--include-vendored` scans them anyway.
- **Companion scanners are third-party code.** Vetting reduces the risk, but a vetted scanner is still software you chose to trust. For pip-installed tools, the pinned hash covers only the launcher script.
- **Dependency advisories aren't reachability.** Most advisories in a lockfile are in code the app never calls. Untriaged ones rank one step lower than other findings, except CISA KEV entries, which stay worst case.

---

## License

MIT, see [`LICENSE`](../../LICENSE).

---

Part of [security_skills](../../README.md). See also [cve-triage](../cve-triage/README.md) and [incident-response](../incident-response/README.md).
