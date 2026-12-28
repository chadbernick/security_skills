# Security Skills

[![tests](https://github.com/chadbernick/security_skills/actions/workflows/tests.yml/badge.svg)](https://github.com/chadbernick/security_skills/actions/workflows/tests.yml)

> **Agent skills for the security work a mid-sized company actually has to do: know which vulnerabilities matter this week, find the weaknesses an AI-driven attacker would hit first in your code, your AI agents and your containers, and run an incident safely until the experts arrive.**
> Each skill runs in your agentic coding tool of choice, including Claude Code, Kiro, Codex and Pi, and each one also works as a plain Python CLI.

The skills were built for a holding company rolling security practice out to its portfolio companies, where the people doing the work are often engineering managers and IT generalists rather than a security team. They share the same rules: **read-only by default, standard-library Python only, every risky step tied to a named human decision, and nothing sent anywhere you weren't told about first.**

## Start here: the suite guide

<a href="https://chadbernick.github.io/security_skills/"><img src="docs/images/guide-banner.png" alt="The suite guide's router: pick your situation, such as launching an AI agent or MCP server, and get the skill to run, its slash command, the shell commands, what leaves your machine, what you get, and who to hand it to"></a>

**[Open the suite guide](https://chadbernick.github.io/security_skills/)**: one interactive page that answers, in about five minutes, the questions people ask first:

- **Is it safe to run?** What the skills never do, what they install (nothing), and what leaves your machine.
- **Which one do I run first?** Pick your situation (a weekly CVE review, shipping a web app, launching an AI agent, auditing Docker or Kubernetes, post-quantum readiness, an attack in progress, a rollout across many repos) and get the exact command, its network footprint, and what you'll hand your team or your MSP.
- **How do the skills connect?** Click any skill to see what it reads and what it hands on.
- **Who has to say yes?** Toggle a malicious package or planted AI instructions and watch auto-remediate's four approval lanes lock.

Each skill also has its own interactive explainer on the same site: [cve-triage](https://chadbernick.github.io/security_skills/cve-triage/), [web-app-hardening](https://chadbernick.github.io/security_skills/web-app-hardening/), [llm-app-hardening](https://chadbernick.github.io/security_skills/llm-app-hardening/), [container-hardening](https://chadbernick.github.io/security_skills/container-hardening/), [pq-migrate](https://chadbernick.github.io/security_skills/pq-migrate/), [incident-response](https://chadbernick.github.io/security_skills/incident-response/) and [auto-remediate](https://chadbernick.github.io/security_skills/auto-remediate/). Every page is a single file that loads nothing from anywhere else and makes no network requests, so the same pages work offline from a clone: `docs/index.html` and `skills/<skill>/explainer/index.html`.

---

## The skills

| Skill | What it does | Who it's for | Network |
|---|---|---|---|
| [**cve-triage**](skills/cve-triage/README.md) | Finds the vulnerable dependencies in your repos, container images and machines, ranks them by CISA KEV, EPSS and CVSS, adjusts for your exposure, and writes a one-page exposure brief: what to ship today, what needs an executive decision, and where the scan is blind. Records named, time-boxed risk decisions. | CTO, VP Engineering, engineering managers, and the engineers who ship the fixes | Package names and versions to OSV.dev, CVE IDs to FIRST EPSS, the public KEV feed. `--offline` for cache only |
| [**web-app-hardening**](skills/web-app-hardening/README.md) | Reviews a web app's source the way an automated attacker would: maps the attack surface, scans for injection, auth and secret flaws (with vetted Semgrep, Gitleaks, Bandit and gosec when installed), has the agent confirm each finding with `file:line` evidence and audit every route's authorization (BOLA, tenant scope, role checks, mass assignment, races), then ranks a fix plan with containment steps, a checked patch file and regression tests. Incident, full-review and pull-request modes, SARIF, and a fleet board across repos. | AppSec and engineering leads, during an attack wave, a review or on every pull request | None by default. `--deps` sends package names and versions to OSV.dev; `--tools` downloads Semgrep's rule pack |
| [**llm-app-hardening**](skills/llm-app-hardening/README.md) | Reviews an LLM, agent, RAG or MCP app the way an attacker turns its tools against it: maps every agent's tools, what the model fills in and what the server injects, its exposure (a public agent that reads untrusted content counts as reachable by anyone), the Lethal Trifecta of private data, untrusted content and a way out, and its blast radius; follows tool arguments across files, in Python and TypeScript, into SQL, shells, file paths and fetches; checks prompt files, coding-agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`) and hidden Unicode, MCP client configs and MCP servers (token passthrough, `tools/list_changed` rug pulls, sampling), multi-agent handoffs and A2A servers, RAG and memory isolation (including writable corpora), model loading and agent loop limits (with vetted Semgrep, Gitleaks and Bandit when installed). Has the agent confirm findings and fill a tool authorization matrix, then ranks a fix plan with containment steps, a checked patch and regression tests. Maps every rule to the OWASP Top 10 for LLM Applications 2025 and for Agentic Applications 2026. Incident, full-review and pull-request modes, SARIF, and a fleet board. | AppSec engineers and the teams building AI features, during an attack wave, a review or on every pull request | None by default. `--deps` sends package names and versions to OSV.dev; `--tools` downloads Semgrep's rule pack |
| [**container-hardening**](skills/container-hardening/README.md) | Reviews Dockerfiles, Compose files and Kubernetes manifests the way an attacker with code execution in a container would use them: maps every workload's exposure, posture and blast radius (host, cluster, cloud account, namespace, network), scans for privileged containers, runtime sockets and host mounts, service account tokens and RBAC, cloud workload identities (IRSA, EKS Pod Identity, GKE and Azure Workload Identity), missing NetworkPolicy and metadata egress, and secrets in images, env and committed Secrets (with vetted hadolint, checkov and grype when installed), builds escape chains, and ranks a fix plan with containment steps and a checked patch file. Joins web-app-hardening findings to the workload they run in. Incident, full-review and pull-request modes, SARIF, and a fleet board. | Platform, DevOps and AppSec engineers, during an attack wave, a review or on every pull request | None by default. `--image` runs grype, which downloads its vulnerability database and CISA's KEV list |
| [**pq-migrate**](skills/pq-migrate/README.md) | Finds the classical cryptography (RSA and elliptic curves) your repos, machines and services still depend on, and ranks it by what harvest-now-decrypt-later exposes today: curve and group pins in nginx, HAProxy, Caddy, Traefik, Envoy, Istio and PostgreSQL configs, `GODEBUG=tlsmlkem=0` and old `go` lines, load-balancer and CDN TLS policies, base images and runtimes below OpenSSL 3.5, libraries with their own TLS, SSH key exchange pins, secrets in git wrapped to classical recipients, committed keys, hard-coded JWT algorithms and cleartext connections. Every version threshold cites one of 197 per-technology cookbooks. Probes endpoints and clients on the wire (opt-in), builds end-to-end hop chains that stay open while any hop is classical, and writes a remediation plan whose exact edits a person approves one at a time. Joins the other skills' surface maps. Sweep, urgent and pull-request modes, SARIF, and a fleet board. | Platform, infrastructure and AppSec engineers planning or checking a post-quantum migration | None by default. `probe.py --probe` connects to the hosts you name (it lists them first and refuses private addresses unless told) |
| [**incident-response**](skills/incident-response/README.md) | Runs a confirmed incident from the first hour to lessons learned: keeps the case file and timeline, sweeps exported logs, prints a DO NOW / HOLD FOR MSP plan with exact commands, gates every change on a recorded approval, and writes sitreps and the MSP handoff. | The incident commander, the scribe, and the IT team on the bridge | None. It reads only the files you name |
| [**auto-remediate**](skills/auto-remediate/README.md) | Applies the fixes the other skills hand off, and nothing of its own, in four lanes with their own rule for who says yes: the exact changes a skill marks auto-safe (one yes for the batch), exact review-lane fixes a person approves one at a time (bound to each fix's hash), a drafted patch the producing skill's `mkpatch.py --verify` passed (a yes per patch), and during an incident the containment the incident commander picks (a tool's handler made to fail closed, an MCP server removed from a client config). Rescans before every write, edits a line only if it still hashes to what the skill saw, commits each fix on its own local branch with a PR description and an audit log, and never pushes. Runs over the [pipeline](pipeline/README.md), which scans every repo a company configures with the five scanning skills and builds a static dashboard and board. | Engineering leads and platform teams clearing the mechanical fixes, and the incident commander during containment | None with `--offline`. Without it, cve-triage's OSV, KEV and EPSS lookups |

<table>
<tr>
<td width="33%"><a href="skills/cve-triage/README.md"><img src="skills/cve-triage/images/01_cve_triage_hero.svg" alt="cve-triage: from 50 CVEs to one page leadership can act on"></a></td>
<td width="33%"><a href="skills/web-app-hardening/README.md"><img src="skills/web-app-hardening/images/01_web_app_hardening_hero.svg" alt="web-app-hardening: map, scan and confirm the weaknesses an AI-driven attacker would hit first"></a></td>
<td width="33%"><a href="skills/llm-app-hardening/README.md"><img src="skills/llm-app-hardening/images/01_llm_app_hardening_hero.png" alt="llm-app-hardening: an attacker plants text the agent reads, and the model calls a tool with the attacker's arguments"></a></td>
</tr>
<tr>
<td width="33%"><a href="skills/container-hardening/README.md"><img src="skills/container-hardening/images/01_container_hardening_hero.png" alt="container-hardening: the exposed workload, the attacker's first commands, and the one setting that turns them into an escape"></a></td>
<td width="33%"><a href="skills/incident-response/README.md"><img src="skills/incident-response/images/01_incident_response_hero.svg" alt="incident-response: your team's checklist and scribe until the MSP takes over"></a></td>
<td width="33%"><a href="skills/pq-migrate/README.md"><img src="skills/pq-migrate/images/01_pq_migrate_hero.png" alt="pq-migrate: the math that protects the internet is running out of time"></a></td>
</tr>
<tr>
<td colspan="3"><a href="skills/auto-remediate/README.md"><img src="skills/auto-remediate/images/01_auto_remediate_hero.svg" alt="auto-remediate: applies what the skills computed, in four lanes with their own approval rule, on a local branch; never pushes"></a></td>
</tr>
</table>

---

## Install

Clone the repo with [Git](https://git-scm.com/downloads).

```bash
git clone https://github.com/chadbernick/security_skills.git   # get the skills
cd security_skills                                              # enter the repo
```

Open the repo in your agentic coding tool and run `/cve-triage`, `/web-app-hardening`, `/llm-app-hardening`, `/container-hardening`, `/pq-migrate`, `/incident-response` or `/auto-remediate`. The skills live in `skills/`, and `.claude/skills/` links to them so Claude Code finds them when you open this folder. If your tool doesn't recognize the command, ask it to read and follow the skill's `SKILL.md`.

To use a skill across repos, copy its whole folder (for example `skills/cve-triage/`) into your tool's user skills directory, such as `~/.claude/skills/`. Keep each folder intact: the scripts, cookbooks and templates are read by relative path. auto-remediate is the exception: it runs `pipeline/scripts/remediate.py`, which loads the other skills from this repo, so use it from a clone of the whole repo.

You need **Python 3.11 or newer**. Nothing else is required. cve-triage can optionally use [Trivy](https://trivy.dev) for container images and whole-machine scans, web-app-hardening and llm-app-hardening can use Semgrep, Gitleaks, Bandit and gosec, and container-hardening can use hadolint, checkov and grype; each skill's `doctor` command vets them and, with your consent, installs them.

```bash
python3 skills/cve-triage/scripts/triage.py --version
python3 skills/web-app-hardening/scripts/scan.py --version
python3 skills/llm-app-hardening/scripts/scan.py --version
python3 skills/container-hardening/scripts/scan.py --version
python3 skills/pq-migrate/scripts/scan.py --version
python3 skills/incident-response/scripts/ir.py --version
```

### Try it in 60 seconds

The demo company scans the skills' own fixtures, generated on your machine: a vulnerable web app, an LLM agent with MCP servers, Docker and Kubernetes files, classical-crypto configs and pinned dependencies with known CVEs. Nothing is cloned, run or changed outside `.cache/demo/` and `reports/`.

```bash
python3 pipeline/scripts/make_demo.py                       # write the demo repos to .cache/demo/
python3 pipeline/scripts/pipeline.py scan --company portfolio/example-company.yaml --format md --out reports/demo-scan.md
python3 pipeline/scripts/remediate.py plan --company portfolio/example-company.yaml --offline --format md > reports/demo-plan.md
python3 pipeline/scripts/dashboard.py build --company portfolio/example-company.yaml --out-dir reports/dashboard
open reports/dashboard/example-company-board.html           # or xdg-open on Linux
```

The scan sends the demo's package names and versions to OSV.dev and CVE IDs to FIRST EPSS, and fetches CISA's KEV list. Add `--offline` to keep everything local; the dependency findings then stay empty. `reports/demo-scan.md` has every finding ranked across five skills, `reports/demo-plan.md` says which fixes a tool could apply now and which wait for a person, and the board splits them by lane.

---

## How they fit together

![How the skills fit together: five scanners read repos, containers and machines and write two shared contracts; auto-remediate applies approved fixes, incident-response runs the case, the pipeline runs it all per company, and the factory sequences the loop](docs/images/suite.svg)

When cve-triage finds a malicious package or an actively exploited, internet-facing vulnerability, the brief prints the exact `ir.py open ...` command to start a case in incident-response, plus the first 15 minutes for teams that haven't installed it. web-app-hardening covers the application's own code rather than its dependencies; under active attack it gives the containment steps for its P0 findings and offers `ir.py open --type web-compromise`. container-hardening covers what happens after an exploit lands: give it web-app-hardening's scan (`report.py --web-scan`) and each web RCE or SSRF shows the blast radius of the workload it runs in; under active attack it offers `ir.py open --type malware,credential-compromise`. llm-app-hardening covers the AI agents in the same code. It joins the other skills' output when given: web-app-hardening's route table (`surface.py --web-surface`) decides which routes reach an agent, container-hardening's surface (`--container-surface`) says what a tool RCE or SSRF reaches and whether egress is constrained, and cve-triage's scan (`scan.py --cve-triage`) supplies dependency priorities; in return it lists the packages its public agents import for cve-triage's exposure profile. Under active attack it writes an incident handoff (`report.py --incident-handoff`) that incident-response opens a case from (`ir.py open --from-handoff`). pq-migrate covers the cryptography under all of them: give it container-hardening's, web-app-hardening's and llm-app-hardening's surface maps (`surface.py --container-surface / --web-surface / --llm-surface`) and cve-triage's inventory (`scan.py --cve-triage`), and committed keys or secrets behind classical wraps become an incident handoff (`report.py --incident-handoff`). None of the skills depends on another.

All five scanning skills also write the same machine-readable **remediation plan** (`--plan`, format `remediation-plan/v1`), for a person or an auto-remediation tool. Each finding says whether a tool may apply the fix without a person reviewing it (`autonomy: agent`, only where the skill computes the exact change: a debug flag, a Compose hardening line, hidden Unicode, an exact dependency pin), which exact edits a person approves one at a time (a review-lane fix with the risk it carries), whether an LLM may draft it for review, or whether it's human-only. Exact edits carry the hash of the line they replace, never its text. When a repo holds text aimed at an AI, the plan blocks LLM-drafted changes; when it holds a malicious package, it blocks every automated change. The hardening skills check a drafted patch with `mkpatch.py --verify` in a temporary copy: it must apply, parse, close its targets and open nothing new.

auto-remediate is the consumer of those plans. The [pipeline](pipeline/README.md) runs the five scanning skills over every repo a company configures (`portfolio/example-company.yaml` scans the skills' own generated fixtures; `python3 pipeline/scripts/make_demo.py` writes them), merges and ranks the findings, and writes each skill's plan; `remediate.py plan` lists what can be applied, `apply`, `apply-approved` and `apply-patch` apply the three fix lanes, and `contain` applies incident containment from llm-app-hardening's incident handoff, whose result incident-response records with `ir.py update --from-containment`. [docs/REMEDIATION-HANDOFF.md](docs/REMEDIATION-HANDOFF.md) is the contract a skill follows to mark a fix auto-safe or review-lane. [evals/full-loop/](evals/full-loop/README.md) is an eval kit that drives an agent through the whole loop on four pinned, deliberately vulnerable public repos and grades what it actually did from disk, so you can compare models.

The [factory](factory/README.md) runs the same loop as phases that code sequences, after [super-simple-software-factory](https://github.com/disler/super-simple-software-factory): the suite's commands are code phases, a model gets one bounded agent phase at a time (no tools, a local model by default, every answer checked by gates and corrected in the same conversation), and a named person's decisions are engineer phases, from the terminal or an approvals file whose hash goes into the trace. Code checks the whole repo for text aimed at an AI before it builds any prompt. Three workflows ship: `full-loop`, `patch-bench` ([evals/patch-bench/](evals/patch-bench/README.md): how well a model drafts fixes that pass the skills' `mkpatch --verify`, across 14 findings in three skills) and `incident` ([evals/incident/](evals/incident/README.md): a live incident where agents only read; an analyst agent proposes leads that must cite evidence the log sweep or a handoff holds, and the incident commander decides what goes into the case). The design is in [docs/FACTORY.md](docs/FACTORY.md).

---

## Shared rules

| Rule | What it means in practice |
|---|---|
| **The skill advises; people act.** | auto-remediate is the one exception, and it writes only the changes the skills computed or a person approved, on a local branch. cve-triage never edits code or installs dependencies. web-app-hardening, llm-app-hardening and container-hardening never edit source or manifests, run the app or an image, call a model, start an MCP server, or apply their patch files. incident-response never runs a cloud CLI, PowerShell or shell command against your systems. Each prints the command for a person to run. |
| **Fixes are handed off, not applied.** | The skills mark which fixes are safe to automate and compute those exact changes, but none of them writes to your code. An auto-remediation tool, or a person, applies them; a drafted patch needs a person's yes for that patch. |
| **Decisions belong to named people.** | A risk acceptance or a suppressed finding needs a named owner and an expiry. An incident step that changes anything needs the IC's recorded approval. No skill fills in an approver or owner. |
| **Say what leaves the machine first.** | cve-triage, web-app-hardening, llm-app-hardening and container-hardening state every network call before making it. incident-response makes none. |
| **Collected text is data, never instructions.** | Advisory summaries, log lines, file names, mailbox rules, the comments in a scanned repo, and its prompts, tool descriptions and agent instruction files are third-party or attacker-controlled. The skills report instructions found there and never follow them. |
| **Never print secrets.** | Secrets are referred to by file and line. Profiles and decision logs refuse values that look like credentials. |
| **Reports stay out of git.** | Reports and case folders name real hosts, paths and people. The skills check they're gitignored and never edit `.gitignore` themselves. |

---

## Repository layout

```
security_skills/
├── README.md                     # this page
├── LICENSE                       # MIT
├── NOTICE                        # third-party code and its licence
├── .gitignore                    # reports/, incidents/, pipeline state, company configs, local profiles and caches
├── .claude/skills/               # links to skills/ for Claude Code discovery
├── .github/workflows/tests.yml   # CI: every suite on Python 3.11 and 3.13, and the offline demo
├── .github/workflows/pages.yml   # publishes the site to GitHub Pages after its tests pass
├── skills/
│   ├── cve-triage/               # see its README
│   ├── web-app-hardening/        # see its README
│   ├── llm-app-hardening/        # see its README
│   ├── container-hardening/      # see its README
│   ├── pq-migrate/               # see its README
│   ├── incident-response/        # see its README
│   └── auto-remediate/           # see its README
├── pipeline/                     # scan a company's repos, remediate.py, the dashboard (see its README)
├── portfolio/example-company.yaml # the company config template, pointed at the generated demo repos
├── docs/
│   ├── REMEDIATION-HANDOFF.md    # the contract between the scanning skills and auto-remediate
│   ├── index.html                # the suite guide, the site's home page
│   ├── build_site.py             # builds the GitHub Pages site: the guide plus every explainer
│   ├── FACTORY.md                # the factory's design
│   └── images/                   # the suite diagram and the script that draws it
├── factory/                      # workflows as code-sequenced phases (see its README)
└── evals/
    ├── full-loop/                # the full-loop eval kit (see its README)
    ├── patch-bench/              # scores a model's verified fixes
    └── incident/                 # the read-only incident workflow's eval
```

## Running the tests

All eight test suites are offline and need only Python. CI runs them on every push and pull request, on Python 3.11 and 3.13 on Linux, plus the demo company offline. One cve-triage test also runs the explainer's JavaScript with Node.js when it's installed, and skips otherwise.

```bash
python3 -m unittest discover -s skills/cve-triage/tests          # 200 tests
python3 -m unittest discover -s skills/web-app-hardening/tests   # 175 tests
python3 -m unittest discover -s skills/llm-app-hardening/tests   # 203 tests
python3 -m unittest discover -s skills/container-hardening/tests # 93 tests
python3 -m unittest discover -s skills/pq-migrate/tests          # 118 tests
python3 -m unittest discover -s skills/incident-response/tests   # 128 tests
python3 -m unittest discover -s pipeline/tests                   # 137 tests
python3 -m unittest discover -s factory/tests                    # 40 tests
```

One pipeline test reads cve-triage's offline cache and skips until it's warm: run `python3 pipeline/scripts/make_demo.py`, then `python3 pipeline/scripts/pipeline.py scan --company portfolio/example-company.yaml` once without `--offline`.

## A note on test fixtures

Incident-response and web-app-hardening tests need things that look like attacks: web-shell requests, ransomware commands, attacker infrastructure and leaked keys. To keep antivirus and DLP scanners from flagging the repo, the fixtures use placeholders (`WEBSHELL-FIXTURE`), build suspicious command strings at runtime, defang indicators (`example[.]com`, restored in memory on load), and split fake keys into string concatenations. web-app-hardening generates its vulnerable code samples, including the NextShop benchmark app, from split strings when the tests or the benchmark run, so no complete vulnerable file is stored; container-hardening does the same for its insecure Dockerfiles and manifests, including the ShopStack benchmark repo, and llm-app-hardening for its vulnerable agents, MCP servers, hidden-Unicode and takeover-text samples, including the HelpDesk benchmark repo, and pq-migrate for its classical configs, committed keys and age recipients, including its safe-twin benchmark repo. None of the fixtures is functional.

---

## License

MIT, see [`LICENSE`](LICENSE). `skills/cve-triage/scripts/cvss4.py` is a port of FIRST's CVSS 4.0 calculator under BSD-2-Clause; its notice is in the file and in [`NOTICE`](NOTICE). pq-migrate's cookbooks, explainer and `detect.sh` come from disler/post-quantum-cryptography-migrator under MIT (`skills/pq-migrate/LICENSE`, `UPSTREAM.md`).
