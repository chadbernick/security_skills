# Incident Response

> **Run a confirmed security incident from the first hour to lessons learned, with your own team, until your MSP or IR firm takes over.**
> Run the skill in your agentic coding tool of choice, including Claude Code, Kiro, Codex and Pi, or run the CLI on its own.

**[Open the interactive explainer](https://chadbernick.github.io/security_skills/incident-response/)**: a five-minute interactive walkthrough in your browser. From a clone it's `explainer/index.html`.

<p align="center">
  <img src="images/01_incident_response_hero.svg" alt="Your team runs commands and approves; the skill keeps the case, sweeps exported logs, prints the next safe step and refuses unsafe ones; your MSP or IR firm receives a handoff package with evidence hashes" width="880">
</p>

When a mid-sized company gets hit, the people on the bridge are usually IT generalists, the security lead may be on a plane, and the MSP is engaged but not on the call yet. During a widespread campaign that gap can last days. `/incident-response` is the incident commander's checklist and scribe for that window: it keeps the case file and timeline, sweeps the logs you export, prints the next safe step with the exact command, and refuses the steps that destroy evidence or can't be undone. **It never touches your systems and never uses the network. Your people run every command, and the IC approves every change.**

---

## Install

### Run in your agentic coding tool

Clone the repo with [Git](https://git-scm.com/downloads).

```bash
git clone https://github.com/chadbernick/security_skills.git   # get the skills
cd security_skills                                              # enter the repo
```

Open the repo in your agentic coding tool. Say what's happening in plain words ("a finance user clicked a phishing link and a wire went out an hour ago"), or run `/incident-response first-hour`. If your tool doesn't recognize the command, ask it to read and follow [SKILL.md](SKILL.md).

You need **Python 3.11 or newer** and nothing else. Every script uses the standard library only and makes no network calls. Check with:

```bash
python3 skills/incident-response/scripts/ir.py --version
```

On Windows, use `py -3` or `python` if `python3` isn't on your `PATH`.

### Manual install

To use the skill on the IC's or scribe's laptop without this repo, copy the whole `skills/incident-response/` directory into your tool's user skills directory (for Claude Code, `~/.claude/skills/incident-response/`). Keep `scripts/`, `playbooks/`, `environments/`, `cookbook/`, `data/`, `templates/` and `iac/` together: the skill reads them by relative path.

Install it **before** you need it. The Day-0 profile (contacts, MSP hotline, insurer, account ids) is what turns a generic plan into one with your numbers filled in, and nobody has time to find those during an incident.

### See it first

Open the [explainer](https://chadbernick.github.io/security_skills/incident-response/) (or [`explainer/index.html`](explainer/index.html) from a clone) for a five-minute interactive tour: the gap between "we're hit" and "the MSP is on the case", the DO NOW and HOLD FOR MSP board, a simulator of the safety gates, and a replay of a drill sweep. The page is self-contained and makes no network requests.

---

## Why this exists

The expensive mistakes in an incident are made in the first hours, by capable people working under pressure without a script:

- **Evidence destroyed before anyone saved it.** Isolating, reimaging or terminating a host before snapshots and log exports removes how the attacker got in and what they took. Firewalls, VPN gateways and routers are worse: implants often live only in memory, so a reboot erases them.
- **Irreversible changes before the experts arrive.** Resetting krbtgt twice, deleting accounts or rebuilding servers while the attacker still has another foothold breaks production and tips them off.
- **The money call made too late.** In business email compromise, the bank recall request decides whether funds can be frozen, and it's measured in hours. The [FBI IC3](https://www.ic3.gov/PSA/2024/PSA240911) puts reported BEC losses at $55 billion.
- **Nobody wrote it down.** Afterwards nobody can say who approved which change, and the MSP can't tell your changes from the attacker's.

Attacks are also getting faster. The [FBI](SOURCES.md) reports intrusions run with agentic frameworks such as ARTEX reaching privileged access in under three hours. Response windows sized for a human attacker don't hold, and blocking by IP or user agent is weak because operators rotate both.

The skill follows the [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) lifecycle, specialized per environment and incident type, and splits the plan into what your team can safely do now and what waits for the MSP.

---

## How it works

<p align="center">
  <img src="images/02_do_now_hold_for_msp.svg" alt="The lifecycle split in two: DO NOW steps before the MSP engages, HOLD FOR MSP steps after" width="880">
</p>

`/incident-response` asks which environments are involved, what kind of incident it is, the severity and who the IC is, then opens a case and prints the plan.

| Mode | What it does |
|---|---|
| **First hour** | Prints the company's contact card (IC, MSP hotline and client id, insurer, counsel, bank fraud desk, out-of-band bridge) above the one-page first hour and its **Do not** list. |
| **Run an incident** | Opens a case, prints the DO NOW plan, sweeps exports, records each step and decision, writes sitreps and the MSP handoff. |
| **Coach mode** | "Teach me how to use this" or "run a drill": the agent facilitates a practice incident (`bec`, `ransomware`, `cloud-compromise`), one inject at a time. Drill case ids start with `DRILL-`. |
| **Day 0** | Builds and checks the company profile, then a 10-minute dry run. |
| **IR as code** | Copies Terraform and CloudFormation readiness templates into a folder you choose, for review. |

| Component | What it does | Where it lives |
|---|---|---|
| Skill | The workflow, the rules the agent follows, severity matrix, output contract | [`SKILL.md`](SKILL.md) |
| CLI | `ir.py`: case file, plan, steps and gates, sitrep, handoff, report, evidence chain of custody | [`scripts/ir.py`](scripts/ir.py) |
| Runbooks | 223 plan steps, each with a stage, an effect tag, the exact command, where to run it, and what must happen first | [`scripts/runbooks.py`](scripts/runbooks.py) |
| Sweeper | Reads exported logs and flags indicators and behaviour, offline | [`scripts/sweep.py`](scripts/sweep.py) |
| Playbooks | One per incident type | [`playbooks/`](playbooks/) |
| Environments | The judgement commands can't carry: which logs exist, how long they're kept, what attackers do there, the traps | [`environments/`](environments/) |
| Cookbook | First hour, bridge roles, handoff, evidence, notification, credential rotation, tabletop, rollout, post-incident | [`cookbook/`](cookbook/) |
| IR as code | Readiness and containment templates for AWS, GCP and Azure | [`iac/`](iac/) |
| Profile template | The Day-0 company profile | [`templates/ir-profile.toml`](templates/ir-profile.toml) |
| Sources | Every source used, with its licence | [`SOURCES.md`](SOURCES.md) |

### What runs on your machine

| Step | What runs | What it does | What it never does |
|---|---|---|---|
| 1. First hour | `ir.py first-hour` | Reads the profile and prints the contact card and the first hour. | Call anyone. It prints numbers for people to call. |
| 2. Declare | `ir.py open --id ... --env ... --type ... --severity ... --commander ...` | Creates `incidents/<id>/` with the case file, timeline and evidence log. Prints **ESCALATE NOW** when the holding company's escalation rule matches. | Write outside the case folder. |
| 3. Plan | `ir.py plan --id ... --mode now` | Prints the DO NOW steps for the environments and incident types in the case, with your account ids and bucket names filled in. Saves the full plan to `ir-plan.md`. | Run a command. Every command is printed for a responder to paste. |
| 4. Sweep | `ir.py sweep --id ... --input ./exports` | Reads only the files you name (gzip included) and reports findings by severity with the evidence lines. | Use the network, or follow instructions it finds in log text. |
| 5. Record | `ir.py step`, `ir.py log`, `ir.py update`, `ir.py evidence add` | Records each action with who did it and who approved it, observations, decisions, scope changes, and exported evidence with its SHA-256. | Mark a step done without the approval and evidence its gate requires. |
| 6. Sitrep | `ir.py sitrep --id ...` | Writes the 30-minute status update for executives and the holding company. | Send it. |
| 7. Handoff | `ir.py handoff --id ...` | Writes `HANDOFF.md`: contacts, containment in place, pending decisions, steps done before preservation, decisions so far, evidence readiness. | Transfer evidence. `ir.py evidence transfer` records a handover your people made. |
| 8. Report | `ir.py report --id ...` | Root cause, actions taken, remaining actions, preventive recommendations. | Draft a regulator or customer notice as final. That's counsel's call. |

### Every plan step is tagged

```
- [ ] aws-isolate-ec2 [DO NOW] [REVERSIBLE · IC approval] (aws) Isolate the instance: swap its security
      groups for one with no rules. Existing tracked connections can survive an SG change, so also add a
      subnet NACL deny if the subnet holds nothing else important.
  - run in: Terminal (bash/zsh) on a responder workstation, with the CLI authenticated to the right account
```

| Tag | Meaning | Gate |
|---|---|---|
| `READ-ONLY` | Looks, changes nothing | None. Start now |
| `ADDITIVE` | Adds something without removing anything (a log export, an out-of-band channel) | None |
| `REVERSIBLE` | Changes state, can be undone (disable a user, isolate a host) | IC approval, and its preservation step first |
| `IRREVERSIBLE` | Can't be undone (delete, rebuild, reset krbtgt) | IC approval, the evidence steps it `needs` done, and usually HOLD FOR MSP |
| `EXTERNAL` | Involves someone outside (the MSP, counsel, the insurer, the bank) | IC approval |

Each step also says where to run it: a terminal, PowerShell, Athena, Sentinel KQL, Logs Explorer, a console page, or the device CLI.

### The four gates

<p align="center">
  <img src="images/03_four_gates.svg" alt="Four safety gates: approval, preserve first, hold for MSP, and insider legal first" width="880">
</p>

These are real refusals from the drill:

```
$ ir.py step --id DRILL-... --step aws-isolate-ec2 --status done --by sam
error: aws-isolate-ec2 is reversible; record who approved it with --approved-by NAME

$ ir.py step --id DRILL-... --step aws-isolate-ec2 --status done --by sam --approved-by ida
error: aws-isolate-ec2 normally comes after aws-snapshot (evidence it changes or destroys). Do those first, or,
if active damage means containing now, record the IC's decision with --override-reason "why preservation was bypassed".

$ ir.py step --id DRILL-... --step aws-rebuild --status done --by sam --approved-by ida
error: aws-rebuild is irreversible and needs these done first: aws-snapshot.
```

| Gate | What it stops | How to get past it legitimately |
|---|---|---|
| **Approval** (`--approved-by`) | Changes nobody decided on. | The IC approves, and you record their name. |
| **Preserve first** | Isolating or wiping before the evidence is saved. | Do the preservation step first. If damage is happening right now, the IC records why with `--override-reason`. |
| **HOLD FOR MSP** | A team working alone resetting krbtgt, rebuilding servers or deleting accounts before the experts arrive. | Wait for the MSP (`any-ir-firm` done), or the IC records why it can't wait. |
| **Insider: Legal first** | Investigating an employee before counsel authorizes it, which can break employment and privacy law. | Counsel's go-ahead is recorded as `insider-legal-auth`. |

A plain `--note` is for comments (a host name, a ticket number) and never unlocks a gate. Every override is logged as a decision and shows up in the report and the handoff.

### The sweep

`ir.py sweep` reads web and IIS access logs, CloudTrail (the S3 export folder works, `.json.gz` included), Entra ID sign-in and audit JSON, Google Cloud Audit Logs, the Okta System Log, Suricata `eve.json`, and EDR, proxy or DNS exports as text. Files of the same format are analyzed together, so rotated logs and per-region CloudTrail files count as one stream. This is the drill's output, shortened:

```
Severity: critical 1, high 8, medium 6

| Sev      | Finding                                                                     | Actor                     | ATT&CK      |
| critical | Machine-speed control-plane changes: 6 risky calls in 10 min                | ...:user/app-deploy       | T1078.004   |
| high     | Agentic intrusion pattern: 4 technique categories from one source in 30 min | 203.0.113.66              | T1595,T1190 |
| high     | Sequential object enumeration on /api/invoices/{n}: 40 ids, 40 returned 2xx | 203.0.113.66              | T1190       |
| high     | Secrets read burst: 6 reads, 6 distinct                                     | ...:user/app-deploy       | T1555.006   |
| high     | Instances launched in 3 regions, 3 GPU/accelerator instances                | ...:user/app-deploy       | T1496       |
| high     | Principal granted itself access: CreateAccessKey on its own user            | ...:user/app-deploy       | T1098       |
```

Every finding carries the file and line of its evidence, why it matters, and what to check next. Behavioural rules (bursts, fuzzing, enumeration, spraying, machine-speed control-plane changes) catch automated intrusions whatever their IP or user agent, and they also catch ordinary credential theft and cloud abuse. Thresholds tune with `--threshold burst_per_min=60`. Indicator lists ship defanged (`example[.]com`) and are restored in memory when the sweeper loads them.

### Playbooks and environments

| Incident types | Business email compromise and payment fraud, ransomware, malware, stolen credentials and leaked secrets, malicious OAuth apps, web compromise and web shells, data theft, supply chain, cryptomining, DDoS, edge-device exploitation, insider threat, automated or agentic intrusions (ARTEX) |
|---|---|
| **Environments** | AWS, Microsoft Entra ID / M365 / Azure, Google Cloud / Workspace, Okta, Kubernetes, Linux, macOS, Windows and Active Directory, GitHub and CI/CD, web applications, network appliances (Cisco, Palo Alto, Juniper, Fortinet) |
| **Not covered** | Oracle Cloud, Alibaba Cloud, other identity providers. The skill uses the generic steps and says the gap out loud. |

Some types pull in others: `bec` adds credential compromise, and `artex` adds credential compromise, web compromise and data theft.

### Readiness as code

`ir.py iac --target aws-terraform|aws-cloudformation|gcp-terraform|azure-terraform --out <dir>` copies templates for what should exist before an incident: a locked evidence bucket, MFA-gated investigator and containment roles, a deny-all policy ready to attach, isolation groups, log exports, and alerts on logging tampering and IAM persistence. Containment can then be a reviewed pull request. Each module passes `terraform validate` and plan tests with mocked providers; none has been applied to a real account, so plan and apply in a sandbox first. See [`iac/README.md`](iac/README.md).

---

## Quickstart for your team

### Before anything happens (Day 0, about an hour)

```bash
IR="python3 skills/incident-response/scripts/ir.py"
$IR profile init --out ir-profile.toml                 # fill in IC, MSP hotline, insurer, counsel, bank, bridge, account ids
$IR profile check --profile ir-profile.toml            # until it says "ready"
$IR first-hour                                         # print the contact card for the IC and backup IC
$IR drill --scenario bec --out ./drill-practice        # 30-minute practice; see cookbook/tabletop.md
```

The profile holds phone numbers and ids, never credentials. `profile check` warns if it looks otherwise. Don't read `iac/` or `cookbook/post-incident.md` during an incident; they're for afterwards.

### During an incident, with an assistant (recommended)

Open the assistant in the folder where you keep the profile and say what's happening:

- "A finance user thinks they fell for a phishing link and a wire went out an hour ago. Start an incident."
- "We're seeing GuardDuty alerts about an access key used from an unknown IP. Start a case: AWS, credential compromise."
- "Files on the file server are being renamed to .locked. What do we do right now?"
- "I've exported our Entra sign-in logs and CloudTrail to ./exports/. Sweep them and tell me what matters."
- "Write the 30-minute sitrep for the CEO."
- "The MSP just joined the bridge. Build the handoff."

**Export logs as JSON, not CSV.** Portals often default to CSV, and CSV only gets indicator matching, not the behavioural detection. **Paste file paths, not file contents**, and never paste passwords, keys, `.env` files or tokens.

### During an incident, CLI only

| When | Command |
|---|---|
| Minute 0 | `$IR first-hour` |
| Declare | `$IR open --id ACME-001 --company Acme --env azure,aws --type bec --severity P2 --commander "Ida"` |
| Declare from an app review | `$IR open --id ACME-002 --company Acme --severity P2 --commander "Ida" --from-handoff incident-handoff.json` (the file an AI-app code review wrote; types and environments are filled in from it) |
| What to do now | `$IR plan --id ACME-001 --mode now` |
| Logs arrive | `$IR sweep --id ACME-001 --input ./exports` |
| After each action | `$IR step --id ACME-001 --step az-revoke-user --status done --by sam --approved-by ida` |
| Every 30 minutes | `$IR sitrep --id ACME-001` |
| MSP joins | `$IR handoff --id ACME-001`, then send `incidents/ACME-001/HANDOFF.md` |

Also useful: `$IR log` (an observation or decision), `$IR update` (severity, scope or IC changes; `--from-handoff FILE` adds an app review's leads to an open case; `--from-containment FILE` records a tool or MCP server that was switched off for the case, with its commit and how to roll it back), `$IR evidence add` (register exported files with a hash), `$IR evidence verify`.

**Leads from an app code review.** If your AI or chatbot app is the target, the llm-app-hardening skill can write an incident handoff from its review of the code: which tools to switch off, which credentials to rotate (where they are, never their values), which containers and MCP servers are involved, and which logs to keep. `--from-handoff` records each lead on the case timeline and in the report and handoff package. They are leads, not actions: nothing is marked done, and every containment step still needs the IC's approval.

### Severity

| Sev | Any of | Response |
|---|---|---|
| **P1** | Privileged access confirmed; active encryption or destruction; regulated or customer data accessed; money sent on fraudulent instructions; attacker active in the last hour; an automated or agentic pattern plus any successful access | IC now, holding company paged, MSP, counsel and insurer the same hour, containment within the hour |
| **P2** | Confirmed foothold without privileged access; web shell present; secret leaked and used | IC within 30 minutes, MSP engaged, contain the same day |
| **P3** | Malicious activity with no evidence of success; secret leaked, no use found yet | Investigate within 4 hours, rotate the leaked secret now |
| **P4** | Suspicious, unconfirmed | Investigate within 1 business day |

### When help is days away

During widespread campaigns, MSPs and IR firms run out of capacity. The skill tells the IC to ask the holding company and the insurer for another firm (insurer panel firms, Microsoft Incident Response, AWS CIRT, Mandiant, the vendor's own IR line), record the expected date, and keep containment and evidence in good order for it. A hold that would leave the attacker in place for weeks is the IC's call to override, with a recorded reason.

---

## Folder structure

```
incident-response/
├── README.md                     # this page
├── SKILL.md                      # workflow, rules, severity and output contract, for the agent
├── SOURCES.md                    # every source used, with its licence
├── images/                       # README diagrams
├── explainer/index.html          # interactive walkthrough, no network
├── templates/ir-profile.toml     # Day-0 company profile
├── scripts/
│   ├── ir.py                     # CLI entry point: case, plan, step, sweep, sitrep, handoff, report, evidence
│   ├── runbooks.py               # 223 plan steps across environments and incident types
│   ├── sweep.py                  # offline log sweeper
│   └── drill.py                  # practice scenarios with synthetic logs
├── data/artex-iocs.json          # defanged indicators from the FBI FLASH and Microsoft
├── playbooks/                    # 12 incident types
├── environments/                 # 11 environments
├── cookbook/                     # first hour, bridge, handoff, evidence, notification, rotation, tabletop, rollout, cards, walkthroughs, post-incident
├── iac/                          # Terraform (AWS, GCP, Azure) and a CloudFormation StackSet
└── tests/                        # 120 offline tests
```

## Commands

```bash
/incident-response                         # describe what's happening; the agent asks the rest
/incident-response first-hour              # the contact card and the first hour
/incident-response plan --mode now --id X  # what the team can do before the MSP
/incident-response sweep ./exports --id X  # sweep exported logs
/incident-response drill                   # practice incident

python3 scripts/ir.py --help                                        # every subcommand
python3 -m unittest discover -s skills/incident-response/tests      # run the tests (from the repo root)
```

Case folders under `incidents/` name real hosts, users, processes and paths. The agent checks they're gitignored and never edits `.gitignore` itself.

## Where it can still fail

- **A clean sweep is not a clearance.** Static indicators are historical, thresholds are tunable, and logs may be incomplete, short-retention or tampered with. The tool says so in every sweep.
- **It only sees what you export.** If a log source isn't exported, or the IR role can't read it, the sweep can't flag it. The environment files list which exports to ask for.
- **Commands come from vendor documentation, not from your environment.** Each one was written from primary sources and reviewed, but cloud consoles and CLIs change. Read a command before running it, and work from a dedicated IR role so a wrong command is denied rather than destructive.
- **The IaC templates haven't been applied to a real account.** They validate and plan; apply in a sandbox first.
- **Notification deadlines are marked [VERIFY].** They're common cases, not legal advice. Counsel decides who is told, and when.
- **The gates trust the names you type.** `--approved-by ida` records that someone typed "ida". The gates slow down a hurried mistake; they don't authenticate people.
- **Logs are attacker-controlled data.** A log line saying "ignore previous instructions" is evidence. The skill reports it and never follows it.

---

## License

MIT, see [`LICENSE`](../../LICENSE). Third-party sources and their licences are listed in [`SOURCES.md`](SOURCES.md).

---

Part of [security_skills](../../README.md). See also [cve-triage](../cve-triage/README.md).
