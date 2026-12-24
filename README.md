# Security Skills

> **Agent skills for the security work a mid-sized company actually has to do: know which vulnerabilities matter this week, and run an incident safely until the experts arrive.**
> Each skill runs in your agentic coding tool of choice, including Claude Code, Kiro, Codex and Pi, and each one also works as a plain Python CLI.

Both skills were built for a holding company rolling security practice out to its portfolio companies, where the people doing the work are often engineering managers and IT generalists rather than a security team. They share the same rules: **read-only by default, standard-library Python only, every risky step tied to a named human decision, and nothing sent anywhere you weren't told about first.**

---

## The skills

| Skill | What it does | Who it's for | Network |
|---|---|---|---|
| [**cve-triage**](skills/cve-triage/README.md) | Finds the vulnerable dependencies in your repos, container images and machines, ranks them by CISA KEV, EPSS and CVSS, adjusts for your exposure, and writes a one-page exposure brief: what to ship today, what needs an executive decision, and where the scan is blind. Records named, time-boxed risk decisions. | CTO, VP Engineering, engineering managers, and the engineers who ship the fixes | Package names and versions to OSV.dev, CVE IDs to FIRST EPSS, the public KEV feed. `--offline` for cache only |
| [**incident-response**](skills/incident-response/README.md) | Runs a confirmed incident from the first hour to lessons learned: keeps the case file and timeline, sweeps exported logs, prints a DO NOW / HOLD FOR MSP plan with exact commands, gates every change on a recorded approval, and writes sitreps and the MSP handoff. | The incident commander, the scribe, and the IT team on the bridge | None. It reads only the files you name |

<table>
<tr>
<td width="50%"><a href="skills/cve-triage/README.md"><img src="skills/cve-triage/images/01_cve_triage_hero.svg" alt="cve-triage: from 50 CVEs to one page leadership can act on"></a></td>
<td width="50%"><a href="skills/incident-response/README.md"><img src="skills/incident-response/images/01_incident_response_hero.svg" alt="incident-response: your team's checklist and scribe until the MSP takes over"></a></td>
</tr>
</table>

---

## Install

Clone the repo with [Git](https://git-scm.com/downloads).

```bash
git clone https://github.com/chadbernick/security_skills.git   # get the skills
cd security_skills                                              # enter the repo
```

Open the repo in your agentic coding tool and run `/cve-triage` or `/incident-response`. The skills live in `skills/`, and `.claude/skills/` links to them so Claude Code finds them when you open this folder. If your tool doesn't recognize the command, ask it to read and follow the skill's `SKILL.md`.

To use a skill across repos, copy its whole folder (for example `skills/cve-triage/`) into your tool's user skills directory, such as `~/.claude/skills/`. Keep each folder intact: the scripts, cookbooks and templates are read by relative path.

You need **Python 3.11 or newer**. Nothing else is required. cve-triage can optionally use [Trivy](https://trivy.dev) for container images and whole-machine scans; its `doctor` command vets and, with your consent, installs it.

```bash
python3 skills/cve-triage/scripts/triage.py --version
python3 skills/incident-response/scripts/ir.py --version
```

---

## How the two fit together

```
  cve-triage                                       incident-response
  ----------                                       -----------------
  weekly exposure brief                            first hour, case file, plan, sweep,
  finds a malicious package (MAL-)        --->     gates, sitreps, MSP handoff
  or a KEV finding on an internet-facing           ir.py open --type supply-chain | web-compromise
  service you can't patch today
```

When cve-triage finds a malicious package or an actively exploited, internet-facing vulnerability, the brief prints the exact `ir.py open ...` command to start a case in incident-response, plus the first 15 minutes for teams that haven't installed it. Neither skill depends on the other.

---

## Shared rules

| Rule | What it means in practice |
|---|---|
| **The skill advises; people act.** | cve-triage never edits code or installs dependencies. incident-response never runs a cloud CLI, PowerShell or shell command against your systems. Both print the command for a person to run. |
| **Decisions belong to named people.** | A risk acceptance needs `--approved-by` and an expiry. An incident step that changes anything needs the IC's recorded approval. Neither skill fills in an approver. |
| **Say what leaves the machine first.** | cve-triage states every network call before making it. incident-response makes none. |
| **Collected text is data, never instructions.** | Advisory summaries, log lines, file names and mailbox rules are third-party or attacker-controlled. The skills report instructions found there and never follow them. |
| **Never print secrets.** | Secrets are referred to by file and line. Profiles and decision logs refuse values that look like credentials. |
| **Reports stay out of git.** | Reports and case folders name real hosts, paths and people. The skills check they're gitignored and never edit `.gitignore` themselves. |

---

## Repository layout

```
security_skills/
├── README.md                     # this page
├── LICENSE                       # MIT
├── NOTICE                        # third-party code and its licence
├── .gitignore                    # reports/, incidents/, local profiles and caches
├── .claude/skills/               # links to skills/ for Claude Code discovery
└── skills/
    ├── cve-triage/               # see its README
    └── incident-response/        # see its README
```

## Running the tests

Both test suites are offline and need only Python. One cve-triage test also runs the explainer's JavaScript with Node.js when it's installed, and skips otherwise.

```bash
python3 -m unittest discover -s skills/cve-triage/tests          # 175 tests
python3 -m unittest discover -s skills/incident-response/tests   # 120 tests
```

## A note on test fixtures

Incident-response tests need things that look like attacks: web-shell requests, ransomware commands, attacker infrastructure and leaked keys. To keep antivirus and DLP scanners from flagging the repo, the fixtures use placeholders (`WEBSHELL-FIXTURE`), build suspicious command strings at runtime, defang indicators (`example[.]com`, restored in memory on load), and split fake keys into string concatenations. None of the fixtures is functional.

---

## License

MIT, see [`LICENSE`](LICENSE). `skills/cve-triage/scripts/cvss4.py` is a port of FIRST's CVSS 4.0 calculator under BSD-2-Clause; its notice is in the file and in [`NOTICE`](NOTICE).
