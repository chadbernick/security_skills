# pipeline

The orchestration layer over the skills, not a new scanner. It imports `cve-triage`, `llm-app-hardening`,
`container-hardening`, `web-app-hardening` and `pq-migrate` directly (by file path, under unique module names, so
their internal names never collide) and runs all five against every repo a portfolio company configures. Each
scanner already self-selects the files it applies to, so "routing to the right skill" happens automatically
by content: a PHP monolith contributes nothing from `llm-app-hardening`, an LLM agent repo contributes nothing
from most of `web-app-hardening`'s rules, and so on.

A portfolio is made of **companies**; each company is made of **systems** (the repos it configures — one
product, service, or codebase each). Findings, remediation and autonomy are all tracked per system, because
that is the unit a team actually fixes things in.

## Commands

```bash
# one company, one merged, prioritized report (stdlib only, no install)
python3 pipeline/scripts/make_demo.py      # once: the example's demo repos, generated into .cache/demo/
python3 pipeline/scripts/pipeline.py scan --company portfolio/example-company.yaml --format md --out reports/scan.md

# cross-reference CVEs this company already has against brand-new CISA KEV entries
python3 pipeline/scripts/pipeline.py watch --company portfolio/example-company.yaml --days 7 --format md

# what companies are configured
python3 pipeline/scripts/pipeline.py list-companies --dir portfolio

# build the dashboard: one page per company plus a portfolio index and a Kanban board
python3 pipeline/scripts/dashboard.py build --dir portfolio --out-dir pipeline/dashboard

# see what's safe for an agent to fix, then apply it (dry-run first, always)
python3 pipeline/scripts/remediate.py plan  --company portfolio/example-company.yaml --offline
python3 pipeline/scripts/remediate.py apply --company portfolio/example-company.yaml --offline --yes
```

`--offline` uses only each skill's local cache (cve-triage's `~/.cache/sec-lab`) and fails closed on a miss;
useful for tests and for re-running a report with no network.

## Company config

One YAML file per company (see `portfolio/example-company.yaml`, the template, tracked in git; real company
configs are gitignored because they name real client paths):

```yaml
name: acme-co
repos:
  - path: /local/path/to/their/repo    # one system
    notes: "free text, e.g. which product this is"
  - path: /local/path/to/another/repo  # another system
    notes: "..."
policy: path/to/acme-policy.json   # optional: override cve-triage's P0-P3 thresholds for this company
autonomy_overrides:                # optional: force a rule to "agent" or "human" for this company
  cap-drop-missing: human          # e.g. this company's CI doesn't gate container changes yet
```

`load_company` warns (doesn't fail) if one repo path is configured nested inside another — that double-counts
every finding under the inner path. Narrow the outer path or remove the nested entry.

This pipeline never clones, pulls or pushes anything. Getting a company's code onto this machine, and the
authorization to do so, is a separate, explicit step outside this tool.

## Why `watch` matters

A dependency scan is a point-in-time snapshot. A CVE that was P2 last week can become actively exploited
today. `watch` keeps the last scan's CVE findings (`pipeline/state/<company>/cve-triage-latest.jsonl`) and
checks them against CISA's KEV feed on every run: a CVE this company already has, that just entered KEV, is
flagged as an escalation regardless of its earlier priority — because confirmed exploitation changes the SLA
to "today," not "whenever the next full scan runs." Run `scan` first so there's state to cross-reference;
`watch` is meant to run far more often than a full scan (e.g. daily) since it only hits the small KEV feed. An
escalation here is the natural trigger for the `incident-triage` skill.

## Autonomy: agent-safe vs. human-in-the-loop

Every finding is classified `agent` or `human` (`classify_autonomy` in `pipeline.py`). The skills decide: each
hardening skill follows the remediation handoff contract (`docs/REMEDIATION-HANDOFF.md`) and marks every finding,
per instance, with `autonomy` and, for the agent ones, the exact change (`fix`, an edit guarded by the hash of the
line it replaces, or `fix_command` for a dependency).

- **`agent`**: the skill marked it auto-safe and gave the exact change: a debug or cookie flag, a Compose or
  Kubernetes hardening line, hidden Unicode, a pinned dependency version or the package-manager command for a
  direct dependency. Applied under CI with no person reviewing the diff. The pipeline accepts `agent` only with
  the exact change; `image-unpinned` is the one rule it classifies itself (remediate.py reads the digest from the
  local Docker daemon).
- **`human`** (everything else): the fix touches security logic, data handling or a trust decision, or this
  instance isn't one the skill can fix exactly (a debug flag inside an `if`, `cap_drop: [ALL]` on a root service,
  a transitive dependency). Malicious packages are always human.

A company's `autonomy_overrides` can force a rule to `human`; forcing `agent` on a finding without the skill's
exact change gives remediate.py nothing to apply. The classification and its reason travel with every finding
(`autonomy`, `autonomy_reason`) into the dashboard and the board.

## Acting on "agent-safe": `remediate.py`

`remediate.py` (wrapped by the `auto-remediate` skill) is the one tool in this repo allowed to write to a scanned
repo. It applies the skills' exact changes and nothing it computes itself. `plan` only reads; `apply` needs
`--yes` every time, recomputes autonomy from a fresh scan right before touching anything, writes a line only if
it still hashes to what the skill saw, runs only allowlisted package managers without a shell, skips every repo
with a malicious-package finding, writes a full audit trail (`pipeline/state/<company>/remediations/<run-id>.jsonl`),
runs package managers with install scripts and plugins off, never lets the repo's git hooks run, refuses a repo
with uncommitted changes to tracked files, and commits each fix on its own local branch
(`sec/auto-remediate-<run-id>`) with a PR description next to the log; it never pushes and never opens a PR.
`apply-patch` applies one drafted patch a person approved, after the producing skill's `mkpatch.py --verify`
passed for those exact bytes (the verdict is read from `<patch>.verify.json`), refuses a patch that touches CI,
hooks or suppression files unless the person names them, and reverses it if a rescan shows a target still open or
anything new. See `../skills/auto-remediate/cookbook/safety-model.md`.

```bash
python3 pipeline/scripts/remediate.py plan  --company portfolio/example-company.yaml --offline
python3 pipeline/scripts/remediate.py apply --company portfolio/example-company.yaml --offline --yes
python3 pipeline/scripts/remediate.py log   --company example-company

# apply just one finding from the plan, by its select_id
python3 pipeline/scripts/remediate.py apply --company portfolio/example-company.yaml --offline --select 8909be8051 --yes

# apply one reviewed patch a hardening skill drafted and verified
python3 pipeline/scripts/remediate.py apply-patch --company portfolio/example-company.yaml --system .cache/demo/web-app-vulnerable \
    --patch reports/fix.patch --plan reports/remediation-plan.json --offline --yes   # reads reports/fix.patch.verify.json

# exact fixes a person approves one at a time: copy each --approve pair from the plan's review section
python3 pipeline/scripts/remediate.py apply-approved --company portfolio/example-company.yaml --offline \
    --approve 3f2a9c0d1e=<its fix_sha256> --yes

# incident containment: plan, then the targets the incident commander approved
python3 pipeline/scripts/remediate.py contain --company portfolio/example-company.yaml --system .cache/demo/llm-helpdesk \
    --handoff reports/incident-handoff.json --case ACME-002 --disable-tool run_diag
python3 pipeline/scripts/remediate.py contain ... --disable-tool run_diag --yes

# pipeline.py scan also writes each hardening skill's report.py --plan for repos with high/critical findings
# (pipeline/state/<company>/plans/); remediate.py plan ranks by them. Skip with --no-skill-plans.

# KEV findings only, or high and critical
python3 pipeline/scripts/remediate.py plan --company portfolio/example-company.yaml --offline --kev-only
python3 pipeline/scripts/remediate.py plan --company portfolio/example-company.yaml --offline --min-severity high
```

## Dashboard

`dashboard.py build` writes one directory of static, self-contained HTML (no JS, no external requests):

| File | What it shows |
| --- | --- |
| `index.html` | Every company: systems, severity mix, agent/human split, links out |
| `<company>.html` | That company's systems, each with its own findings table (severity, skill, location, finding, remediation path, owner) and what's been remediated or newly appeared since the last scan |
| `<company>-board.html` | A Kanban-style board for that company: **🤖 Agent-safe to remediate** / **🧑 Needs a human in the loop** / **✅ Remediated**, each column grouped by system |

Snapshot history lives at `pipeline/state/<company>/scans/<timestamp>.jsonl` (written by `scan`); the
dashboard diffs the two most recent snapshots to compute "resolved" and "new." Run `scan` at least twice to
see that section populate.

## Output contract

Every finding, from every skill, is normalized to: `skill, severity (critical/high/medium/low), id, package,
location, message, owner, repo, repo_notes, autonomy (agent/human), autonomy_reason`. The original scanner
record is kept under `raw` in Python but dropped from the written report and from persisted snapshots (it has
its own skill-specific shape; read the skill's own output contract if you need it). `watch` findings have
their own shape: `cve, package, manifest, was_priority, kev_date_added, kev_due, kev_ransomware, message`.
