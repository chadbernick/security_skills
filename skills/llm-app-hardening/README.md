# llm-app-hardening

An agent skill that finds the weaknesses in an LLM, agent, RAG or MCP application that let an attacker turn the model's tools against the system: prompt injection steering a tool, confused-deputy tools that act on another user's data, data leaving through tools or rendered Markdown, and malicious or floating MCP servers. It reports a prioritized fix plan. It reads and reports; it never calls a model, starts an MCP server or edits the code.

Standard-library Python 3.11+. No model, API key or MCP runtime needed.

![A support agent with a lookup tool, the injected ticket that steers it, and the customer_id field the model fills in](images/01_llm_app_hardening_hero.png)

## What it does

1. **Surface** (`scripts/surface.py`): every agent and tool across modules, in Python and TypeScript, with the fields the model fills in and the ones the server injects, exposure (`public_unauth`, `auth_end_user`, `internal_employee`, `dev_only`), the Lethal Trifecta (private data + untrusted content + a way out) and blast radius (`cloud_or_host`, `cross_tenant_data`, `account_takeover_or_action`, `prompt_or_cost`, `contained`). Attack chains are built from the findings. `--container-surface` joins container-hardening's map for the same repo.
2. **Scan** (`scripts/scan.py`): once any LLM, agent or MCP signal is found, the whole repo is scanned. Tool arguments are followed across files into SQL, shell, eval, file writes, path reads and outbound requests. It also checks prompt files, retrieved-document folders, MCP client configs and MCP servers. Optional: vetted Semgrep, Gitleaks and Bandit (`--tools`) and an OSV.dev / CISA KEV dependency check (`--deps`).
3. **Agent review** (`cookbook/triage.md`): the agent confirms critical and high findings with `file:line` evidence, fills in a tool authorization matrix (whose data each tool touches and who decided), and records prompt-injection attempts it finds in the repo.
4. **Report** (`scripts/report.py`): priorities P0 to P3 are computed from severity × exposure, and a downgrade without evidence is rejected. An agent that reads untrusted content ranks as reachable by anyone. The report includes containment steps, regression tests, SARIF 2.1.0 and a fleet board (`--fleet`, md/json/csv). `scripts/mkpatch.py` turns the agent's edits into a patch and checks it with `git apply --check`.

![Four stages: surface, scan, agent review, report](images/02_four_stages.png)

Every rule maps to a CWE, the OWASP Top 10 for LLM Applications 2025 (LLM01–LLM10) and the OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10).

![Trifecta and blast-radius simulator from the explainer](images/03_trifecta_blast_radius.png)

Rules cover:

- **Tools and data:**
  - Identity and tenant fields the model controls; prompt-only access control.
  - Destructive tools without human approval; dangerous built-in agent tools; SQL agents.
  - Redirect-following fetch tools.
  - Unscoped vector search and chat memory.
- **Model output:** output into HTML, eval or SQL; Markdown image exfiltration.
- **Prompts:**
  - Secrets in prompts; untrusted text in the system message.
  - Planted instructions in documents, tool descriptions and coding-agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`).
  - Invisible Unicode: Tag characters (ASCII smuggling), bidi overrides, zero-width runs.
- **MCP:** unpinned (`npx -y`, `uvx`), cleartext, over-scoped or auto-approved servers; unauthenticated network servers and localhost servers open to DNS rebinding; resources and prompts checked like tools.
- **Models and cost:** `trust_remote_code`, unsafe model loading, cleartext model endpoints, and unbounded agent loops (including framework limits that are off or unbounded by default).

![Confused deputy: the model passes another customer's id, and the fix injects it from the session](images/04_confused_deputy.png)

## Modes

- **incident**: data theft, code execution, unapproved actions, MCP and supply-chain classes only, with containment steps from `cookbook/under-attack.md` and a handoff to the incident-response skill.
- **hardening**: the full review, with the tool matrix for every tool.
- **pr**: `--diff`, `--baseline`, expiring owned suppressions, and exit 2 on a new high or critical finding. Deleting an ownership check inside a tool counts as a change to that tool.

![Fleet board: repos ranked by status, chains, trifecta agents and cross-tenant tools](images/05_fleet_board.png)

## Quick start

```
python3 scripts/scan.py --repo . --out reports/scan.jsonl
python3 scripts/surface.py --repo . --scan reports/scan.jsonl --out reports/surface.json
python3 scripts/report.py --scan reports/scan.jsonl --surface reports/surface.json --repo . --out reports/report.md \
    --plan reports/remediation-plan.json
python3 scripts/mkpatch.py --repo . --from-plan reports/remediation-plan.json --out reports/auto.patch --verify
python3 scripts/mkpatch.py --repo . --edits reports/edits.json --out reports/fix.patch --verify
```

`--deps` sends lockfile package names and versions to api.osv.dev; nothing else leaves the machine. Secrets are never printed: every output shows file, line and kind with the value as `[REDACTED]`.

## Handoff to an auto-remediation agent

`--plan` writes a machine-readable work order: every open item with its computed priority and exposure, whether an automated tool may apply the fix (`autonomy: agent`) or a person reviews it, who can write the change (the skill itself, an LLM for review, or nobody), the skill's exact edit for the few auto-safe rules, the locations that change together, and the step that breaks each chain first. If the repo holds text aimed at an AI (planted instructions, hidden Unicode, tool poisoning), the plan sets `auto_remediate_blocked` and no LLM-drafted change may be made; deterministic fixes still may. `mkpatch.py --verify` applies a patch to a temporary copy and fails if a target still fires, a new finding appears or a file no longer parses.

## Tests and benchmark

```
python3 -m unittest discover -s tests
python3 scripts/bench.py --root <dir with the benchmark checkouts>
```

Benchmark results at the commits pinned in `bench/expected.json`:

| Target | Found | Notes |
| --- | --- | --- |
| damn-vulnerable-llm-agent | 4 of 4 | |
| damn-vulnerable-MCP-server | 18 of 18 | 1 more (a workflow IDOR) needs the agent |
| vulnerable-mcp-servers-lab | 10 of 10 | 3 more need the agent or `--deps` |
| HelpDesk (synthetic) | 40 of 40 | no findings on its 21 safe twins |

The official MCP servers repo, the MCP Python and TypeScript SDKs and the OpenAI Agents SDK have no high or critical findings outside their example and docs code. The tests and the HelpDesk fixture generate their inputs at run time, so no stored file looks like a vulnerable app or a real credential.

`explainer/index.html` is an interactive walkthrough with trifecta, blast-radius and priority simulators.
