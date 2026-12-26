# dependencies (vulnerable-dependency)

As of: 2026-12-27. OWASP LLM03:2025 Supply Chain; Agentic ASI04:2026.

## What it is
`SCAN --deps` (or `DEPS`) reads the repo's lockfiles and manifests (`requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and more), asks OSV.dev which versions have advisories, and marks those on CISA's Known Exploited Vulnerabilities list. LLM frameworks have shipped remote code execution, SSRF and path traversal advisories (LangChain, LlamaIndex, MCP SDKs and servers, vector-store clients, Gradio, Streamlit components), and attackers fingerprint the framework version before anything else.

It sends package names and versions to api.osv.dev (never source) and downloads the KEV list; ask before the first run. `LAH_OSV_SKIP` (a regex) keeps private package names back, and `--offline` lists what would be sent.

## With cve-triage
If cve-triage already scanned the repo (`triage.py scan --repo <dir> --format jsonl --out F.jsonl`, with its exposure profile if there is one), pass `SCAN --cve-triage F.jsonl` instead of `--deps`. Nothing is sent anywhere: the dependency findings come from cve-triage's records, with its tier (`decision_tier` when the scan was profiled, else its threat `priority`) as the severity (P0 critical, P1 high, P2 medium, P3 low), its KEV, EPSS and fixed versions in the message and in `cve_triage{}`, and the same fingerprint the OSV path gives, so baselines and suppressions carry over. REPORT ranks them as reachable by anyone, so the report's priority is cve-triage's tier. Records for other repos, images, SBOMs or the host are left out and counted in a note.

The other way: SURFACE lists the packages that public or trifecta agents import (`agent_packages`: name, pinned version, lockfile `file:line`, the import's `file:line`) and `cve_profile_services`, entries in cve-triage's exposure-profile format for the lockfiles they come from (`path` is the repo folder and the lockfile's folder, `ai_agent_runtime = true`, `exposure` from the agent's effective exposure). `SURFACE --format md` prints them as TOML. Paste them into `cve-profile.toml` as `[[service]]` blocks, fill in the owner, and rerun cve-triage: its policy moves findings in those lockfiles one tier up when the flaw isn't already network-reachable, because prompt injection can drive the agent into local flaws. cve-triage's profile works per service path, so the whole lockfile gets the flag, not only the packages the agent imports; `agent_packages` says which ones those are.

## Priority
Untriaged, a KEV advisory ranks as reachable by anyone; other advisories rank as authenticated, since most are in code paths the app never calls, and dev-only packages as internal.

## Fix (change class: local)
1. Upgrade to the fixed version the advisory names. Lockfiles: regenerate (`uv lock --upgrade-package x`, `npm install x@fixed`).
2. If you can't upgrade today: turn off the vulnerable feature (the loader, the tool, the experimental chain), and record a suppression with an owner and an expiry.
3. Pin everything, and let Renovate or Dependabot propose updates.

## Verify
Rerun `SCAN --deps`; the advisory is gone.
