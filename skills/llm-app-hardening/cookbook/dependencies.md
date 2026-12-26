# dependencies (vulnerable-dependency)

As of: 2026-12-24. OWASP LLM03:2025 Supply Chain; Agentic ASI04:2026.

## What it is
`SCAN --deps` (or `DEPS`) reads the repo's lockfiles and manifests (`requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and more), asks OSV.dev which versions have advisories, and marks those on CISA's Known Exploited Vulnerabilities list. LLM frameworks have shipped remote code execution, SSRF and path traversal advisories (LangChain, LlamaIndex, MCP SDKs and servers, vector-store clients, Gradio, Streamlit components), and attackers fingerprint the framework version before anything else.

It sends package names and versions to api.osv.dev (never source) and downloads the KEV list; ask before the first run. `LAH_OSV_SKIP` (a regex) keeps private package names back, and `--offline` lists what would be sent.

Untriaged, a KEV advisory ranks as reachable by anyone; other advisories rank as authenticated, since most are in code paths the app never calls, and dev-only packages as internal.

## Fix (change class: local)
1. Upgrade to the fixed version the advisory names. Lockfiles: regenerate (`uv lock --upgrade-package x`, `npm install x@fixed`).
2. If you can't upgrade today: turn off the vulnerable feature (the loader, the tool, the experimental chain), and record a suppression with an owner and an expiry.
3. Pin everything, and let Renovate or Dependabot propose updates.

## Verify
Rerun `SCAN --deps`; the advisory is gone.
