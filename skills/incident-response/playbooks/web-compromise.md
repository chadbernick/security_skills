# Playbook: web application exploited, web shell

Plan type: `web-compromise`. It's the usual ARTEX entry. ARTEX is primarily a web-app pentest tool, and its built-in skills target SQLi, SSTI, XXE, file upload, auth bypass and IDOR (Microsoft).

## Triage

- **What worked?** Sweep the access logs (`web-hunt`). For each flagged source, pull its full request history and read the 2xx and 5xx responses on the attacked routes. A 500 on an injection payload often means the payload reached the database.
- **Is there a shell?** Look for `webshell` and `webshell-iter` findings, script files in upload or static directories, web-server processes spawning shells (`lx-webshell-hunt`, `win-iis-hunt`), and DB general logs pointed into a web root (log poisoning).
- **What could the app reach?** Its DB credentials, the instance role or managed identity (through SSRF, XXE, or a shell to the metadata service), `.env` and config secrets, and internal APIs. That reach sets the blast radius and the severity.

## Contain

- Rate-limit, bot-protect, WAF-block or disable the exploited route (`web-rate-limit`, `web-disable-route`; on AWS `aws-waf-block`, `aws-api-creds`). Contain the active exploitation before patching. For APIs, classify the attack against the OWASP API Top 10 (`aws-api-scope`): BOLA (sequential IDs from one user), broken auth (bursts of 401s, then a success), BFLA (non-admins calling admin routes), and SSRF (metadata URLs).
- If a shell exists, isolate the host (environment `contain` steps) and detach its cloud identity (`aws-detach-profile`).
- Rotate the session signing key if auth was bypassed or tokens could be forged (`web-rotate-signing`, in eradication, but plan it now).

## Eradicate

- Hash and copy every shell, then remove it (`web-quarantine-shells`). Close the write path: upload validation, the DB log path, deploy credentials and Kudu basic auth.
- Fix the root cause *class* across the codebase, not just the route that got hit: use your SAST, or the optional `web-app-hardening` companion skill (and `llm-app-hardening` if an agent or tool was the entry). Agents will find the sibling route.
- Rotate every secret the app process could read.

## Recover

Redeploy from a clean build with immutable deploys (`web-redeploy`). Keep the rate limits. Alert on sequential lookups and high records-per-session on the routes that were enumerated.
