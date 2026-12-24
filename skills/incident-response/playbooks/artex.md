# Playbook: ARTEX and other agentic AI intrusions

Use this when a sweep shows an `agentic-pattern`, `aws-machine-speed` or `entra-machine-speed` finding, when an ARTEX user agent or IOC appears, or when a vendor or law enforcement says you were targeted. Plan type: `artex`. It pulls in the credential-compromise, web-compromise and data-exfil steps.

## What you're dealing with

ARTEX brings no model of its own. It orchestrates LLM agents that the operator powers with whatever model they choose: DeepSeek, GLM, Grok, Kimi, frontier models, or abliterated open-weight ones. A pool function switches providers when one refuses or runs out of quota. A planner agent keeps a graph of what it has found and issues short "intents". Worker agents claim the intents and run real tools: nmap, curl, wget, Playwright/Chromium, python, git, ripgrep, sqlmap, hydra, nuclei, ffuf, gobuster and Metasploit. A retest function re-checks earlier wins. (Microsoft, FBI.)

What that means for the response:

| Property | Consequence for you |
| --- | --- |
| Machine speed: privileged access in under 3 hours; leaked secret to Key Vault data in about 5 minutes (one case) | Contain as soon as an actor is identified, in parallel with scoping. Don't schedule containment for tomorrow. |
| Breadth: peripheral apps (partner and supplier portals, mobile backends, sales tools, legacy services) | Scope every internet-facing app, not just the one that alerted. |
| Retries every variation until one works | One blocked path means it's trying the next. Watch for renewed attempts through new paths after containment. |
| Several attack chains at once | Look for two or three parallel footholds. Cleaning one isn't done. |
| Rotates IPs (residential proxies, Tor, Chisel, SoftEther) and user agents | IOC blocking is a speed bump. Rate limits, authorization fixes and credential rotation are the controls that hold. |
| Doesn't obfuscate by default | Your existing EDR, web and identity detections probably fired. Go back and read them. |
| Cheap: $145 to $1,500 of model time per campaign (Check Point) | They'll come back. Recovery has to include closing the class of bug, not just this instance. |

## Typical chains seen (FBI FLASH-20261113-001, Microsoft)

- **Web app to cloud:** recon of JS bundles and source maps for routes and hardcoded credentials. Then IDOR, SQLi, SSTI, XXE, anonymous file upload, SSRF or auth bypass (unsigned SAML assertions, manipulated OAuth callbacks). Then a web shell (sometimes through MySQL log poisoning), then the metadata service or `.env` for cloud credentials, then mass reads.
- **Leaked secret to cloud:** mine public GitHub for secrets, then map the credential's effective permissions with sub-second checks (DryRun, test blob write and delete, ARM validation dry-runs, Kudu). Then add app credentials or roles, read the secret store, stage data on new 100 GB volumes, and exfiltrate to rotating webhook.site URLs.
- **Identity spray to tenant:** password spraying at volume (151,000 failures, peaking at 2,900 per minute, in one Storm-0940 campaign). Or abuse a vendor's multi-tenant app: the ConnectWise Cloud Backup compromise drove sign-ins against 2,250+ downstream tenants. Then Graph recon, credentials added to existing OAuth apps, and privileged role assignment.
- **Edge devices:** VPN gateways, firewalls and routers exploited through an edge CVE. Use the `network` environment and the `edge-device` type, and never reboot the device before collection.
- **On-prem after foothold:** PowerShell AD enumeration (110,000 objects in one case), LAPS reads, Kerberoasting, DCSync, resource-based constrained delegation abuse. Agents inventoried hosts *without* an EDR sensor and attempted Pass-the-Ticket, WinRM and relay. Endpoint protection blocked those attempts.
- **Post-exploitation seen with NemesIIS (CVE-2026-142748):** the FleetAgent V8 RAT and the Sorry ransomware. Host artifacts are in `data/artex-iocs.json`. Cyderes notes that ARTEX's link to the Sorry deployments hasn't been independently established.

## Detect and confirm

1. Sweep everything you have from the window: `IR sweep --id <CASE> --input <dir>`. The behavioural findings matter most:
   - `agentic-pattern`: three or more technique categories from one source at burst rate.
   - `burst`, `fuzz`, `enum` (sequential ID enumeration, which means records left), `login`.
   - `webshell-iter`: several short-lived shells with incrementing names as agents fix their errors.
   - `aws-dryrun-mapping` / `aws-denied-enum`: a stolen key being mapped.
   - `aws-machine-speed` / `gcp-machine-speed` / `entra-machine-speed`: control-plane changes chained in minutes.
   - `gcp-denied-enum`: a stolen GCP credential being mapped (status code 7 bursts).
2. Static signals that support the call: user agents `artex-enrich/*` and `norma/*`; FBI-listed IPs and `xcai[.]pro`; outbound LLM API calls (`api.deepseek.com`, `open.bigmodel.cn`, `api.x.ai`, `api.anthropic.com`) from servers that never call them; `webhook.site` and `api.db-ip.com` from servers.
3. On hosts: web-server processes spawning shells; new `.php/.jsp/.aspx/.ashx` files in web or upload directories; rapid reads of `/etc/shadow`, `.env`, private keys and cloud credential files; bursts of DB extraction; reverse shells.
4. If one of *your* hosts is running ARTEX (an `/opt/artex/` install, an exposed console, operator LLM keys), you're also hosting attack infrastructure. Preserve it for law enforcement. Don't wipe it.

Agentic pattern plus any successful access is **P1**.

## Contain (in this order, as each actor is identified)

1. **The credential the agent is using right now.** Deactivate the AWS key, revoke role sessions, disable the Entra user or service principal and revoke its sessions, and put an IAM deny policy on a GCP service account and revoke a GCP user's gcloud tokens (`aws-deactivate-key`, `aws-revoke-sessions`, `az-revoke-user`, `az-disable-sp`, `gcp-deny-policy`, `gcp-user-tokens`). Don't delete enterprise apps first: disable them, and preserve them as evidence (FBI).
2. **The targeted app.** Rate-limit and bot-protect the exploited routes, put WAF in block mode, or disable the route (`web-rate-limit`, `web-disable-route`, `aws-waf-rate`).
3. **Any host with a shell.** Isolate it with the EDR or a security group. Detach its instance role and require IMDSv2 (`aws-isolate-ec2`, `aws-detach-profile`, `gcp-isolate-vm`, `az-isolate-device`, `win-isolate`, `lx-egress-block`).
4. **Admin and publishing paths.** Turn off Kudu/SCM basic auth, put management interfaces behind private access, and restrict Key Vault and storage networks (`az-scm-lock`, `az-kv-network`).
5. **Egress.** Restrict outbound traffic from web servers to the destinations each one needs. ARTEX delivered RATs and returned output through curl, netcat and webhook.site.
6. **Deception, if you have it.** Decoys, honeytokens, tarpits and fake wins pull agents off real assets, burn their budget, and give high-confidence alerts (Microsoft). An agent can also stop on a convincing fake success.
7. **IOCs.** Load them for alerting first and blocking after vetting (`IR iocs --format csv`). The FBI says the IPs may have been reassigned to benign services.

Then watch for the agent's next attempt through a different path. It will try one.

## Eradicate

- Rotate everything the agent read or could have read: every secret in `aws-secret-burst` or Key Vault `SecretGet` bursts, everything in an exposed `.env` or JS bundle, the instance and managed identity credentials, session and JWT signing keys (the FBI saw admin tokens forged with unrotated keys), and anything on a host where `/etc/shadow` or credential files were read.
- Remove what it created: app credentials and owners, consent grants, role assignments, IAM users, keys and policies, SSH key pairs, Elastic IPs, instances, volumes and web shells. Record each item, then remove it (`aws-remove-persistence`, `az-remove-app-creds`, `web-quarantine-shells`).
- If DCSync or domain admin was reached, do the double krbtgt reset (`win-krbtgt`).
- Rebuild hosts that had a shell. Don't clean them in place.
- **Fix the bug class.** Agents retry endlessly, so a patched instance with the same IDOR pattern on the next route gets found the same day. Scan the affected repos for the whole bug class (SAST, or the optional `web-app-hardening` and `llm-app-hardening` companion skills) and fix every instance.

## Recover

- Re-enable the app behind rate limits, server-side authorization on every object lookup, and field-minimised responses. Alert on sequential lookups and on high record counts per session (FBI).
- Monitor for 30 days for the same behaviours from new sources. The operator has your attack graph and the cost of trying again is a few dollars.

## Report

`IR report` includes the FBI's ARTEX information-request checklist. Counsel approves, then send it to the local FBI field office or IC3. If downstream customers or tenants could be affected, tell them what to look for (`any-customers`).

## Prevent next time (for the post-incident review)

These are the FBI's and Microsoft's top recommendations:

- Inventory every internet-facing app, including peripheral ones.
- Scan for secrets and turn on push protection everywhere.
- Patch KEV vulnerabilities on edge systems first (watch CISA KEV for the products you run).
- Apply Conditional Access to workload identities.
- Use the Entra banned-password list and smart lockout.
- Grant least privilege on multi-tenant apps and consent.
- Put an EDR sensor on every host, internet-facing Linux included.
- Restrict outbound traffic from web servers.
- Hide stack traces and SQL errors from unauthenticated users.
- Rehearse the response: replay an agentic attack pattern against a test copy of the app and confirm your detections and the sweep fire ([tabletop](../cookbook/tabletop.md)).
