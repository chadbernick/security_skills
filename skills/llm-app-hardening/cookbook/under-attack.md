# under-attack: contain an agent that's being abused while fixes ship

As of: 2026-12-24. Use this for P0 rows and agent abuse chains, or when the user reports active prompt injection, tool abuse or data leaving through the agent. Each step changes production: say exactly what it does, ask before each one, and hand the incident to the incident-response skill (`ir.py open --type web-compromise,credential-compromise,data-exfil`) so the steps are approved and logged. Preserve evidence first.

## First 15 minutes
1. **Preserve evidence.** Export the conversation logs, tool-call logs (with arguments and results), gateway logs and the model provider's usage logs for the window. Note which tools ran and with what arguments.
2. **Turn off the abused tool, not the whole app.** Remove it from the tool list (a feature flag, the dispatch map, the MCP client config) and redeploy. If you can't tell which tool, switch the agent to read-only tools.
3. **Rotate what the agent could reach.** The model provider key, every credential in the agent's environment, MCP server tokens, the database user its tools use, and the cloud role if a fetch tool could reach `169.254.169.254`. Check the provider and cloud audit logs for use from unexpected places.
4. **Close the way out.** Block egress from the agent to everything except the model API and the hosts its tools need; enforce IMDSv2 with hop limit 1; strip images and links from rendered output; require approval on every sending tool.
5. **Cap the spend.** Lower per-user rate limits and the account's spend cap; set `max_tokens` and a step limit if they're missing.

## Contain by class
| Class | Containment |
| --- | --- |
| tool-no-authz, tool-identity-from-model, cross-tenant RAG/memory | disable the tool, or bind identity server-side now; review tool logs for ids that don't belong to the caller and notify affected customers if data left |
| SQL, shell, code, file write | disable the tool; treat the host and its secrets as compromised; rebuild from a clean image |
| SSRF, fetch tools | egress allowlist; IMDSv2; rotate the instance or pod role |
| secret-in-prompt, hardcoded-secret | rotate; remove from prompts and code |
| MCP server issues, tool-poisoning | remove the server from every client config (developers' IDEs included), rotate the tokens it held, pin the version before re-enabling |
| lethal-trifecta, markdown-image-exfil | remove the exfil leg first: the sending tool, or image rendering |
| model-remote-code, model-unsafe-load | stop loading the model; rotate secrets on every host that loaded it |

## Agent abuse chains
Contain the step nearest the attacker that you can change today: for a public agent that reads web pages and has a shell tool, remove the shell tool (or the fetch tool) before anything else. Then fix every step.

## Detect a repeat
Alert on: tool calls with ids that don't match the session user, fetches to new or internal hosts, outbound requests right after a data read, long tool-call loops, and the phrases in prompt-injection-text showing up in retrieved content.
