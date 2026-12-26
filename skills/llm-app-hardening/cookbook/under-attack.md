# under-attack: contain an agent that's being abused while fixes ship

As of: 2026-12-27. Use this for P0 rows and agent abuse chains, or when the user reports active prompt injection, tool abuse or data leaving through the agent. Each step changes production: say exactly what it does, ask before each one, and hand the incident to the incident-response skill so the steps are approved and logged. Preserve evidence first.

## Hand over to incident-response
`REPORT --scan ... --surface ... --repo <dir> --incident-handoff REPORT_DIR/incident-handoff-<date>.json` writes the case's starting list: the P0/P1 chains, the tools to disable (name, `file:line`, why), the credentials to rotate (kind and `file:line`, never the value, plus everything a host-reaching tool can read and the workload's cloud identity), the container workloads (build the surface with `--container-surface`), the MCP servers to disable in client configs, and the log sources to preserve for the frameworks found. The incident commander opens the case with `ir.py open --id <CASE> --company <NAME> --severity <P?> --commander <IC> --from-handoff <file>` (or adds it to an open case with `ir.py update ... --from-handoff <file>`): the case types (`web-compromise`, `credential-compromise`, `data-exfil`) and environments are pre-filled from what was found, and every lead goes on the timeline. Nothing in the handoff marks a step done; each containment change still needs the IC's approval there.

## First 15 minutes
1. **Preserve evidence.** Export the conversation logs, tool-call logs (with arguments and results), gateway logs and the model provider's usage logs for the window. Note which tools ran and with what arguments.
2. **Turn off the abused tool, not the whole app.** Remove it from the tool list (a feature flag, the dispatch map, the MCP client config) and redeploy. If you can't tell which tool, switch the agent to read-only tools.
3. **Rotate what the agent could reach.** The model provider key, every credential in the agent's environment, MCP server tokens, the database user its tools use, and the cloud role if a fetch tool could reach `169.254.169.254`. Check the provider and cloud audit logs for use from unexpected places.
4. **Close the way out.** Block egress from the agent to everything except the model API and the hosts its tools need; enforce IMDSv2 with hop limit 1; strip images and links from rendered output; require approval on every sending tool. If the surface says `egress_constrained`, check the policy really blocks `169.254.169.254` and isn't `0.0.0.0/0`; if a chain says `cloud_account_path`, rotate the workload's cloud role now and check its audit log.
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
| agent-handoff-unguarded, a2a-server-no-auth | cut the edge: remove the privileged agent from the untrusted one's handoffs (or add an input filter) and put the A2A server behind auth; review the privileged agent's tool calls for instructions that came from a page or a remote agent |
| rag-ingest-untrusted | close the write path (disable the upload route or the "remember" tool), find the documents it added since launch and remove the ones with instructions in them |
| mcp-token-passthrough | stop forwarding: switch the downstream call to the server's own credentials or turn the tool off; revoke the user tokens it forwarded and check the downstream API's logs for calls from the server's address |
| mcp-sampling-unapproved, mcp-tools-list-changed | turn sampling off in the client and pin the tool list; review which servers sent sampling requests or changed tools |

## Agent abuse chains
Contain the step nearest the attacker that you can change today: for a public agent that reads web pages and has a shell tool, remove the shell tool (or the fetch tool) before anything else. Then fix every step.

## Detect a repeat
Alert on: tool calls with ids that don't match the session user, fetches to new or internal hosts, outbound requests right after a data read, long tool-call loops, and the phrases in prompt-injection-text showing up in retrieved content.
