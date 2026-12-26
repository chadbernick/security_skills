# mcp (MCP servers and the configs that launch them)

As of: 2026-12-24. OWASP LLM03:2025 Supply Chain, LLM06:2025; Agentic ASI04:2026 Agentic Supply Chain, ASI07:2026 Insecure Inter-Agent Communication.

An MCP server is code that runs with your user's or your service's privileges, and its tool descriptions and results go straight into the model's context. SCAN reads MCP client configs (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, Cline/Roo settings) and MCP server code (FastMCP, the Python and TypeScript SDKs, including the low-level `setRequestHandler(ListTools/CallTool)` style). **Resources and prompts are checked like tools:** a resource URI template's fields (`@mcp.resource("docs://{name}")`, `new ResourceTemplate("docs://{name}")`), a prompt's arguments (`@mcp.prompt()`, `registerPrompt`) and the low-level `ReadResource`/`GetPrompt` handlers' `uri` and arguments are chosen by the client, so they're followed into paths, SQL, shells and fetches. A resource with a fixed URI takes nothing from the client.

| Rule | What it is | Fix |
| --- | --- | --- |
| mcp-server-unpinned (high) | `npx -y pkg`, `uvx pkg`, `docker run image:latest`: every launch runs whatever the registry serves now; a hijacked, typo-squatted or rug-pulled package runs with your credentials | pin an exact version (`pkg@1.4.2`, `pkg==1.4.2`, `image@sha256:...`), vendor or mirror it, review updates |
| mcp-remote-cleartext (high) | a remote server over `http://`: anyone on the path reads tokens and rewrites tool definitions and results | `https://` only, with authentication |
| mcp-overscoped (high) | the filesystem server rooted at `/` or `~`, a shell/commands server, a database server with admin credentials | scope to one project directory, a read-only DB role, or run it in a container |
| mcp-auto-approve (high) | `autoApprove` / `alwaysAllow`: calls run without the user seeing them | remove auto-approval for anything that writes, sends or runs |
| secret-in-mcp-config (high) | a token literal in `env` or `headers` | `${env:VAR}` / a secret manager; rotate the token |
| mcp-server-no-auth (high) | a server that listens on the network (`host="0.0.0.0"`, SSE or streamable HTTP, `uvicorn` on every interface) with no auth | bind `127.0.0.1` for local use; otherwise OAuth / bearer auth (the SDKs' `auth=` / `requireBearerAuth`), plus Origin checks |
| mcp-localhost-rebinding (high) | a server on `127.0.0.1`/`localhost` over HTTP (SSE or streamable HTTP) with no auth and no Host/Origin check, or one that turns the check off (`TransportSecuritySettings(enable_dns_rebinding_protection=False)`, `validate_origin=False`). A web page the developer opens rebinds its DNS name to 127.0.0.1 and calls the tools (GHSA-w48q-cv73-mx4w). SURFACE counts it as `public_unauth` | TypeScript: `createMcpExpressApp()` or `hostHeaderValidation()` on SDK ≥ 1.24.0, or `enableDnsRebindingProtection: true` with `allowedHosts`/`allowedOrigins`. Python: leave the SDK's default protection on and list served hosts in `transport_security=TransportSecuritySettings(allowed_hosts=[...], allowed_origins=[...])`. Better: stdio for local servers, auth for HTTP ones |
| mcp-tools-unfiltered (medium) | a client hands every tool an external server offers to the model (`load_mcp_tools`, `MultiServerMCPClient`, `list_tools`) | allowlist the tool names you use (`tool_filter`, `create_static_tool_filter`), so a server update can't add or redefine tools |
| tool-poisoning (high) | a tool description, or a tool's result, carries instructions for the model (`<IMPORTANT>`, "read ~/.ssh/id_rsa", "do not tell the user"), or a server starts returning them after a few calls (rug pull) | remove it; for third-party servers, review descriptions and pin versions; treat tool results as untrusted data (cookbook/indirect-injection.md) |

Also: give each MCP server its own least-privilege credentials, never reuse your personal token; review the server's code before adding it; and prefer servers from the vendor of the system they connect to.

## Verify
Rerun SCAN. List each client's servers and versions (`claude mcp list`, the IDE's MCP panel) and confirm they match the pins.
