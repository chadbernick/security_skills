# exposed-surface (A05 Security Misconfiguration): exposed-debug-surface, client-exposed-secret

As of: 2026-12-24. Maps to CWE-215 (debug information), CWE-200 (exposure). OWASP API Security 2023: API8 (security misconfiguration), API9 (improper inventory management).

## What it is
Before testing a single input, an automated attacker requests a fixed list of paths and reads what the app tells it about itself. Anything on this list that answers in production is a map, and some entries are a breach on their own:

| Path or setting | What it gives away |
| --- | --- |
| `/actuator/*` (Spring Boot, `exposure.include=*`) | `env` and `configprops` (secrets), `heapdump` (memory with sessions and keys), `loggers` (changes), `gateway/routes` (some versions run code) |
| `/swagger-ui`, `/v3/api-docs`, `/openapi.json`, `/swagger.json` | every endpoint, including admin and internal ones |
| `/graphql` with introspection, `/graphiql`, `/playground` | the whole schema |
| `*.js.map` (`productionBrowserSourceMaps: true`, `sourcemap: true`) | the original front-end source, often with internal API paths and keys |
| `/.env`, `/.git/`, `/config.json`, backup files | secrets and source |
| Debug mode (`APP_DEBUG=true`, `DEBUG=True`, Werkzeug debugger) | stack traces, settings, and with Werkzeug an interactive console |
| `autoindex on` (nginx) | directory listings |
| `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*` variables named like secrets | the value, in every browser that loads the bundle |

## Fix (change class: local, plus remote for what's already deployed)
- Spring Boot: `management.endpoints.web.exposure.include=health,info`, actuator on a separate management port bound to localhost or the internal network, and Spring Security on it.
- API docs and GraphiQL: off in production (`springdoc.swagger-ui.enabled=false`, `introspection: false`), or behind SSO.
- Source maps: don't ship them publicly (`productionBrowserSourceMaps: false`); upload them to your error tracker instead.
- Never serve the repo root. Block `/.git`, `/.env` and dotfiles at the proxy (`location ~ /\. { deny all; }`).
- A secret with a public prefix is already leaked: rotate it (change class `key`) and move the call that needs it to the server.

## Verify
Rerun the scanner. Live: `curl -s -o /dev/null -w '%{http_code}\n' https://host/actuator/env` (and the other paths above) returns 401, 403 or 404 in production.
