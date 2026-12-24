# under-attack: compensating controls while the code fix ships

As of: 2026-12-24.

Use this in incident mode, or for any P0 finding that can't be fixed and deployed today. These buy hours or days; they don't replace the fix. Every item is a change to production, so each one needs the owner's approval, and if an incident is open, it goes through the incident-response skill (`ir.py step ... --approved-by`) so it lands in the case timeline. Tags: `remote` (gateway, WAF, cloud), `local` (app config), `key` (credentials).

## First: is it being exploited?
Search access logs and the WAF for the finding's route since the code shipped: the payload patterns in its cookbook's Verify section, 5xx spikes on that route, and request bursts from one source. Automated attackers move fast: 200+ requests a minute, many distinct paths, sequential IDs. If anything matches, it's an incident: preserve the logs and open a case with the incident-response skill (`ir.py open --type web-compromise`).

## Controls by finding

| Finding | Control | Tag |
| --- | --- | --- |
| Any P0 on one route | Turn the feature off with a flag, or return 404/503 for that route at the gateway or load balancer | remote |
| `sqli-string-built`, `nosql-injection` | WAF managed SQL-injection rule set in BLOCK on that path (AWS `AWSManagedRulesSQLiRuleSet`, Cloudflare OWASP ruleset, ModSecurity CRS paranoia 2); a read-only database user for that service if it only reads | remote |
| `command-injection`, `code-eval`, `ssti`, `insecure-deserialization` | Block the route; if it must stay up, a WAF rule allowing only the expected format for the parameter (digits, an IP, an enum). Run the service with no outbound internet and no shell in the image | remote |
| `ssrf-fetch`, `jwt-remote-key-url` | Require IMDSv2 with hop limit 1 (`aws ec2 modify-instance-metadata-options --http-tokens required --http-put-response-hop-limit 1`); egress deny to 169.254.169.254, RFC 1918 and the cluster CIDR from that workload (security group, NetworkPolicy, egress proxy) | remote |
| `path-traversal`, `lfi-include`, `xxe` | WAF rule blocking `../`, `%2e%2e`, `file:`, `php://` and `<!DOCTYPE` on that route; read-only root filesystem for the container | remote |
| `jwt-none-or-unverified`, `jwt-kid-injection`, `jwt-hardcoded-secret`, `private-key-in-source` | Rotate the signing key now (which invalidates every outstanding token), verify tokens at the gateway with a fixed algorithm, and shorten token lifetime | key, remote |
| `hardcoded-secret`, `client-exposed-secret` | Rotate the secret, then search the provider's logs for use since the commit | key |
| `mass-assignment`, BOLA/IDOR rows in the authorization matrix | Gateway rule that strips or rejects the sensitive fields (`role`, `isAdmin`, `tenantId`) from that route's body; for IDOR, rate-limit per user on the object route and alert on one user reading many IDs | remote |
| `exposed-debug-surface` | Block `/actuator`, `/swagger*`, `/v3/api-docs`, `/graphiql`, `/*.map`, `/.env`, `/.git` at the edge; turn off GraphQL introspection | remote |
| Brute force, OTP, reset, coupons (from the surface report) | Per-account and per-IP rate limits at the gateway (AWS WAF rate-based rule, Cloudflare rate limiting, nginx `limit_req`), and a CAPTCHA or step-up on repeated failures | remote |
| `upload-no-validation` | Turn uploads off, or serve the upload directory with scripts disabled and `Content-Disposition: attachment` | remote |

## After
Remove each temporary control only after the code fix is deployed and verified, and record that. A WAF rule left in COUNT mode, or an expired feature flag, is a silent regression.
