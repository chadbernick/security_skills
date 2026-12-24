# transport (A02 Cryptographic Failures): tls-verify-off

As of: 2026-12-24. Maps to CWE-295. OWASP API Security 2023: API8 (security misconfiguration).

## What it is
Certificate verification is disabled (`verify=False`, `rejectUnauthorized: false`, trust-all managers). Any on-path attacker can impersonate the server and read or change traffic, including credentials and API keys.

## Fix (change class: local)
Remove the override. If an internal CA is the reason, trust that CA instead of disabling checks:

```python
requests.get(url, verify="/etc/ssl/certs/internal-ca.pem", timeout=5)
```
```js
https.request({ ca: fs.readFileSync('/etc/ssl/certs/internal-ca.pem') });
// never NODE_TLS_REJECT_UNAUTHORIZED=0
```
- Fix certificate problems at the source (expired, wrong hostname, self-signed) rather than in clients.
- For post-quantum readiness of the same connections, see the pq-migrate skill.

## Verify
Rerun the scanner. A connection to a host with a bad certificate fails.
