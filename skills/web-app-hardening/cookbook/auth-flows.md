# auth-flows (A07 Authentication Failures): oauth-redirect-prefix, timing-unsafe-compare, host-header-url

As of: 2026-12-24. Maps to CWE-601 (redirect checks), CWE-208 (timing), CWE-644 (host header). OWASP API Security 2023: API2 (broken authentication).

## oauth-redirect-prefix
An OAuth `redirect_uri`, a `returnTo` or a callback URL is checked with `startsWith`, `includes`, `indexOf` or a loose regex. `https://app.example.com.evil.net/` and `https://evil.net/?https://app.example.com` both pass, and the authorization code or token goes to the attacker.
- Register exact redirect URIs and compare the full string (scheme, host, port, path) against that list.
- Use the authorization-code flow with PKCE for every client, and a `state` (or `nonce` for OIDC) bound to the user's session; reject a callback whose `state` doesn't match.
- For post-login redirects, accept only relative paths that start with a single `/` (not `//` or `/\`).

## timing-unsafe-compare
A webhook signature, an API key, a reset token or a CSRF token is compared with `==`/`===`/`.equals()`. The comparison stops at the first differing byte, so response time leaks how much of a guess was right. AI-driven attackers parallelize thousands of timed requests easily.
```js
const a = Buffer.from(sig), b = Buffer.from(expected);
if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
```
```python
if not hmac.compare_digest(sig, expected): abort(401)
```
```php
if (!hash_equals($expected, $sig)) { http_response_code(401); exit; }
```
```java
if (!MessageDigest.isEqual(sig.getBytes(UTF_8), expected.getBytes(UTF_8))) throw new AccessDeniedException("bad signature");
```
- **Webhooks:** verify the provider's HMAC signature over the raw request body before parsing it (Stripe `constructEvent`, GitHub `X-Hub-Signature-256`, Slack signing secret), reject timestamps older than five minutes, and store event IDs to reject replays. An unverified webhook endpoint is a public API that changes state.

## host-header-url
An absolute URL is built from the request's `Host` (or `X-Forwarded-Host`) header: `req.protocol + '://' + req.get('host')`, `request.host_url`, `$_SERVER['HTTP_HOST']`. In a password-reset or email-verification link, the attacker sends the reset request with `Host: evil.net`, and the victim's email contains a link that delivers the token to the attacker.
- Build links from a configured base URL (`APP_BASE_URL`), never from the request.
- Django: keep `ALLOWED_HOSTS` exact. Flask: set `SERVER_NAME`. Express behind a proxy: set `trust proxy` only to your proxy's address.

## Rate limiting and races (not detected by a line scanner)
Login, OTP, password reset, coupon redemption, gift-card and balance endpoints need per-account and per-IP limits, and state-changing operations on money or inventory need a transaction or a unique constraint, not a read-then-write. An automated attacker sends 500 parallel redemptions of one coupon in a second. The surface report (`surface.py`) lists auth routes and whether a rate-limit library is present.

## Verify
Rerun the scanner. Live: request a password reset with a spoofed `Host:` header and check the emailed link; send a webhook with a wrong signature (401); try a redirect URI with the allowed host as a prefix (rejected).
