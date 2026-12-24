# misconfig (A05 Security Misconfiguration): debug-enabled, cors-wildcard, cookie-insecure

As of: 2026-12-24. Maps to CWE-489 (debug code), CWE-942 (permissive CORS), CWE-614 (cookie without Secure). OWASP API Security 2023: API8 (security misconfiguration).

## Debug mode (`app.run(debug=True)`, `display_errors=On`)
Leaks stack traces and, in Flask/Werkzeug, can expose an interactive console that runs code. Set debug from the environment, default off in production; log errors server-side and return a generic message.

## CORS (`cors()`, `Access-Control-Allow-Origin: *`)
With credentials this lets any website read authenticated responses. Allowlist exact origins:
```js
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
```
Never reflect the request `Origin` header unchecked.

## Cookies (`HttpOnly=false`, `Secure=false`)
Session cookies need `HttpOnly; Secure; SameSite=Lax` (or Strict). Without them, XSS reads the session and plain HTTP leaks it.

## Also check (not detected by a line scanner)
Security headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `frame-ancestors`/`X-Frame-Options`. Remove default accounts and sample apps. Turn off directory listing.

## Verify
Rerun the scanner. `curl -I https://host/` shows the headers; error pages show no stack trace.

## CORS origin reflection and weak origin checks (cors-origin-reflected, cors-origin-check-weak)
Echoing the request's `Origin` into `Access-Control-Allow-Origin`, `cors({origin: (o, cb) => cb(null, true)})`, `CORS_ALLOW_ALL_ORIGINS = True` and `AllowOriginFunc` returning true all allow every site. With `Access-Control-Allow-Credentials: true`, any page the victim visits can read their authenticated API responses. Suffix and substring checks fail the same way: `endsWith("example.com")` accepts `evilexample.com`, `includes("example.com")` accepts `example.com.attacker.net`.

Fix: compare against an exact allowlist of full origins (`new Set(["https://app.example.com"])`), return the matched entry, add `Vary: Origin`, and never allow `null`. Verify with `curl -H 'Origin: https://evilexample.com' -I <url>`: no `Access-Control-Allow-Origin` in the response.
