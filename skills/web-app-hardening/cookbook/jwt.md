# jwt (A07 Authentication Failures): jwt-none-or-unverified, jwt-verify-no-algorithms, jwt-decode-only, jwt-hardcoded-secret, jwt-claims-not-checked, jwt-kid-injection, jwt-remote-key-url

As of: 2026-12-24. Maps to CWE-347 (improper signature verification), CWE-798 (hardcoded secret), CWE-613 (expiry not checked), CWE-73 (kid used as a path), CWE-918 (jku/x5u fetch). OWASP API Security 2023: API2 (broken authentication).

## What it is
- **alg none / verification off:** the server accepts an unsigned token, so anyone mints an admin token.
- **No algorithms allowlist:** the token header chooses the algorithm, enabling algorithm confusion (an RS256 public key reused as an HS256 secret).
- **decode only:** claims are read without checking the signature, so they are attacker-controlled.
- **hardcoded secret:** anyone with the repo (or a leaked bundle) can sign tokens.
- **claims not checked:** `ignoreExpiration: true`, `verify_exp: False`, no `aud`/`iss`: stolen tokens never expire, and tokens issued for another service are accepted.
- **kid injection:** the `kid` header picks the key, and the code uses it in a file path or query (`fs.readFileSync('keys/' + header.kid)`). `kid: "../../dev/null"` makes the key empty; `kid: "x' UNION SELECT 'secret'--"` makes it known.
- **jku / x5u:** the code fetches the verification key from a URL in the token header. The attacker hosts their own key, and the fetch is also an SSRF.

## Fix (change class: local + key)
```js
jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256'],            // explicit allowlist; never 'none'
  issuer: 'https://auth.example.com', audience: 'my-api', maxAge: '15m'
});
```
```python
jwt.decode(token, key, algorithms=["RS256"], audience="my-api", issuer="https://auth.example.com")
```
- Use `verify`, not `decode`, for anything you trust. Check `exp`, `aud`, `iss`.
- Load the signing key from a secret manager or environment, never source (change class `key`: rotate any key that was committed, which also invalidates old tokens).
- Prefer asymmetric keys (RS256/ES256) when many services only need to verify.
- Keep access tokens short-lived; make revocation possible (denylist or short expiry plus refresh rotation).
- Do not put the password hash or secrets in the payload; the payload is readable by anyone.
- Treat `kid` as a lookup key into a fixed map of keys you loaded at startup, never as a path or SQL value.
- Never fetch keys from `jku`/`x5u`. Configure the JWKS URL of your identity provider, and cache it.

## Verify
Rerun the scanner. Live: send a token with `{"alg":"none"}` and empty signature; the app must return 401.

## Lab
Juice Shop `lib/insecurity.ts` carries the RSA private key in source and `routes/verify.ts` calls `jwt.decode`; the red-team run also found the admin password hash inside the JWT payload.
