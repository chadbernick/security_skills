# secrets (A02 Cryptographic Failures): hardcoded-secret, private-key-in-source, client-exposed-secret

As of: 2026-12-24. Maps to CWE-798 (hardcoded credentials), CWE-321 (hardcoded cryptographic key), CWE-200 (secret in the client bundle). The scanner also reads `.env`, YAML, `.properties` and TOML files; `.env.example` and similar are skipped.

## What it is
A password, API key, signing secret or private key is written in source. It lives in git history, CI logs, bundles and every developer laptop.

## Fix (change class: local + key)
1. Move it out of code: environment variable, secret manager (AWS/GCP/Azure, Vault), or a mounted file.
2. **Rotate it.** Removing the line does not remove it from history; assume it leaked (change class `key`).
3. Add a pre-commit and CI secret scan (gitleaks, trufflehog) so it cannot recur.
4. **client-exposed-secret:** never ship secrets in a frontend bundle: anything in React, Angular or Next.js client code is public. Server-only variables stay in server code (Next.js: no `NEXT_PUBLIC_` prefix).

```python
SECRET_KEY = os.environ["SECRET_KEY"]      # fails fast if missing
```

## Verify
Rerun the scanner; `git log -S'<fragment>'` is for locating history only, then rewrite or rotate.
