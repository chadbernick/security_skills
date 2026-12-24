# Environment: GitHub, CI/CD and secrets in code

Plan env: `github`. Mining public repositories for exposed secrets was the first observed malicious ARTEX use (August 2026), and it's still one of its fastest paths in (Microsoft). The same steps apply to GitLab and Azure DevOps with their own APIs.

## Scope

- **Secret scanning alerts** for the org (`gh-secret-scan`). Include closed and "revoked" alerts: was each one really revoked at the issuer? Cover public forks and old public repos, gists, and repos that were briefly public.
- **History:** run `gitleaks` or `trufflehog` over the full history of the affected repos. A secret deleted in a later commit is still leaked.
- **Built artifacts:** JS bundles and source maps served by production apps are a common leak. ARTEX agents pull them to extract routes and hardcoded admin passwords (FBI). Secret scanners (or the optional `web-app-hardening` companion skill) find hardcoded secrets in source.
- **Org audit log** (`gh-audit`): new deploy keys, PATs, OAuth and GitHub App installs, webhooks, workflow file changes, repo visibility changes, and self-hosted runner registrations.

## Contain and eradicate

1. **Revoke each secret at its issuer** (`gh-revoke-at-issuer`), whether that's a cloud provider, a SaaS or a database. This is the step that actually stops the attacker.
2. Then turn on push protection (`gh-push-protect`), and only then clean history if you want to. A rewrite needs a force push, which is the repo owner's decision, and it doesn't un-leak anything.
3. Disable suspect workflows and runners (`gh-disable-workflows`). Remove attacker keys, hooks and apps after recording them (`gh-clean`). Rotate Actions secrets that a malicious workflow could have printed.
4. Rebuild and re-sign artifacts from a verified commit if the pipeline was touched (supply-chain playbook).
