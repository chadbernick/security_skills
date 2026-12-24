# Credential rotation, by type

Used by `any-rotate-blast`, `aws-rotate-secrets`, `az-reset-user`, `gcp-rotate`, `okta-reset-factors` and `mac-rotate`.

## Principle

Treat any credential that an attacker, a malicious package, an info-stealer or a compromised host could have read as stolen. Rotating it invalidates the old value whether or not it was actually taken. Rotate first and investigate in parallel. Don't wait for proof.

## Order

1. **Identity provider and admin first:** Entra Global Admins, Okta super admins, Google Workspace super admins, AWS root and management-account admins, domain admins. If these stay compromised, every later rotation is visible to the attacker.
2. **Sessions and tokens for those identities:** revoke sessions at the IdP (`az-revoke-user`, `okta-clear-sessions`, `gcp-user-tokens`) and in apps that hold their own sessions. A password reset doesn't end a stolen session cookie.
3. **Cloud keys and app secrets:** access keys, service principal secrets and certificates, service account keys, API keys, database passwords.
4. **Service accounts and automation:** CI/CD secrets, deploy tokens, registry tokens, integration and webhook secrets.
5. **Signing keys:** JWT and session signing keys, SAML signing certificates, code-signing and TLS private keys.
6. **Active Directory, if a domain was compromised:** krbtgt twice, with replication time between the resets (`win-krbtgt`), then admins, then service accounts, then LAPS.

Deploy the new credential everywhere before revoking the old one, to avoid an outage. The exception is a credential being abused right now: revoke immediately and accept the outage. That is the IC's call; record it.

## By type

| Type | How | Watch for |
| --- | --- | --- |
| Cloud access keys (AWS, GCP SA keys) | Create a new key, update every consumer, deactivate the old one, confirm nothing still uses it (last-used date), then delete it | Prefer replacing long-lived keys with roles, workload identity federation or managed identities |
| Entra app secrets and certificates | Add a new credential, deploy it, remove the old one. Search by appId, not display name | Credentials the attacker added: remove those too (`az-remove-app-creds`) |
| User passwords and MFA | Reset after verifying the person out of band, re-register MFA, revoke sessions | Help-desk resets on a phone call alone are a known takeover path |
| Database passwords | `ALTER USER ... PASSWORD`, update the secret store, rolling restart of consumers | A window where some consumers have the old value |
| Session and JWT signing keys | Generate a new key; every session and token is invalidated | Users are logged out: tell them |
| SSH keys | New keypair, add the new public key, remove the old one from every `authorized_keys`, git host and CI | Keys you didn't add are persistence, not just exposure |
| CI/CD secrets | Rotate in the CI provider, re-run a job to prove it works, then revoke the old value | A malicious build step sees every secret the job can reach: rotate all of them |
| OAuth grants and third-party integrations | Revoke and reissue from the provider | Grants you didn't create mean account takeover |
| Okta API tokens | Revoke (`okta-revoke-api-token`), reissue to the integration owner, scope to a network zone | A token acts with its creator's admin rights |
| TLS and code-signing keys | Reissue, then revoke the old certificate (CRL/OCSP) | Highest blast radius: anyone holding the key can impersonate you until it's revoked |
| Secrets committed to git | Revoke at the issuer first (`gh-revoke-at-issuer`). Rewriting history doesn't un-leak it | Forks, clones and caches keep the old value |

## After rotating

- Check access logs for the exposure window for any use of the old credential you didn't expect.
- Alert on any further use of a revoked key id. A retry from new infrastructure confirms the attacker held it.
- Record what was rotated, when and by whom (`IR step ... --status done`), for the report.
