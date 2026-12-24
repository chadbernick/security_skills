# Playbook: stolen credentials and leaked secrets

Plan type: `credential-compromise`. Covers cloud keys, passwords, session tokens, service principal secrets, API keys and anything committed to a repo. It's the most common ARTEX entry point: agents mine public repositories for secrets and act on them in minutes.

## Triage

- **What leaked, where, and since when?** A secret-scanning alert, a GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` finding, an Entra leaked-credentials risk, a vendor notice, or a sweep finding on `.env` served with 2xx.
- **Was it used?** AWS: `get-access-key-last-used` and CloudTrail by key id (`aws-key-activity`). Entra: sign-ins for that user or service principal from new infrastructure (`az-sp-hunt`). Generic: the issuer's audit log. Used means P2 or higher. Not used yet means P3, but **rotate now anyway**: ARTEX turns a leak into use in minutes.
- **If it's in git, it's leaked.** Removing it from history doesn't un-leak it. Forks, clones and caches keep it.

## Contain (reversible first)

- AWS: deactivate the key, deny the user, and revoke role sessions for anything it could assume (`aws-deactivate-key`, `aws-deny-user`, `aws-revoke-sessions`).
- Entra: disable the user or service principal and revoke sessions (`az-revoke-user`, `az-disable-sp`). Use Conditional Access to block risky sign-ins.
- Repo leak: revoke at the issuer first (`gh-revoke-at-issuer`), then turn on push protection (`gh-push-protect`).

## Scope

Map the blast radius: everything the credential could reach, not just what logs show it reached. Logs may be partial. AWS: `iam simulate-principal-policy`, or read the authorization-details snapshot. Entra: app roles, delegated grants and directory roles. Then hunt what was done with it (`aws-athena-hunt`, `az-audit-hunt`). Watch for credential chaining: keys found in the secret store, `.env` files on reachable hosts, and SSH keys.

## Eradicate

Rotate in dependency order (`any-rotate-blast`). See [credential rotation](../cookbook/credential-rotation.md) for per-type steps. Remove anything the attacker created with the credential. Replace long-lived keys with short-lived credentials where possible: roles, workload identity federation, managed identities.

## Recover

Lift the deny policies only after rotation. Alert on the next use of any revoked key id. A retry from new infrastructure confirms the attacker still holds it.
