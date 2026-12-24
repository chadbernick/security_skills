# Environment: Okta

Plan env: `okta`. Use it when Okta is the identity provider in front of Microsoft 365, Google Workspace, AWS or other apps. A compromised Okta admin is a compromise of every app behind it, so treat Okta admin access as P1.

## What to collect first

**Export as JSON, not CSV.** The Admin Console's System Log CSV download gets indicator matching only. Use the API export below.

- **System Log** (`okta-preserve-logs`): the API keeps about 90 days. Export the incident window to JSON, following the `Link: rel="next"` header until it stops, then run `IR sweep --input okta-syslog-*.json`. The sweeper reads the `/api/v1/logs` format and raises `okta-spray`, `okta-spray-success`, `okta-admin-change`, `okta-machine-speed`, `okta-threat-insight` and `okta-session-roaming`.
- **Configuration snapshot** (`okta-admin-snapshot`): admin role assignments, identity providers, sign-on and access policies, network zones, API tokens and authorization servers. It shows what the attacker changed before anyone cleans up.

Use a read-only admin, or an API service app with only `okta.logs.read` and the read scopes you need. Don't use a compromised admin's token to investigate.

## What attackers do in Okta

- **Help-desk social engineering:** a caller convinces the help desk to reset a password or MFA factors, then signs in as an admin from a new device. Look for `user.account.reset_password` or `user.mfa.factor.reset_all` shortly before an admin `user.session.start` from an unfamiliar place.
- **Persistence:** new API tokens (`system.api_token.create`), an extra identity provider with routing rules that send some users to an attacker IdP (`system.idp.lifecycle.*`), admin roles granted to a second account, and policy or network-zone changes that weaken MFA.
- **Session theft:** an info-stealer takes the browser's Okta session cookie and replays it, so no password or MFA is needed. Revoking sessions matters more than resetting the password.
- **Spray:** many users failing from one IP, then one success.

## Contain

- `okta-clear-sessions`: revoke the user's Okta sessions and, with `oauthTokens=true`, their OIDC and OAuth tokens. Okta's API docs say this doesn't end sessions that apps created themselves, so also revoke in Microsoft 365, Google, AWS IAM Identity Center and other high-value apps.
- `okta-suspend-user`: reversible with unsuspend.
- `okta-revoke-api-token`: irreversible, but tagged DO NOW: a stolen admin token is a live admin key. Note which integrations used it.

## Eradicate and recover

Remove attacker-added admins, IdPs, routing rules, policy and zone changes, factors and apps (`okta-remove-persistence`), comparing against the snapshot. Reset factors only after verifying the person out of band (`okta-reset-factors`). Then `okta-harden`: phishing-resistant authenticators for admins, admin session binding, protected actions, API tokens limited to a network zone, and alerts on the event types above.

Sources: Okta Developer, *Revoke all user sessions* (Users API); Okta Support, *End All Sessions Function Revokes OAuth and OIDC Tokens*. See [SOURCES.md](../SOURCES.md).
