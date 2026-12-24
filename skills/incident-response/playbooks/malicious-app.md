# Playbook: malicious or compromised OAuth / enterprise application

Plan type: `malicious-app`. It pulls in the credential-compromise steps. It follows the shape of Microsoft's compromised and malicious application investigation playbook, adapted to this skill's gates. It's mainly Entra ID, but the same logic applies to Google Workspace and Okta apps, GitHub OAuth apps and Slack apps.

## Two cases

- **A legitimate app is compromised.** Its credentials leaked, or the attacker added a new secret or certificate and now signs in as the app. This was the ConnectWise / Storm-0940 pattern: one vendor's multi-tenant app used against 2,250+ customer tenants.
- **A malicious app was consented to.** Illicit consent phishing, or an attacker with admin rights registered one for persistence.

## Investigate (all read-only)

1. Snapshot first: apps, service principals, credentials, grants, roles and Conditional Access (`az-snapshot-config`). **Search by appId, not display name.** Attackers reuse familiar names, and the FBI explicitly says to search by application ID.
2. Determine the app type. Is it single-tenant (yours) or multi-tenant (a vendor's)? Is the publisher verified? Who owns it?
3. Look for credential changes: `Add service principal credentials` and `Update application – Certificates and secrets management` in the audit log. Compare each `keyId` and its start date against what the owner expects (`az-audit-hunt`).
4. Check its sign-ins: service principal sign-ins from IPs outside the vendor's published infrastructure, and successes and failures reviewed separately (`az-sp-hunt`). Workload identity risk detections flag leaked credentials, including ones found in public GitHub code.
5. Check what it can do: application permissions (app roles) vs delegated ones, and tenant-wide admin consent. `Mail.ReadWrite`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` and `AppRoleAssignment.ReadWrite.All` are high-impact (`az-app-review`).
6. Check what it did: Graph activity logs if they were enabled, UAL `MailItemsAccessed`, file access, and mail sent from the app (FBI: mass notification or email broadcasts from compromised apps).
7. For consent: who consented, when, from where, and whether that user should have been able to.

## Contain

Disable the service principal (`az-disable-sp`). **Don't delete it.** Deleting destroys the configuration and evidence, and for a vendor app it can break the integration in ways that are hard to restore. If it's a vendor app, keep it disabled until the vendor gives formal restoration instructions (FBI, about ConnectWise).

## Eradicate

Remove attacker-added credentials (record the `keyId` first), owners, consent grants and role assignments (`az-remove-app-creds`). Delete a confirmed-malicious app only after preservation and counsel sign-off (`az-delete-malicious-app`). Rotate anything the app could read.

## Prevent

Restrict user consent to verified publishers and low-risk permissions, and turn on the admin consent workflow. Use app management policies to limit credential types and lifetimes. Use Conditional Access for workload identities. Restrict who can register apps. Run app governance in Defender for Cloud Apps (`az-harden`).
