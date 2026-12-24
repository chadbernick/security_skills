# Environment: Microsoft Entra ID, Microsoft 365 and Azure

Plan env: `azure`. Commands are in `IR plan --id <CASE>`. This environment saw the most ARTEX activity: Storm-0940's spraying of 2,250+ tenants through the ConnectWise app, credentials added to OAuth apps, Graph recon, Key Vault reads and Kudu abuse.

## Get help

Microsoft Incident Response (formerly DART) through your Microsoft account team or the Defender portal. If you have Defender XDR, check that automatic attack disruption is on. It contains compromised users and devices at machine speed, which is the right match for an agentic attacker.

## What to export for `IR sweep`, and how long it lasts

**Export as JSON, not CSV.** The portal's Download button often defaults to CSV, and the sweep reads CSV as plain text: it gets indicator matching only, not the behavioural rules (spray, machine speed, permission mapping). In the Entra admin center, choose **Download > JSON** on the sign-in and audit log pages, or export the query results from Log Analytics as JSON.

| Source | Retention by default | Export |
| --- | --- | --- |
| Entra sign-in logs (interactive, non-interactive, service principal, managed identity) | 7 days on Entra ID Free, 30 days on P1/P2 | `Get-MgAuditLogSignIn -All` to JSON, or Log Analytics (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`) |
| Entra audit logs | Same | `Get-MgAuditLogDirectoryAudit -All` to JSON (`AuditLogs`) |
| Microsoft 365 Unified Audit Log | Depends on licence (Audit Standard vs Premium) | `Search-UnifiedAuditLog`, or Purview Audit export |
| Microsoft Graph activity logs | Only if diagnostic settings were enabled before the incident | Log Analytics `MicrosoftGraphActivityLogs` |
| Azure Activity log | 90 days | `az monitor activity-log list` |
| Key Vault, Storage and App Service diagnostics | Only if diagnostic settings were on | Log Analytics `AzureDiagnostics`, `StorageBlobLogs`, `AppServiceHTTPLogs` |

**Export first, on day one.** Retention on sign-in logs is short. The FBI also says not to hold up containment waiting for exports. Do both in parallel.

The sweep reads Graph-format sign-in JSON (`createdDateTime`, `userPrincipalName`, `ipAddress`, `status.errorCode`) and directory audit JSON (`activityDisplayName`, `initiatedBy`, `targetResources`). Log Analytics exports with `TimeGenerated`, `IPAddress` and `ResultType` also work.

## Business email compromise in Exchange Online

A mailbox takeover used to redirect payments or phish contacts is BEC: run the case with `--type bec`. `az-bec-hunt` lists inbox rules (including hidden ones), forwarding, delegates, SendAs, transport rules, message trace and the Unified Audit Log operations to search; `az-bec-contain` removes what the attacker added after the output is saved. See [playbooks/bec.md](../playbooks/bec.md).

## What ARTEX looks like here

- **Spraying:** many identities failing from one IP (error codes 50126 bad password, 50053 locked, 50057 disabled), then a success. The sweep's `entra-spray` and `entra-spray-success` findings catch this. Storm-0940 peaked at 2,900 failures per minute.
- **Service principal abuse:** failed SP sign-ins (7000215 invalid secret, 7000222 expired secret) at volume, then successes from outside the vendor's infrastructure. Review successes and failures separately (FBI).
- **Persistence through apps:** `Add service principal credentials`, new owners, consent grants and app-role assignments, chained minutes apart (`entra-machine-speed`).
- **Azure resources:** ARM deployment validation dry-runs across many resource types, sub-second test blob write and delete, Kudu/SCM command execution, and Key Vault `SecretGet` bursts. One agent went from a leaked GitHub secret to Key Vault data in about 5 minutes.
- **Mailbox reading:** `MailItemsAccessed` from an app or an unusual client.

## Traps

- **Revoking sessions doesn't kill access tokens already issued.** `Revoke-MgUserSignInSession` invalidates refresh tokens and sessions, but an access token stays valid until it expires (about an hour) unless Continuous Access Evaluation applies. Disable the account too.
- **Search by appId.** Display names are attacker-chosen and reused.
- **Don't delete the enterprise app first.** Disable it (`az-disable-sp`). Deletion destroys evidence, and for a vendor app it's hard to restore (FBI, Microsoft).
- **The attacker may read your response.** If Global Admin or Exchange was reached, run response comms out of band (`any-oob`) and use break-glass accounts that the attacker's sessions can't touch.
- **Federation backdoors survive password resets.** Check `Set domain authentication` and `Set federation settings on domain`, and look for unexpected federated domains or token-signing certificates.
- **Conditional Access for workload identities** needs the Workload ID premium licence. Without it, block the SP by disabling it.
