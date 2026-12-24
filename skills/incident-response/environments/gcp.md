# Environment: Google Cloud (and the Workspace / Cloud Identity tenant behind it)

Plan env: `gcp`. Commands are in `IR plan --id <CASE>`. This file covers the judgement around them. Sources: Google's *Respond to compromised Google Cloud credentials* and *Revoking user access*, the Google Cloud data incident response process, the GCP Forensics poster (McDonald and Guerra), Sygnia's cloud IR guidance, and Daniel Rodriguez's GCP IR talk (2600 Malmö, December 2022).

## Get help

- **Cloud Customer Care:** open a support case for suspected unauthorized activity (`gcp-support`).
- **Mandiant Incident Response** (part of Google Cloud): emergency engagement, or a two-hour response under a retainer.
- **Essential Contacts:** make sure the Security category goes to an address responders read. Google sends its incident and abuse notices there. Without it, they go to org admins, project owners or billing admins.

## Abuse notices and suspensions

Google may detect the compromise before you do. An abuse notice for cryptomining, outbound attacks or a leaked credential, or a resource suspension, usually means an attacker already has a credential (`gcp-abuse-notice`).
- By default, Google auto-disables service account keys it finds exposed on the internet, unless the org has set `iam.serviceAccountKeyExposureResponse` to `WAIT_FOR_ABUSE`. Detection isn't guaranteed.
- Cryptomining is the symptom, not the incident. Find the leaked credential and rotate everything in the affected projects, because every resource the account could reach may have been touched.
- Submit the appeal to restore suspended resources only after remediation.
- To tell mining from legitimate high-performance computing, tag the projects where high-performance computing is expected and alert on unexpected cost increases.

## Business email compromise in Gmail

A Workspace mailbox takeover is BEC, not just a credential compromise: run the case with `--type bec`. The `gcp-bec-hunt` and `gcp-bec-contain` steps cover Gmail forwarding, filters, delegates, send-as addresses, OAuth tokens and org-level routing rules, and Drive log events for external shares and downloads. See [playbooks/bec.md](../playbooks/bec.md).

## Where the evidence is, and how long it lasts

GCP evidence falls into four places: **Cloud Logging** (audit, network and agent logs), **the Admin console** (Workspace / Cloud Identity audit), **configuration** (IAM bindings, metadata, firewall rules), and **service data** (disks, buckets, databases).

| Log | On by default? | Kept by default | Notes |
| --- | --- | --- | --- |
| Admin Activity audit | Yes | 400 days (`_Required`) | Every config and IAM change. Can't be turned off. |
| Data Access audit | **No** (BigQuery excepted) | 30 days (`_Default`) | Object reads, secret reads, data queries. If off, data access is "unknown". |
| Policy Denied audit | Yes | 30 days | VPC Service Controls denials |
| VPC Flow Logs | **No** | 30 days | Sampled TCP/UDP flows. Needed for egress volume and C2. |
| Cloud DNS, firewall rule logging, HTTP(S) LB | **No** | 30 days | DNS for C2/DGA; firewall allow/deny; LB is the web log |
| Cloud Storage usage logs | **No** | Bucket you configure | Per-request access to a bucket |
| Ops Agent (syslog, Windows EVTX) | Only if installed | 30 days | Host logs from VMs and GKE nodes |
| Workspace / Cloud Identity: Admin, User (login), OAuth (token), SAML, Groups | Yes | 180 days | Admin console > Reporting > Audit, or the Admin SDK Reports API |
| Packet Mirroring | No | — | Full packets. Needs an internal load balancer as the collector. |

**Export on day one** (`gcp-preserve-logs`). A new sink only catches logs from now on. `gcloud logging read` is what saves the past, and the 30-day buckets roll over.

`IR sweep` reads `gcloud logging read --format=json` output and sink JSON lines directly (format `gcp-audit`). Sweep VPC Flow, DNS and LB exports as text for IOC hits.

## Reading an audit log entry

| Field | What it tells you |
| --- | --- |
| `protoPayload.methodName` | The API call. Read-only calls are `Get`/`List`. |
| `protoPayload.authenticationInfo.principalEmail` | Who. `…gserviceaccount.com` means a service account. `@gmail.com` means an unmanaged personal account, which is suspicious in an org. `@google.com` means a Google service. |
| `…authenticationInfo.serviceAccountDelegationInfo[].firstPartyPrincipal.principalEmail` | The **impersonator**, when a principal acted as a service account. `principalEmail` is then the impersonated account. |
| `protoPayload.requestMetadata.callerIp` | A public IP means the Internet. A VM's IP means that VM. `gce-internal-ip` means a VM in another project or org. `private` means Google-internal. |
| `protoPayload.requestMetadata.callerSuppliedUserAgent` | `gcloud`/`gsutil`/`bq` means a person or script using the SDK. `google-api-python-client` and similar mean code. Look for ARTEX's `norma/` and tool UAs. |
| `protoPayload.status.code` | 7 = permission denied, 16 = unauthenticated, 5 = not found, 3 = invalid argument, 9 = failed precondition. Bursts of 7 and 5 across many methods mean a credential being mapped. A denied read-only call by a user has **no principal email**; only service accounts are named. |

## What an intrusion looks like here

These are the GCP attack matrix paths most likely in an agentic intrusion:

- **Way in:** a public web service (SSRF to the metadata server at `169.254.169.254` / `metadata.google.internal` yields the VM's service account token), a leaked service account key or API key in code, or a compromised user.
- **Discovery:** IAM, compute, storage and database enumeration, usually showing as a burst of `List`/`Get` calls with many status-7 denials (`gcp-denied-enum`).
- **Credentials:** Secret Manager (`AccessSecretVersion` bursts), the metadata server, gcloud's credential database (`~/.config/gcloud/` on VMs and laptops), GKE cluster credentials, and keys in buckets.
- **Privilege escalation:** new IAM bindings, service account impersonation (`GenerateAccessToken`, `signJwt`), the Cloud Functions metadata server, and Deployment Manager.
- **Persistence:** service account keys, new service accounts, external or `gmail.com` members bound to roles, SSH keys in project or instance metadata, startup scripts, new compute (GCE, GKE, Cloud Run, Functions), Cloud Scheduler jobs, API keys, and firewall rules or routes.
- **Defense evasion:** deleting or changing a log sink, log exclusions, Pub/Sub changes, and VPC Service Controls changes (`gcp-evasion`).
- **Exfiltration:** Cloud Storage, BigQuery and Cloud SQL exports, disk images and snapshots shared out, and Cloud Source Repositories.

**The default Compute Engine service account** (`<project-number>-compute@developer.gserviceaccount.com`) has project **Editor** by default, and GCE, GKE, Cloud Run and Cloud Functions use it unless told otherwise. One SSRF to the metadata server on such a VM gives the attacker Editor on the project. The App Engine default account is the same.

## Traps

- **Suspending a user or resetting their password does not kill gcloud tokens the attacker already holds** (Google). Remove Google Cloud CLI from the user's connected apps, revoke known tokens at `oauth2.googleapis.com/revoke`, and turn on Google Cloud session control with a short reauthentication interval (`gcp-user-tokens`).
- **Prefer a deny policy to disabling or deleting.** An IAM deny policy on the service account principal stops its active tokens on sensitive permissions while you investigate. Disabling the account breaks every workload on it at once, and deleting it destroys evidence (`gcp-deny-policy`, then `gcp-disable-sa`).
- **Wait an hour before re-enabling.** Service account tokens last up to 60 minutes, or longer if `constraints/iam.allowServiceAccountCredentialLifetimeExtension` is set. Re-enable only after that (`gcp-reenable`).
- **Federated tokens also last up to an hour.** Disabling a workload or workforce pool provider stops new exchanges, not active tokens. Deny or remove the principal's roles too (`gcp-wif-disable`).
- **Firewall isolation needs priority 0 rules on a quarantine tag**, covering both ingress and egress. Confirm in flow logs that traffic stopped. Removing a VM's service account requires stopping the VM, which loses memory, so block the account through IAM instead (`gcp-isolate-vm`).
- **Snapshots are disk only.** Capture memory from inside the guest first if it matters. Analyse snapshots by attaching a disk made from them, read-only, to a forensics VM in a separate, locked-down project (`gcp-disk-snapshot`).
- **Root on a VM means rebuild.** Someone who had root can hide another way back in. Recreate from a known-good image, and check that custom base images weren't modified (`gcp-rebuild`).
- **Check every level of IAM.** Bindings exist at org, folder, project and resource level, plus through groups. Use `search-all-iam-policies` / Policy Analyzer to see the whole reach of a principal (`gcp-blast-radius`).
- **Look for metadata SSH keys.** Project-wide keys survive account removal. Enforcing OS Login ties SSH to Google identity (`gcp-oslogin`).
- **Unrestricted API keys can be read by any Viewer.** Regenerate or restrict them when rotating (`gcp-rotate`).
- **Reset OAuth client secrets with care.** A reset breaks the client until the new secret is deployed, so coordinate with app owners.
- **Check the database paths too.** Review Cloud SQL authorized networks and App Engine authorizations, rotate DB user passwords, and move to the Auth Proxy with IAM auth so DB access follows Google identity (`gcp-db-access`).
- **Redeploy serverless from source.** Anyone who could deploy to App Engine, Cloud Run or Functions could use the default Editor service account to plant a backdoor (`gcp-redeploy-serverless`).

## After recovery (`gcp-harden`)

- Turn on Data Access logs for sensitive services, plus VPC Flow and DNS logging, so the next investigation isn't blind.
- Use Security Command Center Premium or Enterprise.
- Apply org policies: disable SA key creation and upload, enforce uniform bucket-level access and public access prevention, restrict VM external IPs, require OS Login, and restrict member domains (`iam.allowedPolicyMemberDomains`).
- Remove Editor from the default service accounts.
- Put VPC Service Controls around data projects.
- Manage access through Google Groups, and federate with automatic deprovisioning.
