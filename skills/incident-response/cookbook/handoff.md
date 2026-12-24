# Handing off to outside responders

Most companies call in help: an IR firm through the insurer, a vendor such as Cisco TAC, Palo Alto Support or Juniper JTAC, or a cloud provider's team (AWS CIRT or Security Incident Response, Microsoft Incident Response, Mandiant). Responders get to work hours sooner when three things are ready before they engage: preserved evidence with provable integrity, an honest record of what has already been changed, and access that doesn't require handing over admin credentials.

## Before they engage

1. **Register evidence as it's collected.** Run `IR evidence add --id <CASE> --path <file-or-dir> --source "<where it came from>" --by <name>`. This hashes every file in place with SHA-256, records the source, the collector and the file's modification time, and never moves or edits the file. Put the files themselves in the locked evidence store (`iac/` builds one).
2. **Keep the timeline honest.** Every containment and eradication step recorded with `IR step` shows up in the handoff as an action already taken, with who approved it. Responders need this to avoid undoing your containment, and to read logs knowing which changes were yours.
3. **Pre-stage access.** Give the firm the read-only investigator role (`iac/`), time-boxed for the engagement. For AWS Security Incident Response, deploy its containment and triage roles by StackSet. Give vendors the case number and the collection output they asked for, not device credentials.

Build the first package as soon as they engage, whether that's an hour in or weeks later, not at the end of the incident. If the wait is long, rebuild it daily so it's current when they arrive. `any-handoff` sits in the preserve phase for this reason. Rebuild it at every shift change ([bridge](bridge.md)).

## When they engage

1. `IR evidence verify --id <CASE>` re-hashes everything. Any `CHANGED` or `MISSING` item is flagged, and you tell the receiving team about it.
2. `IR handoff --id <CASE>` writes `HANDOFF.md` with:
   - the incident summary and the Day-0 contact card (IC, out-of-band bridge, counsel, insurer, MSP)
   - **containment in place now**, steps waiting on a decision, and steps done before their preservation step
   - every **decision** recorded so far, with who made it
   - an **evidence readiness** checklist for every environment in scope (ready, missing, or confirm by hand)
   - the evidence manifest with hashes and custody
   - actions already taken, with approvers
   - the top leads from log sweeps
3. Share it over the agreed out-of-band channel. Counsel decides what goes to whom, and for insider cases, whether it goes at all.
4. Record each handover: `IR evidence transfer --id <CASE> --item all --to "<firm>" --by <name> --method "<how>"`. That entry is the chain of custody.

## What to capture by environment

The handoff checklist comes from `runbooks.HANDOFF`. In short:

| Environment | What responders ask for first |
| --- | --- |
| Any | Summary and timeline, network diagram and asset owners, raw logs plus sweep results, out-of-band contacts |
| AWS | CloudTrail for every region and account copied to a locked bucket, IAM snapshot and credential report, EBS snapshots and memory, GuardDuty/Security Hub export, flow, load balancer and WAF logs, read-only access |
| Azure / M365 | Entra sign-in (all four types) and audit logs, the Unified Audit Log, a snapshot of apps, service principals, consents, roles and Conditional Access, Defender incidents |
| Google Cloud | Audit Logs export and org sink, IAM policy snapshot and SA keys, disk snapshots, SCC and Workspace audit |
| Kubernetes | Control-plane audit log, workload and RBAC dumps, previous container logs |
| Linux / Windows | Volatile capture and memory first, then a disk or triage image (KAPE / Velociraptor / EDR), EDR timeline |
| GitHub / CI | Org audit log, mirror clones, secret-scanning alerts with revocation status |
| Web | Server, application, WAF/CDN and load balancer logs, and hashed copies of web shells |
| Okta | System Log export (all pages), and a snapshot of admins, identity providers, policies, network zones and API tokens |
| macOS | Live-state capture and unified-log archive (or the EDR's collection package), and the list of credentials and sessions that were on the device |
| Network appliances | Vendor case number and collection output, off-device syslog / AAA / NetFlow / VPN logs, running vs known-good config diff, version and image-hash result |

## Rules

- **Copies, not originals.** Responders analyse copies. The registered originals stay untouched so `verify` keeps passing.
- **Never send secrets in the handoff.** Refer to credentials by name and location.
- **Time-box access.** Remove the responder role and any vendor remote session when the engagement ends, and log it.
