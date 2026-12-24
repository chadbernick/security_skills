# Evidence: what to collect and how to handle it

The `preserve` steps in each environment's plan give the exact commands. This page covers what matters across all of them.

## Principles

- **Order of volatility:** memory, then network state, then processes and open files, then logged-in users, then disk, then logs held elsewhere. A reboot or a container restart loses everything above disk. Cloud control-plane logs aren't volatile, but their retention can be short (Entra sign-ins: 7 days on Free, 30 on P1/P2; Okta System Log about 90 days; CloudTrail lookup 90 days).
- **Don't change what you're examining.** Run read-only commands, save their output to external media or the evidence share, never to the suspect disk. Don't log in interactively as the affected user, open their browser, or poke around a shell: that changes access times, history and what's in memory. Use the EDR's live-response or collection package when you have one.
- **Write evidence to storage the attacker can't reach:** a separate cloud account or subscription with Object Lock or an immutable blob policy (the `iac/` templates create one), or offline media.
- **Hash on collection.** `IR evidence add` hashes each file in place (SHA-256) and records who collected it, when (UTC) and from where. Every handover after that is a chain-of-custody entry (`IR evidence transfer`). `IR evidence verify` re-hashes to prove nothing changed.
- **Work on copies.** Analyse a copy of a snapshot, image or export. Keep the original untouched.
- **Snapshots aren't memory.** A disk snapshot misses the running implant, decrypted keys and live connections. Capture memory first when it matters: implants, ransomware, credential theft from a host.
- **Isolate without destroying.** If you must contain now, isolate the network (EDR containment, an empty security group) rather than killing processes or powering off.
- **Privilege.** When counsel directs the investigation, label analysis accordingly. Keep the factual timeline separate from legal analysis.
- **The attacker's tooling is evidence too.** If an attack console, operator keys or an attack transcript turns up on a host you control, preserve it intact for law enforcement.
- **Never upload samples to public services** (VirusTotal and similar) without the IR firm's agreement: uploads are visible to the attacker and can tip them off.

## What to collect, by platform

| Platform | First collection | Plan steps |
| --- | --- | --- |
| Linux | Processes, sockets, users, cron/systemd, `authorized_keys`, new files, then memory (AVML or LiME), then a disk image | `lx-volatile` |
| Windows | Triage image (KAPE, Velociraptor or EDR): event logs, prefetch, amcache, registry, process list with command lines | `win-volatile` |
| macOS | Processes, connections, launch agents and daemons, background items, profiles, unified-log archive | `mac-volatile` |
| Containers | `docker inspect`, `docker top`, previous container logs, then `docker commit` or a node snapshot | `k8s-preserve` |
| AWS | CloudTrail for every region and account, IAM snapshot, EBS snapshots, GuardDuty findings | `aws-trail-export`, `aws-iam-snapshot`, `aws-snapshot` |
| Entra / M365 | Sign-in (all four types) and audit logs, Unified Audit Log, app and consent snapshot | `az-preserve-logs`, `az-snapshot-config` |
| Google Cloud / Workspace | Cloud Audit Logs to a locked bucket, IAM snapshot, disk snapshots, Workspace audit | `gcp-preserve-logs`, `gcp-iam-snapshot` |
| Okta | System Log export (all pages), admin, IdP, policy, zone and token snapshot | `okta-preserve-logs`, `okta-admin-snapshot` |
| Network appliances | The vendor's forensic collection with a case open, off-device logs, config diff. Never reboot | `net-collect-*`, `net-offbox` |
| Web apps | Server, app, WAF/CDN and load balancer logs; copies and hashes of web shells before removal | `web-logs`, `web-quarantine-shells` |
| Source control | Org audit log, mirror clones of affected repos | `gh-preserve` |

## Keep it out of version control

Case folders name people, hosts and indicators. Keep `incidents/` out of git: check with `git check-ignore -q incidents/`, and if it isn't ignored, add `incidents/` to `.gitignore`.
