# Environment: network and security appliances

Plan env: `network`. Plan type `edge-device` adds the credential-compromise steps, because a firewall or VPN gateway holds and sees credentials. Covers Cisco (IOS, IOS XE, NX-OS, IOS XR, ASA, Firepower/FTD, FMC), Palo Alto Networks (PAN-OS firewalls, Panorama), Juniper (Junos, Junos OS Evolved) and Fortinet (FortiOS).

Sources: Cisco's *Incident Response Escalation Guidance* and its per-platform forensic data collection procedures; Palo Alto's *How to Perform Remediation of Compromised NGFW and Panorama Devices* and tech support file docs; Juniper's `request support information`, Veriexec and Remote Integrity Verification docs; Fortinet's *Recommended steps to execute in case of a compromised host*.

## Why these devices are different

- **They're the edge.** Firewalls, VPN gateways and routers face the internet, so edge CVEs land in CISA KEV within days. The ARTEX playbook and the FBI both list them as a fast way in. Once compromised, the device sees every VPN user's credentials and the traffic it forwards.
- **You can't install EDR on them,** and the vendor's own commands may be lied to by an implant. Off-device records (syslog, AAA accounting, NetFlow) and the vendor's image verification count for more than anything the device says about itself.
- **Memory is the evidence.** Implants on network operating systems often live only in RAM. Every vendor guide opens the same way: **don't reboot**, don't upgrade, and don't factory-reset until collection is done (`net-no-reboot`).

## Order of work

1. **Identify the exact platform and version and check advisories** (`net-advisory`). A known exploited CVE for that version plus any anomaly is P1.
2. **Open a vendor case before collecting** (`net-vendor`). Cisco's forensic guides assume a TAC service request. Use PSIRT for a suspected new or advisory-related flaw, and Talos IR, Unit 42, JTAC/SIRT or FortiGuard IR for an active incident. The vendor tells you which collection script and which memory or core exports they want.
3. **Secure the off-device record** (`net-offbox`): syslog, AAA command accounting, NetFlow, VPN session logs, and config backups from RANCID, Oxidized or Panorama.
4. **Collect by vendor procedure** (`net-collect-cisco`, `net-collect-panw`, `net-collect-juniper`, `net-collect-fortinet`), writing output off the device (FTP/SCP/TFTP to a trusted host), then register each file (`ir.py evidence add`):

| Vendor | Core collection | Integrity check |
| --- | --- | --- |
| Cisco | `show tech-support` (ASA `detail`, NX-OS `details`), `dir /recursive all-filesystems`, running and startup config, `show history`, `show users`. IOS XE: `tracelogs/system_shell*` files. ASA: ROMMON and webvpn config. | `verify /sha512 <image>` compared against cisco.com hashes; `show software authenticity running`; IOS XE `show platform integrity sign nonce <n>`. Text-memory exports and core dumps only with TAC. |
| Palo Alto | Running and candidate config export; tech support file (`request tech-support dump`, GUI Device > Support, or the XML API `type=export&category=tech-support` async job); traffic, threat, system and config logs | Through Support. VM-Series and Panorama VMs: keep the disk (snapshot or shut down) for your IR team. |
| Juniper | `request support information \| save /var/tmp/<host>-rsi.txt`, archived `/var/log`, `show system commit`, `show system users`, config as `display set` | `sysctl security.mac.veriexec.state` should be `loaded active enforce`, and `veriexec` fingerprint-mismatch log lines mean modified files. TPM platforms: Remote Integrity Verification (`request system integrity attestation`). |
| Fortinet | `get system status`, `show full-configuration`, `diagnose sys top`, a configuration backup and logs | Recent FortiOS releases won't boot with failed integrity. Ask TAC for filesystem integrity checks. |

5. **Scope** (`net-config-diff`, `net-traffic-scope`). Diff against the known-good config, and hunt for added accounts and keys, ACL, NAT and tunnel changes, SNMP communities, logging changes, EEM and scheduled scripts, Guest Shell or app-hosting containers, unexpected files, and VPN portal changes. Then list every credential the device held or proxied, plus the VPN users who authenticated through it during the window.
6. **Contain around the device** (`net-isolate-upstream`). Lock its management plane to a jump host at the upstream router or peer firewall, take the exploited portal (VPN, GUI) off the internet there, and fail over to a standby if there is one. Changes made on a compromised device can't be trusted to hold.
7. **Rebuild, don't clean** (`net-reimage`). Install a hash-verified vendor image of a fixed release:
   - Palo Alto hardware: Enhanced Factory Reset with Support (self-service on newer models). VMs get replaced with a new instance.
   - Fortinet: flash format and TFTP clean install, then format the log disk.
   - Cisco and Juniper: follow TAC or JTAC.

   The tool refuses this step until off-device logs and at least one vendor collection are recorded.
8. **Rotate everything the device knew** (`net-rotate`): admin and local passwords, enable secrets, SSH keys, SNMP, TACACS+ and RADIUS secrets, LDAP bind accounts, IPsec PSKs, VPN users' passwords, API keys, and certificates with private keys. On PAN-OS, change the master key.
9. **Restore and harden** (`net-restore`, `net-harden`). Restore from a reviewed known-good config, never blindly from the compromised device's export. Keep management out-of-band, use MFA for admins, send AAA accounting to a central server, keep configs in version control, and use secure boot or image signing where the platform supports it.

## Traps

- **Don't debug or explore a suspect device's shell.** Every command you run there is one the attacker may be watching, and a mistaken command could reboot it. Stick to the vendor's collection list.
- **An empty `show users` or clean-looking config proves nothing** if the OS itself is compromised. Weigh it accordingly.
- **Managed services** (Cisco-hosted, Prisma Access, cloud firewalls) are collected through the vendor, not the CLI.
