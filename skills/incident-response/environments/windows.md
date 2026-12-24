# Environment: Windows servers, IIS and Active Directory

Plan env: `windows`. ARTEX intrusions into Windows typically start at an IIS/ASP.NET app (NemesIIS, CVE-2026-142748, patched by Microsoft on 8 December 2026 and confirmed exploited with ARTEX) or at weak credentials. From there they move to AD.

## What to look for

**IIS and web:**
- `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `certutil`, `curl` or `bitsadmin` (EDR process tree, or Sysmon event 1 with that `ParentImage`).
- New `.aspx`/`.ashx`/`.asmx` files under `C:\inetpub` or app folders, and changed `web.config` files (`win-iis-hunt`).

**FleetAgent V8 (Cyderes):**
- The HKCU Run value `WinUpdateE7RH`.
- Scheduled tasks `WinUpdateZUJS3` and `WinComponentJVHZF`.
- `ths75esvc.exe` under `%APPDATA%\Microsoft\EdgeUpdate\ewzio2zs\`.
- WebSocket traffic to `179[.]43[.]175[.]22[.]nip[.]io`.

**Sorry ransomware:**
- `FileEncryptor20.dll` and the mutex `Global\WinSingle`.
- `.sorry`, `.tmpab` and `.tmpac` files.
- MSSQL and MySQL services stopped through WMIC.

**AD stages (FBI):**
- PowerShell enumeration against DCs. One case enumerated over 110,000 objects.
- LAPS password reads.
- Kerberoasting: 4769 events with ticket encryption type 0x17.
- DCSync: 4662 events with the replication rights GUIDs `1131f6aa-...` and `1131f6ad-...` from a non-DC account.
- Resource-based constrained delegation changes.
- New accounts and group additions: 4720, 4728, 4732, 4756.
- Lateral attempts through Pass-the-Ticket, Pass-the-Hash, WinRM and Kerberos relay (`win-ad-hunt`). Defender for Identity alerts map to each of these.

**Sensor gaps:** one ARTEX operator inventoried which hosts *lacked* CrowdStrike Falcon and targeted those. List the hosts without an EDR sensor, and treat them as unverified rather than clean.

## What to export for `IR sweep`

IIS W3C logs (`C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log`) are read directly. Export Security, Sysmon and PowerShell Operational event logs and EDR process-tree exports as text or CSV for IOC hits.

## Traps

- **krbtgt reset:** reset it twice, waiting at least the replication interval plus the maximum ticket lifetime (10 hours by default) between resets. Use Microsoft's `New-KrbtgtKeys.ps1`. Resetting it once does nothing against a forged ticket, and resetting it twice in quick succession breaks Kerberos domain-wide (`win-krbtgt`).
- **Credentials typed on a compromised host are compromised.** Don't log into a suspect server with a domain admin to investigate. Use the EDR's live response or a tiered admin account.
- **Rebuild IIS servers.** Web shells and IIS modules hide well. Patch the entry vulnerability before reconnecting.
