# Playbook: ransomware (on-prem and cloud-native)

Plan type: `ransomware`. It pulls in the malware and data-exfil steps, because most ransomware now steals data before it encrypts. Aligned to NIST IR 8374 (the CSF ransomware profile), CISA's #StopRansomware guide and the AWS ransomware playbook.

## Triage

- **Is it still running?** New encrypted files appearing, CPU spikes on file servers, or in the cloud: `PutBucketEncryption` with an external KMS key, `DeleteObjects` bursts, lifecycle rules that expire everything, versioning suspended, `ScheduleKeyDeletion`. If it's active, **contain first** and preserve in parallel. Record the decision with `IR log --kind decision`.
- **Which strain?** Note the ransom note name and contents, the file extension and the contact channel. The Sorry ransomware seen after NemesIIS exploitation uses `.sorry`, leaves `.tmpab`/`.tmpac` intermediates if interrupted, uses the mutex `Global\WinSingle`, drops a `README.md` note with a qTox contact, and stops MSSQL and MySQL first (Cyderes).
- **Were backups touched?** Check backup consoles, vault locks, snapshot deletion and `DeleteRecoveryPoint` before you assume you can restore. Operators go after backups first, so this is a DO NOW step (`any-backup-protect`).
- It's P1 by default.

## Contain

- Isolate affected hosts with the EDR. Don't power them off: memory may hold keys. Disconnect shares and replication.
- Disable the accounts the encryptor runs as. In AD, that's usually a domain admin or a service account pushed via GPO, PsExec or a scheduled task.
- Cloud: deny the destructive calls with an SCP that exempts only the IR role (`aws-ransom-scp`), lock EBS snapshots and copy RDS snapshots to the forensic account (`aws-snapshot-lock`), deny the principal (`aws-deny-user`, `aws-revoke-sessions`), cancel KMS key deletions (`aws-kms-protect`), block public access on buckets (`aws-s3-block`), and attach an SCP if the account is lost (`aws-scp-quarantine`).
- Protect what's left: take backups offline or verify immutability now, and suspend backup jobs that could overwrite good copies with encrypted ones.
- **On-premises and SaaS backup platforms** (Veeam, Rubrik, Cohesity, Commvault, Datto, Druva, Acronis): from a clean device, read the console's audit log for deleted jobs, repositories, snapshots or retention changes. Cut the backup server's management interface off the domain network. Rotate the console admin credentials, turn on MFA and any multi-person approval for deletes, and confirm an immutable or offline copy exists and when its last good restore point is. A backup server joined to the compromised domain, or running with domain-admin credentials, is compromised until proven otherwise. Call the backup vendor's support line: most have an incident process.
- **Don't contact or pay the actor** without counsel, the insurer and a sanctions (OFAC) check (`any-ransom-decision`). Check nomoreransom.org for a decryptor.

## Scope

- Find patient zero and the entry path. Common ones: an edge vulnerability (check KEV), VPN credentials, RDP, phishing, or a web shell. The NemesIIS cases started with IIS/ASP.NET exploitation.
- Exfiltration evidence (data-exfil playbook): staging archives, rclone or MEGA use, large outbound transfers. Exfiltration changes the notification analysis even if you restore everything.
- Persistence on every host the actor reached: scheduled tasks, services, Run keys, GPOs, new admins.

## Eradicate and recover

- S3: recovery depends on versioning (`aws-s3-versions`). Intact versions can be copied back. Deleted versions mean using replication or AWS Backup. With versioning off, it's Backup or the data is lost.
- Rebuild from clean media. Restore data from backups that predate the earliest intrusion, not just the encryption. Scan restored systems before reconnecting them.
- Reset credentials in the right order: krbtgt twice if a domain was compromised (`win-krbtgt`), then admins, then service accounts and LAPS. In the cloud: keys, roles and secrets.
- Bring systems back in priority order behind tightened egress. Monitor for re-entry for at least 30 days.

## Notify

Ransomware with data access usually triggers breach analysis (`any-regulators`). Report to the FBI (IC3) and CISA. They may have decryptors or intelligence, and reporting can matter for sanctions analysis.
