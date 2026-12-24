# Worked walkthroughs

Three incidents from minute 0 to the MSP handoff, the way a well-run bridge would handle them. Times are from discovery. `IR` is `python3 SKILL_DIR/scripts/ir.py`. Each one can be practised with `IR drill`.

## 1. BEC and wire fraud (Microsoft 365)

Practice: `IR drill --scenario bec`.

**09:00.** Accounts payable reports that a supplier never got yesterday's $48,000 payment. The new bank details came in an email from the CFO's own mailbox. The IT manager becomes IC and opens the case:

```
IR open --id ACME-014 --company Acme --env azure --type bec --severity P2 --commander "Ida"
IR first-hour --id ACME-014
```

The contact card shows the bank's fraud desk, the MSP hotline and the bridge number.

**09:03. The money comes first, before anyone touches the mailbox.** Ida calls the bank's fraud desk, asks for a recall and a Hold Harmless Letter, and has the details ready: receiving bank, routing and account numbers, amount, reference and time. Then she files at ic3.gov. Finance is told by phone to hold all pending wires and bank-detail changes.

```
IR step --id ACME-014 --step bec-wire-recall --status done --by ida --approved-by ida --note "Bank case 88412, IC3 filed 09:11"
IR step --id ACME-014 --step bec-payment-freeze --status done --by ida --approved-by ida
```

Mailbox cleanup waits because the bank can only freeze money that's still in the receiving account, and that window is measured in hours.

**09:15.** The CFO was the victim and money left, so Ida raises severity. The profile's rule says to page the holding company:

```
IR update --id ACME-014 --by ida --reason "funds left; finance mailbox taken over" --severity P1
```

It prints **ESCALATE NOW** with the holding company's number, and Ida calls it. She also calls the MSP hotline with the client id.

**09:20.** The Exchange admin exports sign-in and audit logs and runs the `az-bec-hunt` commands. The sweep finds a spray across 13 accounts from one IP, a success for the CFO, a new MFA method and an app consent. The inbox-rule output is registered as evidence **before** anything is disabled:

```
IR sweep --id ACME-014 --input ./exports/entra
IR evidence add --id ACME-014 --path ./exports/cfo-inbox-rules.txt --source "Get-InboxRule -IncludeHidden" --by sam
IR step --id ACME-014 --step az-bec-hunt --status done --by sam
```

**09:30. Contain, reversibly.** Revoke the CFO's sessions, disable the rules and forwarding, and disable the consented app's service principal. Someone suggests deleting the app. Deleting destroys the record of what it did and is irreversible eradication, which waits for the MSP, so they disable it instead.

**09:45.** The scribe runs `IR sitrep --id ACME-014`. The liaison sends it to the CEO and the holding company. Its *Decisions needed* line asks counsel whether to warn the customer who also received fake bank details.

**10:10.** The MSP joins. Sam marks `any-ir-firm` done, runs `IR evidence verify` and `IR handoff`, and walks them through *Containment in place now* and *Decisions so far* in `HANDOFF.md`.

## 2. Active ransomware (Windows and AWS)

Practice: `IR drill --scenario ransomware`.

**02:10.** Files on the finance share are being renamed to `.sorry`. This is P1:

```
IR open --id ACME-015 --company Acme --env windows,aws --type ransomware --severity P1 --commander "Raj"
```

**02:12. Active damage, so isolate first.** The plan says to capture memory and snapshot before isolating. Encryption is happening now, so Raj decides to isolate first and records that as an override, not a note:

```
IR step --id ACME-015 --step win-isolate --status done --by lee --approved-by raj --override-reason "encryption in progress on FS-01; memory capture after"
```

The override is logged as a decision. The handoff will tell the MSP that isolation came before preservation.

**02:20. Backups, before anyone mentions restoring.** The backup admin finds deleted restore points in the Veeam console. Following `any-backup-protect`, they cut the backup server's management network off the domain, rotate its admin credentials from a clean laptop, and confirm the offline copy from Sunday is intact. CloudTrail shows `backup-svc` stopping CloudTrail, deleting GuardDuty and recovery points, and scheduling a KMS key deletion within five minutes. They contain it by attaching deny-all and deactivating its keys, then cancel the key deletion.

**02:40. The hold line.** A senior engineer wants to reset krbtgt and rebuild FS-01 now. Both are HOLD FOR MSP:

```
IR step --id ACME-015 --step win-krbtgt --status done --by lee --approved-by raj
error: win-krbtgt is HOLD FOR MSP and the MSP / IR firm isn't recorded as engaged (any-ir-firm). ...
```

Raj asks whether anything is still getting worse and finds nothing: encryption has stopped. He waits.

**02:45.** The CEO wants to know whether to pay. The liaison sends a sitrep. The ransom decision belongs to counsel and the insurer, with an OFAC check (`any-ransom-decision`). Executives stay off the technical bridge.

**03:30.** The IR firm joins. `any-ir-firm` is done, the handoff is sent, and krbtgt and rebuild planning start with them.

## 3. Scope grows mid-incident (web app to AWS)

Practice: `IR drill --scenario cloud-compromise`.

**14:00.** The WAF shows a spike of 404s on the customer portal from one IP. P2, web only:

```
IR open --id ACME-016 --company Acme --env web --type web-compromise --severity P2 --commander "Mo"
IR sweep --id ACME-016 --input ./exports/nginx/       # access.log and access.log.1.gz together
```

**14:06.** The sweep finds an **agentic pattern**: fuzzing, invoice enumeration with 2xx responses, a login burst, and an SSRF to the cloud metadata address that returned 200. That means the instance role's credentials were stolen. The team rate-limits and disables the route, which is reversible, and asks for CloudTrail.

**14:15.** CloudTrail arrives as one gzipped file per region. Swept together, it shows DryRun permission mapping, a burst of secret reads, GPU instances launched in three regions, and the key creating a second access key for itself. Mo widens the case:

```
IR update --id ACME-016 --by mo --reason "SSRF to IMDS, stolen key used across 3 regions" --severity P1 --add-env aws --add-type artex,cryptomining
```

The new AWS steps appear in the plan. They deactivate the key (not delete it), attach deny-all, and rotate the six secrets that were read.

**14:30.** Finance asks to terminate the GPU instances to stop the bill. Terminating miners the attacker launched is allowed in a cryptomining case, but it's irreversible and HOLD FOR MSP. They list the miners in every region first (`aws-miners-find`, which the terminate step needs), then wait 20 minutes for the MSP, who agrees and terminates them.
