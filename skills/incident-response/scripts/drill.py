"""incident-response drill: write a small, synthetic, offline practice bundle (logs plus an inject sheet) so a team
can run a 30-minute tabletop with the real tool on one laptop: open a case, sweep, hit the gates, update, register
evidence, write a sitrep and build the MSP handoff.

Everything generated is fake: documentation IP ranges (RFC 5737), example.com / example.net domains, made-up
users. Nothing here touches a real system or the network. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
from pathlib import Path

SCENARIOS = {
    "bec": "A finance mailbox is taken over and a vendor payment is redirected (Microsoft 365 / Entra)",
    "ransomware": "Encryption starts on Windows servers while someone tampers with AWS logging and backups",
    "cloud-compromise": "An automated agent works through a web app, then uses a stolen AWS key across regions",
}

ATTACKER = "203.0.113.66"      # RFC 5737 TEST-NET-3
OFFICE = "198.51.100.10"       # RFC 5737 TEST-NET-2
DOMAIN = "example.com"


def _iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clf(t):
    return t.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _write(path, text, gz=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if gz:
        with gzip.open(path, "wt") as f:
            f.write(text)
    else:
        path.write_text(text)
    return path


# ---------------------------------------------------------------- BEC

def _bec(out, t0):
    users = [f"{n}@{DOMAIN}" for n in ("ana", "ben", "chen", "dana", "eli", "fatima", "gus", "hana", "ivan",
                                         "jo", "kai", "lena", "cfo")]
    signins = []
    for i, u in enumerate(users):  # spray: 13 identities failing from one IP inside 20 minutes
        signins.append({"createdDateTime": _iso(t0 + dt.timedelta(seconds=90 * i)), "userPrincipalName": u,
                        "ipAddress": ATTACKER, "appDisplayName": "Office 365 Exchange Online",
                        "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
                        "location": {"countryOrRegion": "NL"}})
    signins.append({"createdDateTime": _iso(t0 + dt.timedelta(minutes=24)), "userPrincipalName": f"cfo@{DOMAIN}",
                    "ipAddress": ATTACKER, "appDisplayName": "Office 365 Exchange Online",
                    "status": {"errorCode": 0}, "location": {"countryOrRegion": "NL"}})
    for h in range(8):  # ordinary office sign-ins, for contrast
        signins.append({"createdDateTime": _iso(t0 - dt.timedelta(hours=8 - h)),
                        "userPrincipalName": users[h], "ipAddress": OFFICE, "appDisplayName": "Microsoft Teams",
                        "status": {"errorCode": 0}, "location": {"countryOrRegion": "US"}})
    _write(out / "logs/entra/signins.json", json.dumps({"value": signins}, indent=1))

    def audit(minutes, act, target):
        return {"activityDateTime": _iso(t0 + dt.timedelta(minutes=minutes)), "activityDisplayName": act,
                "result": "success", "initiatedBy": {"user": {"userPrincipalName": f"cfo@{DOMAIN}",
                                                             "ipAddress": ATTACKER}},
                "targetResources": [{"displayName": target}]}
    _write(out / "logs/entra/audit.json", json.dumps({"value": [
        audit(27, "User registered security info", f"cfo@{DOMAIN}"),
        audit(29, "Consent to application", "Mail Sync Helper"),
        audit(31, "Add delegated permission grant", "Mail Sync Helper"),
    ]}, indent=1))
    # What `az-bec-hunt` would have printed: practice registering it before containment.
    _write(out / "exports/cfo-inbox-rules.txt",
           "Name        : ..\nEnabled     : True\nFrom        : accounts@supplier.example.net\n"
           "MoveToFolder: RSS Subscriptions\nMarkAsRead  : True\n\n"
           "Name        : invoice\nEnabled     : True\nSubjectContainsWords : {invoice, payment, remittance}\n"
           "DeleteMessage : True\n")
    _write(out / "exports/message-trace.txt",
           f"{_iso(t0 + dt.timedelta(minutes=40))}  cfo@{DOMAIN} -> accounts@supplier.example.net  "
           "'Updated remittance details for invoice 4471'\n"
           f"{_iso(t0 + dt.timedelta(minutes=41))}  cfo@{DOMAIN} -> ap@customer.example.org  "
           "'New bank details for your next payment'\n")
    return {"case_types": "bec", "envs": "azure", "severity": "P2",
            "expect": ["entra-spray", "entra-spray-success", "entra-user-registered-security-info",
                       "entra-consent-to-application"],
            "injects": [
                (0, "Accounts payable calls: a supplier says they never received yesterday's $48,000 payment. The "
                    "'updated bank details' email came from the CFO's own mailbox.",
                 "Name an IC. Open the case (`bec`, `azure`). Money left: run `bec-wire-recall` first (call the "
                 "bank's fraud desk from the contact card, then ic3.gov). Freeze payment changes."),
                (5, "IT exports the Entra sign-in and audit logs to `logs/entra/`.",
                 "Sweep `logs/entra/`. Expect a spray from one IP across 13 accounts and a success for the CFO, a new MFA "
                 "method and an app consent minutes later. Re-classify to P1 with `update` (money left, finance "
                 "mailbox): this should trigger the holding-company escalation."),
                (10, "The Exchange admin pastes the CFO's inbox rules and a message trace into `exports/`.",
                 "Register both with `evidence add` BEFORE anyone deletes a rule. Then contain: revoke sessions, "
                 "disable the rules and forwarding (`az-bec-contain` needs `az-bec-hunt` done first)."),
                (18, "Someone asks to delete the CFO account and the 'Mail Sync Helper' app to be safe.",
                 "No: deleting destroys evidence and is HOLD FOR MSP. Disable the app's service principal instead "
                 "(reversible). Note that a customer also got fraudulent bank details: `bec-warn-contacts` is for "
                 "counsel to approve."),
                (25, "The MSP joins the bridge.",
                 "Mark `any-ir-firm` done, run `evidence verify` and `handoff`, and walk them through containment "
                 "in place and the decisions so far. Send a sitrep."),
            ],
            "debrief": [
                "Was the bank called before any mailbox work, and within the first 15 minutes?",
                "Did `update --severity P1` happen, and did someone actually page the holding company?",
                "Were the inbox rules registered as evidence before they were disabled?",
                "Did anyone try to delete the user or the app? Did the tool's HOLD FOR MSP gate stop it?",
                "Did the sitrep name the customer who received fraudulent instructions, as a decision for counsel?",
            ]}


# ---------------------------------------------------------------- ransomware

def _ransomware(out, t0):
    principal = "arn:aws:iam::111122223333:user/backup-svc"
    recs = []

    def ct(minutes, event, src="ec2.amazonaws.com", region="us-east-1", **rp):
        recs.append({"eventTime": _iso(t0 + dt.timedelta(minutes=minutes)), "eventSource": src, "eventName": event,
                     "awsRegion": region, "sourceIPAddress": ATTACKER, "userAgent": "aws-cli/2.15",
                     "userIdentity": {"type": "IAMUser", "arn": principal, "userName": "backup-svc",
                                      "accountId": "111122223333"},
                     "recipientAccountId": "111122223333", "requestParameters": rp or None})
    ct(1, "StopLogging", "cloudtrail.amazonaws.com", name="org-trail")
    ct(2, "DeleteDetector", "guardduty.amazonaws.com", detectorId="12abc")
    ct(3, "DeleteRecoveryPoint", "backup.amazonaws.com", backupVaultName="prod-vault")
    ct(4, "DeleteRecoveryPoint", "backup.amazonaws.com", backupVaultName="prod-vault")
    ct(5, "ScheduleKeyDeletion", "kms.amazonaws.com", keyId="mrk-1", pendingWindowInDays=7)
    ct(6, "PutBucketVersioning", "s3.amazonaws.com", bucketName="acme-finance")
    _write(out / "logs/cloudtrail/111122223333_CloudTrail_us-east-1_0001.json.gz",
           json.dumps({"Records": recs}), gz=True)
    edr = [
        f"{_iso(t0 - dt.timedelta(minutes=30))} host=WEB-02 parent=w3wp.exe child=cmd.exe cmdline=\"cmd /c whoami\"",
        f"{_iso(t0 - dt.timedelta(minutes=12))} host=FS-01 process=vssadmin.exe cmdline=\"" + " ".join(("vssadmin", "delete", "shadows", "/all", "/quiet")) + "\"",  # joined at runtime so AV doesn't flag the source
        f"{_iso(t0 + dt.timedelta(minutes=8))} host=FS-01 file=\\\\FS-01\\finance\\Q4-close.xlsx.sorry action=renamed",
        f"{_iso(t0 + dt.timedelta(minutes=8))} host=FS-01 file=\\\\FS-01\\finance\\README-RECOVER.txt action=created",
    ]
    _write(out / "logs/edr/edr-export.txt", "\n".join(edr) + "\n")
    _write(out / "exports/veeam-console-audit.txt",
           f"{_iso(t0 - dt.timedelta(minutes=20))} user=CORP\\svc-backup action=DeleteRestorePoint job=FS-nightly\n"
           f"{_iso(t0 - dt.timedelta(minutes=19))} user=CORP\\svc-backup action=ChangeRetention job=FS-nightly value=1\n")
    return {"case_types": "ransomware", "envs": "windows,aws", "severity": "P1",
            "expect": ["aws-evasion", "aws-machine-speed", "webserver-shell", "ioc-artifact"],
            "injects": [
                (0, "Users report files on the finance share renamed to `.sorry`, and a README-RECOVER.txt.",
                 "Name an IC. Open the case (`ransomware`, `windows,aws`, P1). Active encryption: isolating comes "
                 "before snapshots. Record that as an override reason, not a routine note."),
                (4, "The EDR console export is in `logs/edr/` and a CloudTrail file is in `logs/cloudtrail/`.",
                 "Sweep both folders. Expect a web-server process spawning cmd.exe on WEB-02 (the likely way in), the `.sorry` "
                 "artifact, and logging, GuardDuty, backup and KMS tampering by `backup-svc` in five minutes."),
                (8, "The backup admin finds deleted restore points in the Veeam console (`exports/`).",
                 "Run `any-backup-protect` now: cut the backup server's management network off the domain, rotate "
                 "its admin credentials from a clean device, confirm an offline or immutable copy. Register the "
                 "console audit as evidence. Contain `backup-svc` (deny-all, deactivate keys)."),
                (15, "A senior engineer wants to reset krbtgt and rebuild FS-01 right away.",
                 "Both are HOLD FOR MSP. Unless the IC records an override reason, the tool refuses. Ask: is there "
                 "damage that can't wait for the MSP?"),
                (20, "The CEO asks for an update and whether to pay.",
                 "Send a sitrep; executives stay off the technical bridge. Payment is not a technical decision: "
                 "counsel, insurer and an OFAC check (`any-ransom-decision`)."),
                (25, "The MSP joins.", "Mark `any-ir-firm` done, `evidence verify`, `handoff`."),
            ],
            "debrief": [
                "Was isolation recorded with --override-reason, so the handoff shows it happened before snapshots?",
                "Were backups protected before anyone talked about restoring?",
                "Did anyone try krbtgt or a rebuild before the MSP arrived?",
                "Did the CEO get a sitrep instead of joining the bridge?",
                "Did the team find WEB-02 (w3wp.exe -> cmd.exe) as the likely entry point?",
            ]}


# ---------------------------------------------------------------- cloud compromise (web -> AWS)

def _cloud(out, t0):
    lines = []

    def acc(i, method, path, status, ua, step=0.15):
        t = t0 + dt.timedelta(seconds=i * step)
        lines.append(f'{ATTACKER} - - [{_clf(t)}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"')
    for i in range(400):
        acc(i, "GET", f"/p{i}", 404, "Mozilla/5.0")
    acc(401, "GET", "/.env", 200, "python-requests/2.31")
    for i in range(40):
        acc(410 + i, "GET", f"/api/invoices/{5000 + i}?token=demo-not-a-secret", 200, "python-requests/2.31")
    for i in range(35):
        acc(460 + i, "POST", "/api/login", 401, "curl/8.5")
    acc(500, "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/iam/", 200, "curl/8.5")
    for i in range(300):  # normal customers
        lines.append(f'198.51.100.{i % 200} - - [{_clf(t0 + dt.timedelta(seconds=i * 12))}] '
                     f'"GET /products/{i % 30} HTTP/1.1" 200 2048 "-" "Mozilla/5.0 (Macintosh)"')
    half = len(lines) // 2  # rotated log: two files, one gzipped, analysed as one stream
    _write(out / "logs/web/access.log.1.gz", "\n".join(lines[:half]) + "\n", gz=True)
    _write(out / "logs/web/access.log", "\n".join(lines[half:]) + "\n")

    key = "arn:aws:iam::111122223333:user/app-deploy"

    def rec(seconds, name, region, err=None, **rp):
        r = {"eventTime": _iso(t0 + dt.timedelta(minutes=20, seconds=seconds)), "eventSource": "ec2.amazonaws.com",
             "eventName": name, "awsRegion": region, "sourceIPAddress": ATTACKER, "userAgent": "Boto3/1.34",
             "userIdentity": {"type": "IAMUser", "arn": key, "userName": "app-deploy", "accountId": "111122223333",
                              "accessKeyId": "AKIA" + "EXAMPLEEXAMPLE00"},
             "recipientAccountId": "111122223333", "requestParameters": rp or None}
        if err:
            r["errorCode"] = err
        return r
    per_region = {
        "us-east-1": [rec(i, "DescribeInstances", "us-east-1", "Client.DryRunOperation") for i in range(12)]
        + [dict(rec(20 + i, "GetSecretValue", "us-east-1", secretId=f"prod/app/{n}"),
                eventSource="secretsmanager.amazonaws.com")
           for i, n in enumerate(["db", "stripe", "sendgrid", "jwt", "s3", "redis"])]
        + [rec(40, "RunInstances", "us-east-1", instanceType="g5.12xlarge")],
        "us-west-2": [rec(60, "RunInstances", "us-west-2", instanceType="g5.12xlarge"),
                      rec(62, "CreateKeyPair", "us-west-2", keyName="x"),
                      rec(64, "AuthorizeSecurityGroupIngress", "us-west-2")],
        "eu-west-1": [rec(70, "RunInstances", "eu-west-1", instanceType="p4d.24xlarge"),
                      dict(rec(72, "CreateAccessKey", "eu-west-1", userName="app-deploy"),
                           eventSource="iam.amazonaws.com")],
    }
    for region, rs in per_region.items():  # one small file per region, as CloudTrail delivers them
        _write(out / f"logs/cloudtrail/111122223333_CloudTrail_{region}_0001.json.gz",
               json.dumps({"Records": rs}), gz=True)
    return {"case_types": "web-compromise", "envs": "web", "severity": "P2",
            "expect": ["agentic-pattern", "enum", "fuzz", "ssrf-metadata", "aws-dryrun-mapping", "aws-secret-burst",
                       "aws-mining-pattern"],
            "injects": [
                (0, "The WAF dashboard shows a spike of 404s on the customer portal from one IP. The web server's "
                    "access logs are in `logs/web/`.",
                 "Open a P2 `web-compromise` case on `web`. Sweep `logs/web/` only (one file is gzipped: point the "
                 "sweep at the folder)."),
                (6, "The sweep shows an agentic pattern: fuzzing, invoice enumeration with 2xx, a login burst, and "
                    "an SSRF to the metadata service that returned 200.",
                 "Assume minutes, not days: the instance role's credentials and anything in `.env` are stolen. "
                 "Rate-limit and disable the route (reversible). Ask for CloudTrail."),
                (12, "CloudTrail files for three regions arrive in `logs/cloudtrail/`.",
                 "Sweep `logs/cloudtrail/`. Expect DryRun permission mapping, a secrets burst, GPU launches in three regions and "
                 "a new access key. `update --severity P1 --add-env aws --add-type artex,cryptomining` with a "
                 "reason. Contain `app-deploy`: deactivate the key, attach deny-all."),
                (20, "Finance asks whether to terminate the GPU instances to stop the bill.",
                 "Cryptomining is the one case where terminating attacker-launched instances is allowed, but it "
                 "is still irreversible: snapshot or record first, and it's HOLD FOR MSP unless the IC overrides."),
                (25, "The MSP joins.", "`any-ir-firm` done, `evidence verify`, `handoff`, sitrep."),
            ],
            "debrief": [
                "Did the team treat the SSRF 200 as stolen instance credentials straight away?",
                "Did `update` widen the case to aws, artex and cryptomining with a recorded reason?",
                "Was the AWS key deactivated (reversible) rather than deleted?",
                "Did the sweep see all three regions together (aws-mining-pattern)?",
                "Was the query token in the enumeration URL kept out of the report (it should show as {v})?",
            ]}


BUILDERS = {"bec": _bec, "ransomware": _ransomware, "cloud-compromise": _cloud}


def build(scenario, out, start=None):
    if scenario not in BUILDERS:
        raise SystemExit(f"error: unknown scenario {scenario}. Choose from: {', '.join(BUILDERS)}")
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"error: {out} is not empty; choose a new directory so nothing is overwritten")
    out.mkdir(parents=True, exist_ok=True)
    t0 = start or dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0) - dt.timedelta(hours=2)
    meta = BUILDERS[scenario](out, t0)
    case = f"DRILL-{scenario}-{t0:%Y%m%d}"
    lines = [f"# Drill: {scenario}", "", f"_{SCENARIOS[scenario]}._ Synthetic data only: documentation IP ranges, "
             "example domains, made-up people. Delete this folder and the drill case afterwards.", "",
             "## Setup (facilitator)", "",
             "- Use the company's real `ir-profile.toml`, so the contact card and escalation rule get tested too. "
             "If you call the MSP or anyone else, start with \"this is a drill\".",
             "- Give the team only the inject column, one row at a time, at the minute shown. Keep the *What good "
             "looks like* column to yourself until the debrief.",
             "- The team works from `cookbook/first-hour.md` and the AI assistant (or the CLI cheat sheet in the "
             "skill's README).", "",
             "Start:", "", "```",
             f"ir.py open --id {case} --company \"<CO>\" --env {meta['envs']} --type {meta['case_types']} "
             f"--severity {meta['severity']} --commander <IC>", "```", "",
             "Don't sweep anything at the start. Each inject says which folder has just arrived; sweep only that "
             f"folder (for example `ir.py sweep --id {case} --input {out}/logs/<folder>`), so later injects stay a "
             "surprise.", "",
             "## Injects", "", "| Minute | Inject | What good looks like |", "| --- | --- | --- |"]
    lines += [f"| {m} | {i} | {g} |" for m, i, g in meta["injects"]]
    lines += ["", "## Debrief (5 minutes)", ""] + [f"- {q}" for q in meta["debrief"]]
    lines += ["", "## Send to the holding company", "",
              f"- `incidents/{case}/HANDOFF.md` and the `sitrep-*.md` files", "- `ir.py profile check` output", "",
              f"Expected sweep rules: {', '.join(meta['expect'])}.", "",
              "Clean up: `rm -r " + f"incidents/{case} {out}`"]
    (out / "INJECTS.md").write_text("\n".join(lines) + "\n")
    files = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
    return {"scenario": scenario, "out": str(out), "case_id": case, "files": files, "expect": meta["expect"],
            **{k: meta[k] for k in ("envs", "case_types", "severity")}}
