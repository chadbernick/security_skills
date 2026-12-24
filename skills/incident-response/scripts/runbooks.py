"""incident-response runbook catalog: every step `ir.py plan` can emit, as data.

Each step names the environment it applies to, the response phase, the incident types it covers, and its effect:

  read-only     observes only. Safe to run any time.
  additive      creates a copy or a new resource (snapshot, log export, isolation group) without changing anything
                that already exists. Costs money; doesn't destroy evidence.
  reversible    changes the environment, but the prior state can be restored exactly (disable, deactivate,
                detach, isolate). Needs the incident commander's go-ahead.
  irreversible  can't be undone (delete, rotate, reset, terminate, revoke at issuer). Needs a named approver and
                the `needs` evidence steps done first.
  external      sends something outside the response team (regulator, law enforcement, vendor, customers).
                Needs legal sign-off.

Commands use <PLACEHOLDER> for values the responder fills in. The skill never runs any of these: they are for the
company's own responders, against their own systems.

Sources (paraphrased, not copied): NIST SP 800-61r3; NIST SP 800-83r1; NIST IR 8374 and the CSF ransomware
profile; CISA Federal IR and Vulnerability Response Playbooks; aws-samples/aws-incident-response-playbooks;
Microsoft Learn compromised and malicious application playbook; FBI FLASH-20261113-001 (ARTEX); Microsoft Threat
Intelligence ARTEX guidance. See ../SOURCES.md.
"""

ENVS = {
    "any": "Cross-environment command, legal and coordination steps",
    "aws": "Amazon Web Services (IAM, EC2, S3, EKS control plane, Secrets Manager, KMS)",
    "azure": "Microsoft Entra ID, Microsoft 365 / Exchange Online, and Azure resources",
    "gcp": "Google Cloud (IAM and service accounts, Compute Engine, GKE control plane, Cloud Storage, Secret "
           "Manager) and the Google Workspace / Cloud Identity tenant behind it",
    "kubernetes": "Kubernetes workloads (EKS, AKS, GKE or self-managed)",
    "linux": "Linux servers and VMs",
    "windows": "Windows servers, IIS, and Active Directory",
    "github": "Source control, CI/CD and secrets in code (GitHub; the same ideas apply to GitLab/Azure DevOps)",
    "web": "The web application layer (any hosting): WAF, app config, uploads, sessions",
    "okta": "Okta (Workforce Identity Cloud) as the identity provider: System Log, admins, sessions, API tokens, "
            "identity providers, routing rules and policies",
    "macos": "macOS laptops and workstations: info-stealers, persistence, EDR/MDM isolation",
    "network": "Network and security appliances: Cisco IOS / IOS XE / NX-OS / ASA / FTD, Palo Alto PAN-OS and "
               "Panorama, Juniper Junos, Fortinet FortiOS (firewalls, VPN concentrators, routers, switches)",
}

TYPES = {
    "artex": "Agentic offensive framework intrusion (ARTEX and forks: ScopeWeaver, CORVID, ARTEX Pro)",
    "ransomware": "Encryption or destruction for extortion, including cloud-native (KMS, S3 deletes)",
    "malware": "Implant, RAT or other malicious code on a host (NIST SP 800-83r1)",
    "credential-compromise": "Stolen or leaked credentials, keys or tokens in use (including secrets leaked in code)",
    "malicious-app": "Compromised or malicious OAuth / enterprise application, illicit consent",
    "web-compromise": "Web application exploited: web shell, injection, auth bypass, IDOR",
    "data-exfil": "Data accessed or taken without authorization",
    "supply-chain": "Compromise through a vendor, MSP, integration, package or CI/CD dependency",
    "cryptomining": "Unauthorized compute for cryptocurrency mining; cost is the first concern, and it is almost "
                    "always the visible symptom of a credential compromise",
    "edge-device": "A firewall, VPN gateway, router or other network appliance exploited or tampered with "
                   "(often through an edge CVE in KEV); its credentials and the traffic it saw are at risk",
    "ddos": "Denial of service against your services (volumetric L3/4, protocol, or L7 floods), including "
            "ransom/extortion DDoS; availability first, evidence in parallel",
    "bec": "Business email compromise: a mailbox taken over or impersonated to redirect payments, invoices or "
           "payroll, or to phish customers and vendors from a trusted address; recovering money is time-critical",
    "insider": "An authorized employee, contractor or partner misusing legitimate access (data theft, sabotage, "
               "self-granted access); Legal authorizes every phase, the IR team supplies technical evidence only",
}

# An ARTEX intrusion chains these, so its plan includes their steps too.
IMPLIES = {"artex": ["credential-compromise", "web-compromise", "data-exfil"],
           "ransomware": ["malware", "data-exfil"],
           "supply-chain": ["credential-compromise"],
           "malicious-app": ["credential-compromise"],
           "cryptomining": ["credential-compromise"],
           "insider": ["data-exfil"],
           "edge-device": ["credential-compromise"],
           "bec": ["credential-compromise"]}

PHASES = ["triage", "preserve", "scope", "contain", "eradicate", "recover", "notify", "lessons"]
PHASE_TITLES = {"triage": "Triage and declare", "preserve": "Preserve evidence", "scope": "Scope (read-only hunt)",
                "contain": "Contain", "eradicate": "Eradicate", "recover": "Recover and validate",
                "notify": "Notify and report", "lessons": "Post-incident"}
EFFECTS = ["read-only", "additive", "reversible", "irreversible", "external"]

ALL = "*"


STAGES = {"now": "DO NOW", "hold": "HOLD FOR MSP"}
# Irreversible steps that still belong in initial response: waiting would let the attacker keep a master key.
URGENT_IRREVERSIBLE = {"aws-root-lockdown", "okta-revoke-api-token", "gh-revoke-at-issuer"}


def default_stage(id, phase, effect):
    """Initial response (`now`): triage, preservation, read-only scoping and reversible containment. Everything
    else (irreversible changes, eradication, rebuild, recovery, regulatory notice) waits for the MSP / IR firm
    unless active damage forces the IC's hand."""
    if effect == "irreversible":
        return "now" if id in URGENT_IRREVERSIBLE else "hold"
    if phase in ("triage", "preserve", "scope", "contain"):
        return "now"
    return "hold"


def S(id, env, phase, types, effect, action, cmd="", note="", needs=(), stage=None, run_in=None):
    assert phase in PHASES and effect in EFFECTS and (env in ENVS), id
    return {"id": id, "env": env, "phase": phase, "types": types, "effect": effect, "action": action,
            "command": cmd, "note": note, "needs": list(needs), "stage": stage or default_stage(id, phase, effect),
            "run_in": run_in or guess_run_in(cmd, env)}


_PS_VERB = r"^(Connect|Get|Set|New|Remove|Disable|Enable|Revoke|Search|Update|Invoke|Add|Start|Stop|Export|Import|Reset|Clear|Test)-"
_KQL_TABLES = ("SigninLogs", "AADServicePrincipalSignInLogs", "AADNonInteractiveUserSignInLogs", "AuditLogs",
               "AzureDiagnostics", "AzureActivity", "OfficeActivity", "MicrosoftGraphActivityLogs", "CloudAppEvents",
               "DeviceProcessEvents", "DeviceNetworkEvents", "EmailEvents", "IdentityLogonEvents")


HOST_SHELL = {"linux": "A root shell on the affected host (console, EDR live response or an existing session), "
                       "saving output to external media or the evidence share, never the host's own disk",
              "macos": "Terminal on the affected Mac (or EDR live response), saving output to external media"}


def guess_run_in(cmd, env=None):
    """Where to paste a command block. Generalist responders paste KQL into PowerShell and Logging filters into
    bash otherwise. Explicit run_in= on a step wins."""
    import re
    first = next((ln.strip() for ln in cmd.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
    if not first:
        return ""
    if re.match(r"(?i)^(SELECT|WITH)\b", first):
        return "AWS Athena query editor (SQL, against your CloudTrail table)"
    if first.startswith(_KQL_TABLES) or re.search(r"^\w+\s*\|\s*where\b", first):
        return "Microsoft Sentinel / Log Analytics, Logs blade (KQL), not PowerShell"
    if first.startswith(("logName", "protoPayload", "resource.type", "severity")):
        return "Google Cloud console, Logs Explorer query box (Logging query language), not a shell"
    if first.startswith(("GET https://", "POST https://")):
        return "An API client with an admin OAuth token, or the equivalent Admin console page"
    if (re.match(_PS_VERB, first) or first.startswith("$")) and env == "windows":
        return ("Elevated PowerShell: on the host for host commands, from a clean admin workstation for AD "
                "commands. Never sign in to a suspect host as Domain Admin")
    if re.match(_PS_VERB, first) or first.startswith("$"):
        return "PowerShell, with the module the command needs (Exchange Online, Microsoft Graph, ActiveDirectory)"
    lines = [ln.strip() for ln in cmd.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if any(re.match(r"(?i)^SELECT\b", ln) for ln in lines) and any(ln.startswith("aws ") for ln in lines):
        return "Mixed: the aws lines in a terminal; the SELECT query in the Athena query editor"
    if re.match(r"^[A-Z][\w ]+ (portal|console|center|centre)?\s*>", first) and not re.search(r"[|;&$]", first):
        return "The web console / admin portal (click path)"
    if re.match(r"^(Cisco|PAN-OS|Junos|FortiOS|show |request |get system|> )", first):
        return "The device's own CLI (SSH or console), one vendor per line"
    if first.startswith("cat > ") and "{" in cmd and "gcloud" in cmd:
        return "Terminal (bash/zsh) with gcloud authenticated"
    if first.startswith("python3 SKILL_DIR/"):
        return "Wherever this skill runs (the IC's or scribe's laptop), in the folder that holds incidents/"
    if env in HOST_SHELL and not re.match(r"^(aws|gcloud|az|kubectl|gh|curl|gam|python3) ", first):
        return HOST_SHELL[env]
    return "Terminal (bash/zsh) on a responder workstation, with the CLI authenticated to the right account"


STEPS = [
    # ================================================================ any: command and coordination
    S("any-declare", "any", "triage", ALL, "read-only",
      "Declare the incident, name an incident commander (IC), open this case, start the timeline.",
      "python3 SKILL_DIR/scripts/ir.py open --id <ID> --company <CO> --env <ENVS> --type <TYPES> --severity <P1-P4>",
      "Every later step is logged against this id. The IC approves every non-read-only step."),
    S("any-oob", "any", "triage", ALL, "additive",
      "Move response comms out of band: a phone bridge and a chat/email channel the attacker can't read.",
      "", "Assume the attacker can read corporate email, chat and tickets if identity or M365 is in scope. "
          "ARTEX operators read mailboxes on compromised servers (FBI)."),
    S("any-speed", "any", "triage", ["artex"], "read-only",
      "Set the clock to machine speed: agents reached privileged access in under 3 hours, and one went from a "
      "leaked secret to Key Vault data in about 5 minutes. Contain first-touched credentials before full scoping.",
      "", "Preserve volatile evidence in parallel; don't wait on exports to contain (FBI)."),
    S("any-severity", "any", "triage", ALL, "read-only",
      "Classify severity with the matrix in SKILL.md and record why. Re-classify as scope grows.", "",
      "P1 if any of: privileged/root/domain-admin access, active encryption, regulated data accessed, "
      "attacker activity in the last hour, or an agentic pattern plus any successful access."),
    S("any-counsel", "any", "triage", ALL, "external",
      "Engage legal counsel (breach counsel if retained) so the investigation can run under privilege; "
      "notify the cyber insurer within the policy's notice window.", "",
      "Many policies require insurer-approved IR firms. Mark privileged communications as such."),
    S("any-ir-firm", "any", "triage", ALL, "external",
      "Call the MSP / IR retainer hotline now (or the insurer's panel firm if the policy requires one) and get a "
      "named lead and the date a team will work the case. If that's days or weeks out, ask the holding company and the "
      "insurer for another firm. Mark this step done when they've engaged: steps tagged HOLD FOR MSP wait for it.",
      "python3 SKILL_DIR/scripts/ir.py first-hour --id <ID>   # prints the hotline, contract id and OOB bridge",
      "Ask the insurer first if the policy requires panel firms; using an unapproved firm can void coverage."),
    S("any-timeline", "any", "scope", ALL, "read-only",
      "Log every observation, decision and action with UTC time and who.",
      "python3 SKILL_DIR/scripts/ir.py log --id <ID> --phase <PHASE> --kind event|decision|action --text '<TEXT>'"),
    S("any-sweep", "any", "scope", ALL, "read-only",
      "Sweep exported logs for machine-speed and compromise patterns and published IOCs: web/IIS access logs, "
      "CloudTrail (the S3 export folder as-is), Entra sign-in and audit (Graph or Log Analytics JSON), Google Cloud "
      "Audit Logs, Okta System Log, Suricata eve, and proxy/DNS/EDR text. .gz files are read directly, and files "
      "of the same format are analysed together.",
      "python3 SKILL_DIR/scripts/ir.py sweep --id <ID> --input <LOG_DIR_OR_FILE> [--input ...]",
      "No finding is not a clearance."),
    S("any-evidence", "any", "preserve", ALL, "read-only",
      "Register every evidence file as it arrives: hashes it in place (SHA-256), records source and collector, "
      "and starts its chain of custody. Re-verify before any handover.",
      "python3 SKILL_DIR/scripts/ir.py evidence add --id <ID> --path <FILE_OR_DIR> --source '<WHERE_FROM>' --by <NAME>\n"
      "python3 SKILL_DIR/scripts/ir.py evidence verify --id <ID>",
      "Store the files themselves in the locked evidence bucket or offline media; the manifest proves they "
      "weren't altered."),
    S("any-handoff", "any", "preserve", ALL, "external",
      "Build the warm-handoff package as soon as the MSP, IR firm, a vendor (TAC/JTAC/CSP) or a cloud "
      "provider's team engages (an hour in or weeks later), and rebuild it at every shift change, and daily while you wait: summary, contacts, "
      "decisions, actions already taken and what they changed, pending approvals, leads, evidence manifest, and "
      "what's still missing. Share it over the agreed channel and record each evidence handover.",
      "python3 SKILL_DIR/scripts/ir.py handoff --id <ID>\n"
      "python3 SKILL_DIR/scripts/ir.py evidence transfer --id <ID> --item all --to '<FIRM>' --by <NAME> "
      "--method '<HOW: e.g. presigned URL from evidence bucket>'",
      "Counsel decides what goes to whom, especially for insider cases and regulators."),
    S("any-iocs", "any", "contain", ["artex"], "reversible",
      "Load the published ARTEX IOCs into your block/alert tooling after vetting them against current telemetry.",
      "python3 SKILL_DIR/scripts/ir.py iocs --format csv > artex-iocs.csv",
      "IPs are historical and may be reassigned to benign services (FBI). Alert first; block after vetting."),
    S("any-rotate-blast", "any", "eradicate", ["credential-compromise", "artex", "malicious-app", "supply-chain"],
      "irreversible",
      "Rotate every credential reachable from what was compromised, in dependency order: identity provider and "
      "admin first, then cloud keys and app secrets, then service accounts, then signing keys and sessions.",
      "", "Per-type checklist: cookbook/credential-rotation.md.",
      needs=["any-sweep"]),
    S("any-lea", "any", "notify", ALL, "external",
      "Report to law enforcement: FBI via the local field office or IC3 (www.ic3.gov); CISA via "
      "cisa.gov/report. For ARTEX, include the information the FBI FLASH requests (the report lists it).", "",
      "Counsel authorizes before contact."),
    S("any-regulators", "any", "notify", ["data-exfil", "ransomware", "artex"], "external",
      "Decide notification duties with counsel and record each decision and deadline in the case.", "",
      "Common clocks, all [VERIFY] with counsel for the company's facts: SEC Form 8-K Item 1.05 within four "
      "business days of a materiality determination; GDPR 72 hours to the supervisory authority; NYDFS 500.17 "
      "72 hours; HIPAA without unreasonable delay and no later than 60 days; US state breach laws vary; CIRCIA "
      "for covered critical-infrastructure entities once its rule is in force."),
    S("any-customers", "any", "notify", ["data-exfil", "supply-chain", "artex"], "external",
      "If downstream customers or tenants could be affected (MSP, SaaS, supplier portal), tell them what to "
      "check, with IOCs and time window.", "",
      "ConnectWise/Storm-0940: one supplier compromise drove sign-ins against 2,250+ downstream tenants."),
    S("any-ransom-decision", "any", "contain", ["ransomware"], "external",
      "Do not contact or pay the actor without counsel, the insurer and a sanctions (OFAC) check. Check "
      "nomoreransom.org for a public decryptor first.", ""),
    S("any-lessons", "any", "lessons", ALL, "read-only",
      "Hold the post-incident review within two weeks: root cause, detection gaps, time-to-detect and "
      "time-to-contain, what to automate.", "python3 SKILL_DIR/scripts/ir.py report --id <ID>"),
    S("any-closeout", "any", "lessons", ALL, "read-only",
      "Close out every engagement with four things: root cause (initial access vector), actions taken, remaining "
      "actions, and preventive recommendations. Record the first and last as decisions; the report fills in the "
      "middle two from the plan.",
      "python3 SKILL_DIR/scripts/ir.py log --id <ID> --kind decision --phase lessons --text 'Root cause: <...>'\n"
      "python3 SKILL_DIR/scripts/ir.py log --id <ID> --kind decision --phase lessons --text 'Recommendation: <...>'"),
    S("any-iac-readiness", "any", "lessons", ALL, "read-only",
      "Pre-stage what this incident needed, as code, through normal change control: evidence bucket with "
      "Object Lock, MFA-gated investigator and containment roles, a deny-all policy, isolation security groups / "
      "quarantine firewall rules, tamper alerts, and variable-driven containment (default empty) so the next "
      "containment is a reviewed PR. On AWS Security Incident Response, also deploy its containment roles by "
      "StackSet.",
      "python3 SKILL_DIR/scripts/ir.py iac   # lists templates; --target aws-terraform --out <DIR> to copy"),
    S("any-feedback", "any", "lessons", ALL, "read-only",
      "Turn findings into prevention: scan every affected repo for the same bug class and for secrets, add a "
      "detection for the technique that worked, and re-run the attack in a test environment to confirm the "
      "detection fires. See cookbook/post-incident.md.", ""),

    # ================================================================ aws
    S("aws-whoami", "aws", "triage", ALL, "read-only",
      "Confirm which account and principal your CLI is using before any command.",
      "aws sts get-caller-identity"),
    S("aws-cirt", "aws", "triage", ["artex", "ransomware", "credential-compromise", "data-exfil"], "external",
      "Get AWS help: if subscribed to AWS Security Incident Response, open a case there (console, or see "
      "`aws security-ir create-case help` for required fields); otherwise open an AWS Support case, category "
      "Security, to reach the AWS Customer Incident Response Team (CIRT). Available on every support plan.", ""),
    S("aws-guardduty", "aws", "triage", ALL, "read-only",
      "Pull current GuardDuty and Security Hub findings for the affected accounts.",
      "aws guardduty list-detectors && aws guardduty list-findings --detector-id <DETECTOR> "
      "--finding-criteria '{\"Criterion\":{\"severity\":{\"Gte\":7}}}'\n"
      "aws securityhub get-findings --filters '{\"SeverityLabel\":[{\"Value\":\"CRITICAL\",\"Comparison\":\"EQUALS\"}]}'"),
    S("aws-iam-snapshot", "aws", "preserve", ALL, "read-only",
      "Snapshot IAM as it is now (users, roles, policies, keys) before anyone changes it.",
      "aws iam get-account-authorization-details > iam-$(date -u +%Y%m%dT%H%M%SZ).json\n"
      "aws iam generate-credential-report && aws iam get-credential-report --query Content --output text | base64 -d "
      "> credential-report.csv"),
    S("aws-trail-export", "aws", "preserve", ALL, "additive",
      "Make sure CloudTrail is on in every region and copy the trail bucket to a separate, locked-down account "
      "(Object Lock if available). Lookup-events only keeps 90 days of management events.",
      "aws cloudtrail describe-trails && aws cloudtrail get-trail-status --name <TRAIL>\n"
      "aws s3 sync s3://<TRAIL_BUCKET>/AWSLogs/<ACCOUNT>/ s3://<IR_EVIDENCE_BUCKET>/<ID>/cloudtrail/"),
    S("aws-snapshot", "aws", "preserve", ["artex", "malware", "web-compromise", "ransomware"], "additive",
      "Snapshot every EBS volume on affected instances and tag it with the case id. Capture memory first if you "
      "can (SSM Run Command with AVML or LiME to the evidence bucket).",
      "aws ec2 create-snapshot --volume-id <VOL> --description 'IR <ID>' "
      "--tag-specifications 'ResourceType=snapshot,Tags=[{Key=ir-case,Value=<ID>}]'"),
    S("aws-termination-protect", "aws", "preserve", ["artex", "malware", "web-compromise", "ransomware"],
      "reversible", "Turn on termination protection so autoscaling or a teammate doesn't destroy the evidence.",
      "aws ec2 modify-instance-attribute --instance-id <INSTANCE> --disable-api-termination"),
    S("aws-key-activity", "aws", "scope", ["credential-compromise", "artex", "supply-chain"], "read-only",
      "For each suspect access key: when it was last used, and every call it made.",
      "aws iam get-access-key-last-used --access-key-id <AKID>\n"
      "aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<AKID> "
      "--start-time <ISO> --max-results 50"),
    S("aws-athena-hunt", "aws", "scope", ["artex", "credential-compromise"], "read-only",
      "Hunt the ARTEX cloud pattern in CloudTrail with Athena: DryRun permission mapping, AccessDenied bursts, "
      "then persistence and foothold calls by the same principal. Or export JSON and run `ir.py sweep`.",
      "SELECT useridentity.arn, eventname, errorcode, count(*) n, min(eventtime) first, max(eventtime) last\n"
      "FROM cloudtrail_logs WHERE eventtime > '<ISO>'\n"
      "  AND (errorcode LIKE '%DryRun%' OR errorcode IN ('AccessDenied','Client.UnauthorizedOperation')\n"
      "       OR eventname IN ('CreateAccessKey','CreateLoginProfile','AttachUserPolicy','PutUserPolicy',\n"
      "         'AttachRolePolicy','RunInstances','AllocateAddress','ImportKeyPair','CreateKeyPair','CreateVolume',\n"
      "         'GetSecretValue','StopLogging','DeleteTrail','PutBucketPolicy','ScheduleKeyDeletion'))\n"
      "GROUP BY 1,2,3 ORDER BY first;"),
    S("aws-new-resources", "aws", "scope", ["artex", "credential-compromise"], "read-only",
      "List what an attacker typically creates: instances with roles, Elastic IPs, key pairs, large new volumes, "
      "new users and keys.",
      "aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,LaunchTime,IamInstanceProfile.Arn,KeyName]'\n"
      "aws ec2 describe-addresses && aws ec2 describe-key-pairs\n"
      "aws ec2 describe-volumes --query 'Volumes[?Size>=`100`].[VolumeId,CreateTime,Size,State]'"),
    S("aws-secrets-scope", "aws", "scope", ["artex", "credential-compromise", "data-exfil"], "read-only",
      "List which secrets and parameters were read during the window; every one is presumed exposed.",
      "aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=GetSecretValue "
      "--start-time <ISO>"),
    S("aws-s3-scope", "aws", "scope", ["data-exfil", "ransomware", "artex"], "read-only",
      "Check bucket exposure and data events: public policies, replication, presigned-URL use, bulk GetObject. "
      "S3 data events must have been on to see object reads; if not, use S3 server access logs.",
      "aws s3api get-bucket-policy --bucket <BUCKET>; aws s3api get-public-access-block --bucket <BUCKET>\n"
      "aws s3api get-bucket-replication --bucket <BUCKET>; aws s3api get-bucket-versioning --bucket <BUCKET>"),
    S("aws-access-analyzer", "aws", "scope", ["data-exfil", "artex", "supply-chain"], "read-only",
      "Find resources shared outside the account or organization (cross-account trust is an ARTEX initial-access "
      "path).", "aws accessanalyzer list-analyzers && aws accessanalyzer list-findings --analyzer-arn <ARN>"),
    S("aws-deactivate-key", "aws", "contain", ["credential-compromise", "artex", "supply-chain"], "reversible",
      "Deactivate (don't delete) each compromised access key.",
      "aws iam update-access-key --user-name <USER> --access-key-id <AKID> --status Inactive",
      "Deleting loses the key id link in later analysis; deactivate now, delete in eradication.",
      needs=["aws-iam-snapshot"]),
    S("aws-deny-user", "aws", "contain", ["credential-compromise", "artex"], "reversible",
      "Block everything the compromised user can do, including console sessions, while keeping the user for "
      "evidence.", "aws iam attach-user-policy --user-name <USER> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll"),
    S("aws-revoke-sessions", "aws", "contain", ["credential-compromise", "artex", "malware", "web-compromise"],
      "reversible",
      "Revoke a role's active sessions (stolen STS / instance credentials): deny tokens issued before now. "
      "Same as the console's 'Revoke active sessions'.",
      "aws iam put-role-policy --role-name <ROLE> --policy-name AWSRevokeOlderSessions --policy-document "
      "'{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\","
      "\"Condition\":{\"DateLessThan\":{\"aws:TokenIssueTime\":\"<NOW_ISO>\"}}}]}'",
      "Legitimate workloads on that role re-fetch credentials and keep working. This writes an inline policy, "
      "which the IR-Containment role from iac/ deliberately can't do: run it as an IAM admin through break-glass, "
      "or attach IR-DenyAll / AWSDenyAll to the role instead (blocks old and new sessions, and its workloads)."),
    S("aws-isolate-ec2", "aws", "contain", ["artex", "malware", "web-compromise", "ransomware"], "reversible",
      "Isolate the instance: swap its security groups for one with no rules. Existing tracked connections can "
      "survive an SG change, so also add a subnet NACL deny if the subnet holds nothing else important.",
      "# If the iac/ readiness module is deployed, use its pre-built isolation SG (output isolation_security_groups)\n"
      "# and skip straight to the last command.\n"
      "aws ec2 create-security-group --group-name ir-isolate-<ID> --description 'IR isolation' --vpc-id <VPC>\n"
      "aws ec2 revoke-security-group-egress --group-id <SG> --ip-permissions "
      "'[{\"IpProtocol\":\"-1\",\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}]'\n"
      "aws ec2 modify-instance-attribute --instance-id <INSTANCE> --groups <SG>",
      "Record the original SG ids so the change can be reversed.", needs=["aws-snapshot"]),
    S("aws-detach-profile", "aws", "contain", ["artex", "malware", "web-compromise"], "reversible",
      "Detach the instance profile so a shell on the box can't keep minting role credentials; require IMDSv2.",
      "aws ec2 describe-iam-instance-profile-associations --filters Name=instance-id,Values=<INSTANCE>\n"
      "aws ec2 disassociate-iam-instance-profile --association-id <ASSOC>\n"
      "aws ec2 modify-instance-metadata-options --instance-id <INSTANCE> --http-tokens required"),
    S("aws-s3-block", "aws", "contain", ["data-exfil", "ransomware", "artex"], "reversible",
      "Save the current bucket policy, then block public access on the exposed bucket.",
      "aws s3api get-bucket-policy --bucket <BUCKET> > <BUCKET>-policy.json\n"
      "aws s3api put-public-access-block --bucket <BUCKET> --public-access-block-configuration "
      "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"),
    S("aws-kms-protect", "aws", "contain", ["ransomware"], "reversible",
      "Cancel any key deletion the attacker scheduled and check for attacker-owned keys encrypting your data.",
      "aws kms list-keys; aws kms describe-key --key-id <KEY>\naws kms cancel-key-deletion --key-id <KEY>"),
    S("aws-scp-quarantine", "aws", "contain", ["artex", "ransomware", "credential-compromise"], "reversible",
      "If a whole member account is compromised, attach a deny-all SCP from the management account (breaks "
      "production in that account: IC decision).",
      "aws organizations attach-policy --policy-id <DENY_SCP> --target-id <ACCOUNT>"),
    S("aws-waf-rate", "aws", "contain", ["artex", "web-compromise"], "reversible",
      "Add a WAF rate-based rule (and Bot Control) in front of the targeted app to slow machine-speed probing. "
      "Start in COUNT, then BLOCK.",
      "aws wafv2 get-web-acl --name <ACL> --scope REGIONAL --id <ACL_ID>   # then add a RateBasedStatement "
      "(e.g. Limit 300 per 5 min, AggregateKeyType IP) via update-web-acl with the returned LockToken"),
    S("aws-remove-persistence", "aws", "eradicate", ["artex", "credential-compromise", "supply-chain"],
      "irreversible",
      "Delete what the attacker created, using the CloudTrail list: access keys, users, login profiles, roles, "
      "policy versions, key pairs, Elastic IPs, instances, Lambda functions.",
      "aws iam delete-access-key --user-name <USER> --access-key-id <AKID>\n"
      "aws ec2 release-address --allocation-id <EIPALLOC>; aws ec2 delete-key-pair --key-name <KEY>",
      needs=["aws-iam-snapshot", "aws-trail-export"]),
    S("aws-rotate-secrets", "aws", "eradicate", ["artex", "credential-compromise", "data-exfil"], "irreversible",
      "Rotate every secret and parameter that was read, and any long-lived key on an affected host.",
      "aws secretsmanager rotate-secret --secret-id <SECRET>",
      "Breaks consumers that cache the old value until they reload; coordinate with app owners."),
    S("aws-rebuild", "aws", "eradicate", ["artex", "malware", "web-compromise", "ransomware"], "irreversible",
      "Replace compromised instances from a known-good AMI and pipeline; don't clean in place. Terminate the "
      "originals only after snapshots are verified.", "aws ec2 terminate-instances --instance-ids <INSTANCE>",
      needs=["aws-snapshot"]),
    S("aws-restore", "aws", "recover", ["ransomware", "data-exfil"], "reversible",
      "Restore from backups the attacker couldn't reach (AWS Backup vault lock, cross-account copies). Verify "
      "restored data before reconnecting.", "aws backup list-recovery-points-by-backup-vault --backup-vault-name <VAULT>"),
    S("aws-lift-containment", "aws", "recover", ALL, "reversible",
      "Remove the containment policies (AWSDenyAll, revoke-sessions, SCP) only after rotation and rebuild.",
      "aws iam detach-user-policy --user-name <USER> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll",
      needs=["any-rotate-blast"]),
    S("aws-monitor", "aws", "recover", ALL, "additive",
      "Watch for return for at least 30 days: GuardDuty (with Runtime and S3 protection), EventBridge rules on "
      "the persistence and evasion API calls above, CloudTrail data events on sensitive buckets."),


    # ---- AWS additions from aws-samples ai-playbooks (root takeover, STS, API, cryptomining, ransomware)
    S("aws-ir-role", "aws", "triage", ALL, "read-only",
      "Work from a dedicated IR role, not an admin role: broad read-only, plus only the containment actions the "
      "org authorizes. When a command returns AccessDenied, don't retry or find another path: record it as a gap "
      "(`ir.py log`), and have a responder with the right role run it or escalate through break-glass.",
      "aws sts get-caller-identity --profile <IR_PROFILE>",
      "Always pass --region (incidents are multi-region) and --output json. If one source is blocked, use an "
      "equivalent: LookupEvents denied -> read the trail's S3 files; GuardDuty denied -> CloudTrail, Security Hub, "
      "Config; S3 access logs missing -> CloudTrail S3 data events."),
    S("aws-root-check", "aws", "triage", ["credential-compromise", "artex", "ransomware"], "read-only",
      "Root compromise is always P1: root bypasses IAM policies, SCPs and permission boundaries. Check for root "
      "activity, root access keys (there should be none), and account-level tampering.",
      "aws iam get-account-summary --query 'SummaryMap.[AccountAccessKeysPresent,AccountMFAEnabled]'\n"
      "SELECT eventTime, eventName, sourceIPAddress, userAgent, errorCode FROM cloudtrail_logs\n"
      "WHERE userIdentity.type = 'Root' AND eventTime > '<ISO>' ORDER BY eventTime;\n"
      "aws organizations describe-account --account-id <ACCOUNT>   # from the management account",
      "Watch for LeaveOrganization, CloseAccount, UpdateContactInformation, DeactivateMFADevice, CreateAccessKey "
      "as root."),
    S("aws-root-lockdown", "aws", "contain", ["credential-compromise", "artex", "ransomware"], "irreversible",
      "If you still have root: change the root password, delete every root access key, and replace the root MFA "
      "device, in that order and fast. If you've lost root (password or email changed): open an AWS Support case "
      "immediately (account and billing, plus security) and, from the management account, SCP the account.",
      "aws iam list-access-keys          # run as root\naws iam delete-access-key --access-key-id <AKID>",
      "If the account left the Organization or was closed, only AWS Support can help (closed accounts have a "
      "90-day recovery window)."),
    S("aws-sts-trace", "aws", "scope", ["credential-compromise", "artex", "supply-chain"], "read-only",
      "Trace temporary credentials back to their origin. ASIA* keys are STS, AKIA* long-lived. Follow AssumeRole "
      "chains backwards, find cross-account AssumeRole from accounts you don't own, then list everything the "
      "abused session did.",
      "SELECT eventTime, userIdentity.arn, userIdentity.accountId, requestParameters.roleArn,\n"
      "       requestParameters.roleSessionName, sourceIPAddress FROM cloudtrail_logs\n"
      "WHERE eventName IN ('AssumeRole','AssumeRoleWithSAML','AssumeRoleWithWebIdentity','GetFederationToken',\n"
      "  'GetSessionToken') AND eventTime > '<ISO>' ORDER BY eventTime;\n"
      "SELECT eventTime, eventName, eventSource, awsRegion, sourceIPAddress, errorCode FROM cloudtrail_logs\n"
      "WHERE userIdentity.arn LIKE '%<ROLE>/<SESSION>%' ORDER BY eventTime;"),
    S("aws-imds-check", "aws", "scope", ["credential-compromise", "artex", "web-compromise"], "read-only",
      "Check whether instance credentials could be stolen by SSRF: HttpTokens=optional means IMDSv1, which SSRF "
      "can read. GuardDuty InstanceCredentialExfiltration.OutsideAWS means it happened.",
      "aws ec2 describe-instances --region <REGION> --query \"Reservations[].Instances[].[InstanceId,"
      "MetadataOptions.HttpTokens]\" --output table"),
    S("aws-trust-restrict", "aws", "contain", ["credential-compromise", "artex", "supply-chain"], "reversible",
      "If a role's trust policy lets an attacker (or an unknown external account) assume it, save the trust "
      "policy and replace it with one trusting only known principals.",
      "aws iam get-role --role-name <ROLE> --query Role.AssumeRolePolicyDocument > <ROLE>-trust.json\n"
      "aws iam update-assume-role-policy --role-name <ROLE> --policy-document file://restricted-trust.json",
      "Rewriting a trust policy is IAM-admin work: the IR-Containment role from iac/ can't do it. Run it through "
      "break-glass, or attach IR-DenyAll to the role as the faster reversible stop.", needs=["aws-iam-snapshot"]),
    S("aws-asg-detach", "aws", "preserve", ["artex", "malware", "web-compromise"], "reversible",
      "If the compromised instance is in an Auto Scaling group, detach it before isolating, or the ASG may mark "
      "it unhealthy and terminate the evidence.",
      "aws autoscaling describe-auto-scaling-instances --instance-ids <INSTANCE>\n"
      "aws autoscaling detach-instances --instance-ids <INSTANCE> --auto-scaling-group-name <ASG> "
      "--no-should-decrement-desired-capacity"),
    S("aws-ssm-lateral", "aws", "scope", ["artex", "malware", "credential-compromise"], "read-only",
      "Check for lateral movement through Systems Manager: commands and sessions sent to other instances.",
      "aws ssm list-commands --region <REGION> --query 'Commands[].[CommandId,DocumentName,RequestedDateTime,"
      "InstanceIds]'\naws ssm describe-sessions --state History --region <REGION>"),
    S("aws-api-scope", "aws", "scope", ["web-compromise", "artex", "data-exfil"], "read-only",
      "For an exploited API: read WAF sampled requests and API Gateway access logs by source and route, classify "
      "against the OWASP API Top 10 (BOLA = sequential ids from one user; broken auth = 401 bursts then success; "
      "BFLA = non-admins on admin routes; SSRF = metadata URLs), and check for WAF, API Gateway and Lambda "
      "changes during the attack.",
      "aws logs start-query --log-group-name <API_ACCESS_LOG_GROUP> --start-time <EPOCH> --end-time <EPOCH> "
      "--query-string 'fields ip, httpMethod, resourcePath, status | stats count(*) by ip, resourcePath, status "
      "| sort count(*) desc | limit 30'\n"
      "aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=wafv2.amazonaws.com "
      "--start-time <ISO>"),
    S("aws-waf-block", "aws", "contain", ["web-compromise", "artex"], "reversible",
      "Block the attacking sources with a WAF IP set rule, then fix the bug: contain active exploitation first. "
      "Without WAF, throttle the API Gateway stage (affects every caller). Agents rotate IPs, so pair with "
      "aws-waf-rate.",
      "aws wafv2 create-ip-set --name ir-<ID>-block --scope REGIONAL --ip-address-version IPV4 "
      "--addresses <IP>/32\n"
      "aws apigateway update-stage --rest-api-id <API> --stage-name <STAGE> --patch-operations "
      "op=replace,path=/throttling/rateLimit,value=50 op=replace,path=/throttling/burstLimit,value=25"),
    S("aws-api-creds", "aws", "contain", ["web-compromise", "credential-compromise", "artex"], "reversible",
      "Disable compromised API keys, and disable plus globally sign out compromised Cognito users.",
      "aws apigateway update-api-key --api-key <KEY_ID> --patch-operations op=replace,path=/enabled,value=false\n"
      "aws cognito-idp admin-disable-user --user-pool-id <POOL> --username <USER>\n"
      "aws cognito-idp admin-user-global-sign-out --user-pool-id <POOL> --username <USER>"),
    S("aws-ransom-scp", "aws", "contain", ["ransomware"], "reversible",
      "Stop the spread without freezing the whole account: an SCP denying the destructive calls (KMS key deletion "
      "and disabling, backup and recovery point deletion, snapshot deletion, bucket deletion) for everyone but "
      "the IR break-glass role.",
      "aws organizations create-policy --type SERVICE_CONTROL_POLICY --name ir-<ID>-no-destroy --content "
      "'{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"kms:ScheduleKeyDeletion\","
      "\"kms:DisableKey\",\"backup:DeleteRecoveryPoint\",\"backup:DeleteBackupVault\",\"ec2:DeleteSnapshot\","
      "\"rds:DeleteDBSnapshot\",\"rds:DeleteDBClusterSnapshot\",\"s3:DeleteBucket\",\"s3:PutLifecycleConfiguration\"],"
      "\"Resource\":\"*\",\"Condition\":{\"StringNotLike\":{\"aws:PrincipalArn\":\"arn:aws:iam::*:role/<IR_ROLE>\"}}}]}'\n"
      "aws organizations attach-policy --policy-id <POLICY_ID> --target-id <ACCOUNT>"),
    S("aws-snapshot-lock", "aws", "preserve", ["ransomware", "data-exfil"], "additive",
      "Lock existing EBS snapshots against deletion and copy critical RDS snapshots to the forensic account with "
      "a key the attacker doesn't control. Check for snapshots shared to external accounts.",
      "aws ec2 lock-snapshot --snapshot-id <SNAP> --lock-mode governance --lock-duration 30 --region <REGION>\n"
      "aws rds copy-db-snapshot --source-db-snapshot-identifier <ARN> --target-db-snapshot-identifier ir-<ID> "
      "--kms-key-id <FORENSIC_KMS_ARN> --region <REGION>\n"
      "aws rds describe-db-snapshot-attributes --db-snapshot-identifier <SNAP>"),
    S("aws-s3-versions", "aws", "recover", ["ransomware", "data-exfil"], "reversible",
      "Recover S3 data by its versioning state: versions intact -> copy the previous version back; versions "
      "deleted -> replication destination or AWS Backup; versioning off -> Backup, replication, or loss.",
      "aws s3api get-bucket-versioning --bucket <BUCKET>\n"
      "aws s3api list-object-versions --bucket <BUCKET> --prefix <PREFIX>\n"
      "aws s3api copy-object --bucket <BUCKET> --key <KEY> --copy-source '<BUCKET>/<KEY>?versionId=<VERSION>'"),
    S("aws-miners-find", "aws", "scope", ["cryptomining"], "read-only",
      "Find every mining instance in every region (attackers launch everywhere at once, favouring GPU and "
      "compute-optimized types), and the credential that launched them.",
      "for R in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do\n"
      "  aws ec2 describe-instances --region $R --filters Name=instance-state-name,Values=running \\\n"
      "    --query 'Reservations[].Instances[].[InstanceId,InstanceType,LaunchTime,IamInstanceProfile.Arn]' --output text\n"
      "done\n"
      "SELECT eventTime, userIdentity.arn, userIdentity.accessKeyId, awsRegion, requestParameters.instanceType\n"
      "FROM cloudtrail_logs WHERE eventName = 'RunInstances' AND eventTime > '<ISO>' ORDER BY eventTime;",
      "If mining sits alongside data access, lateral movement or new IAM entities, it's a deeper compromise: run "
      "the credential-compromise and EC2 steps and preserve evidence."),
    S("aws-miners-terminate", "aws", "contain", ["cryptomining"], "irreversible",
      "Terminate attacker-launched mining instances now: the one case where cost beats on-box evidence, because "
      "the evidence is in CloudTrail. Confirm each batch of ids by launch time and launcher. Never apply this to "
      "a compromised legitimate instance running a miner: isolate that one (aws-isolate-ec2).",
      "aws ec2 terminate-instances --instance-ids <I1> <I2> ... --region <REGION>",
      needs=["aws-miners-find"]),
    S("aws-miners-persistence", "aws", "eradicate", ["cryptomining", "artex", "credential-compromise"],
      "irreversible",
      "Remove what relaunches miners: attacker Auto Scaling groups, launch templates, EventBridge rules, ECS "
      "tasks, Lambda functions, spot fleet requests, in every region.",
      "aws autoscaling describe-auto-scaling-groups --region <REGION>; aws ec2 describe-launch-templates --region <REGION>\n"
      "aws events list-rules --region <REGION>; aws ecs list-tasks --cluster <CLUSTER> --region <REGION>\n"
      "aws ec2 describe-spot-fleet-requests --region <REGION>",
      needs=["aws-trail-export"]),
    S("aws-cost-relief", "aws", "recover", ["cryptomining"], "external",
      "Quantify the unauthorized spend and open an AWS Support case asking for a cost adjustment; AWS may credit "
      "confirmed unauthorized usage. Then set AWS Budgets and Cost Anomaly Detection alerts.",
      "aws ce get-cost-and-usage --time-period Start=<DATE>,End=<DATE> --granularity DAILY --metrics UnblendedCost "
      "--group-by Type=DIMENSION,Key=REGION"),

    # ================================================================ azure / Entra / M365
    S("az-preserve-logs", "azure", "preserve", ALL, "read-only",
      "Export Entra sign-in logs (interactive, non-interactive, service principal, managed identity), Entra "
      "audit logs and the Microsoft 365 Unified Audit Log now. Entra keeps 7 days on Free and 30 on P1/P2.",
      "Connect-MgGraph -TenantId <TENANT_ID> -Scopes AuditLog.Read.All,Directory.Read.All\n"
      "Get-MgAuditLogSignIn -All -Filter \"createdDateTime ge <ISO>\" | ConvertTo-Json -Depth 8 > signins.json\n"
      "Get-MgAuditLogDirectoryAudit -All -Filter \"activityDateTime ge <ISO>\" | ConvertTo-Json -Depth 8 > audit.json\n"
      "Search-UnifiedAuditLog -StartDate <DATE> -EndDate <DATE> -ResultSize 5000 -SessionCommand ReturnLargeSet",
      "Don't delay containment waiting for exports (FBI)."),
    S("az-snapshot-config", "azure", "preserve", ["malicious-app", "artex", "credential-compromise", "supply-chain"],
      "read-only", "Snapshot app registrations, service principals, their credentials, consent grants, role "
      "assignments and Conditional Access before changing anything.",
      "Get-MgApplication -All | Select Id,AppId,DisplayName,PasswordCredentials,KeyCredentials | ConvertTo-Json -Depth 5 > apps.json\n"
      "Get-MgOauth2PermissionGrant -All | ConvertTo-Json > grants.json\n"
      "Get-MgRoleManagementDirectoryRoleAssignment -All | ConvertTo-Json > roles.json\n"
      "Get-MgIdentityConditionalAccessPolicy -All | ConvertTo-Json -Depth 10 > ca.json"),
    S("az-spray-hunt", "azure", "scope", ["artex", "credential-compromise", "supply-chain"], "read-only",
      "Hunt sprays and successes after spraying (Sentinel / Log Analytics). Or run `ir.py sweep` on signins.json.",
      "SigninLogs | where TimeGenerated > ago(14d) | where ResultType in ('50126','50053','50057')\n"
      "| summarize Users=dcount(UserPrincipalName), Fails=count() by IPAddress, bin(TimeGenerated, 10m)\n"
      "| where Users > 10 | join kind=inner (SigninLogs | where ResultType == '0'\n"
      "  | project IPAddress, Success=UserPrincipalName, SuccessTime=TimeGenerated) on IPAddress"),
    S("az-sp-hunt", "azure", "scope", ["artex", "malicious-app", "supply-chain"], "read-only",
      "Review successful and failed service principal sign-ins separately, from unfamiliar ASNs or outside the "
      "vendor's infrastructure. Don't limit the review to published IPs (FBI).",
      "AADServicePrincipalSignInLogs | where TimeGenerated > ago(30d)\n"
      "| summarize Fails=countif(ResultType != '0'), OK=countif(ResultType == '0'), IPs=make_set(IPAddress, 50)\n"
      "  by ServicePrincipalName, AppId | order by Fails desc"),
    S("az-audit-hunt", "azure", "scope", ["artex", "malicious-app", "credential-compromise", "supply-chain"],
      "read-only",
      "Find credential additions to apps, new owners, consents, app-role and directory-role grants, CA and "
      "federation changes. Search by appId, not display name.",
      "AuditLogs | where TimeGenerated > ago(30d) | where OperationName in ('Add service principal credentials',\n"
      "  'Update application – Certificates and secrets management','Add owner to application',\n"
      "  'Consent to application','Add app role assignment to service principal','Add member to role',\n"
      "  'Update conditional access policy','Set domain authentication','Set federation settings on domain')\n"
      "| project TimeGenerated, OperationName, InitiatedBy, TargetResources"),
    S("az-app-review", "azure", "scope", ["malicious-app", "supply-chain"], "read-only",
      "For the flagged app: single- or multi-tenant, publisher verified, permissions granted (delegated vs "
      "application, tenant-wide admin consent), who consented and when, and what it accessed (Graph activity "
      "logs, UAL MailItemsAccessed).",
      "Get-MgServicePrincipal -Filter \"appId eq '<APPID>'\" | Format-List *\n"
      "Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId <SPID>\n"
      "Get-MgServicePrincipalOauth2PermissionGrant -ServicePrincipalId <SPID>"),
    S("az-mail-hunt", "azure", "scope", ["credential-compromise", "data-exfil", "artex"], "read-only",
      "Check compromised mailboxes for forwarding and hiding rules and mailbox access.",
      "Get-InboxRule -Mailbox <UPN> | Select Name,Enabled,ForwardTo,RedirectTo,DeleteMessage,MoveToFolder\n"
      "Get-Mailbox <UPN> | Select ForwardingSmtpAddress,DeliverToMailboxAndForward"),
    S("az-resource-hunt", "azure", "scope", ["artex", "web-compromise", "data-exfil"], "read-only",
      "Check Azure resource activity: ARM deployment-validation dry-runs across many types, sub-second test blob "
      "write/delete, Kudu/SCM use, Key Vault SecretGet bursts (FBI-listed ARTEX patterns).",
      "az monitor activity-log list --start-time <ISO> --query \"[?contains(operationName.value,'validate')]\"\n"
      "AzureDiagnostics | where ResourceProvider == 'MICROSOFT.KEYVAULT' and OperationName == 'SecretGet'\n"
      "| summarize n=count(), secrets=dcount(id_s) by CallerIPAddress, identity_claim_appid_g, bin(TimeGenerated, 5m)"),
    S("az-revoke-user", "azure", "contain", ["credential-compromise", "artex"], "reversible",
      "Disable the compromised user and revoke refresh tokens and sessions.",
      "Update-MgUser -UserId <UPN> -AccountEnabled:$false\nRevoke-MgUserSignInSession -UserId <UPN>",
      "Access tokens already issued stay valid until expiry (about an hour) unless Continuous Access "
      "Evaluation applies."),
    S("az-disable-sp", "azure", "contain", ["malicious-app", "supply-chain", "artex"], "reversible",
      "Disable the compromised or malicious service principal. Don't delete enterprise apps as the first "
      "response: that destroys configuration and evidence (FBI, Microsoft).",
      "Update-MgServicePrincipal -ServicePrincipalId <SPID> -AccountEnabled:$false",
      needs=["az-snapshot-config"]),
    S("az-ca-block", "azure", "contain", ["artex", "credential-compromise", "supply-chain"], "reversible",
      "Block sign-ins from the attacking infrastructure with a Conditional Access named location; for workload "
      "identities, CA for workload identities blocks unexpected locations and risky SPs (Workload ID licence).",
      "", "Residential proxies rotate addresses; pair with risk-based policies, not IP lists alone."),
    S("az-inbox-disable", "azure", "contain", ["credential-compromise", "data-exfil"], "reversible",
      "Disable (not remove) malicious inbox rules and forwarding.",
      "Disable-InboxRule -Mailbox <UPN> -Identity '<RULE>'\n"
      "Set-Mailbox <UPN> -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false"),
    S("az-scm-lock", "azure", "contain", ["artex", "web-compromise"], "reversible",
      "Disable basic publishing auth on App Service (Kudu/SCM) and restrict SCM to management networks; ARTEX "
      "agents ran commands through Kudu APIs (FBI).",
      "az resource update --resource-group <RG> --name scm --namespace Microsoft.Web "
      "--resource-type basicPublishingCredentialsPolicies --parent sites/<APP> --set properties.allow=false"),
    S("az-kv-network", "azure", "contain", ["artex", "credential-compromise", "data-exfil"], "reversible",
      "Restrict Key Vault and storage network access to known networks while you rotate.",
      "az keyvault update --name <VAULT> --default-action Deny\n"
      "az storage account update --name <STORAGE_ACCOUNT> --default-action Deny"),
    S("az-isolate-device", "azure", "contain", ["malware", "artex", "ransomware"], "reversible",
      "Isolate affected devices with Defender for Endpoint (keeps the EDR channel), or an NSG deny-all on Azure VMs.",
      "Defender portal > Device > Isolate device (Full)", needs=["any-sweep"]),
    S("az-remove-app-creds", "azure", "eradicate", ["malicious-app", "artex", "supply-chain"], "irreversible",
      "Remove attacker-added secrets and certificates from apps (record the keyId first), remove attacker "
      "owners, consents and role assignments.",
      "Remove-MgApplicationPassword -ApplicationId <OBJID> -KeyId <KEYID>\n"
      "Remove-MgServicePrincipalPassword -ServicePrincipalId <SPID> -KeyId <KEYID>\n"
      "Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <GRANTID>",
      needs=["az-snapshot-config"]),
    S("az-reset-user", "azure", "eradicate", ["credential-compromise", "artex"], "irreversible",
      "Reset the password and re-register MFA for compromised users (delete attacker-registered methods).",
      "", needs=["az-preserve-logs"]),
    S("az-rotate-resources", "azure", "eradicate", ["artex", "credential-compromise", "data-exfil"], "irreversible",
      "Rotate Key Vault secrets that were read, storage account keys, SAS tokens and publishing credentials; "
      "turn off Shared Key auth where apps support Entra auth.",
      "az storage account keys renew --account-name <STORAGE_ACCOUNT> --key key1\n"
      "az storage account update --name <STORAGE_ACCOUNT> --allow-shared-key-access false"),
    S("az-delete-malicious-app", "azure", "eradicate", ["malicious-app"], "irreversible",
      "Delete a confirmed-malicious app only after evidence is preserved and counsel agrees.",
      "Remove-MgServicePrincipal -ServicePrincipalId <SPID>", needs=["az-snapshot-config", "az-preserve-logs"]),
    S("az-harden", "azure", "recover", ALL, "reversible",
      "Close the paths used: user consent limited to verified publishers with admin consent workflow, "
      "phishing-resistant MFA for admins, block legacy auth, Entra Password Protection with a custom banned list, "
      "ID Protection risk policies, app management policies for credential lifetimes, PIM for roles."),


    # ================================================================ gcp
    S("gcp-whoami", "gcp", "triage", ALL, "read-only",
      "Confirm which account, project and organization your gcloud is using before any command.",
      "gcloud auth list && gcloud config list\ngcloud organizations list && gcloud projects list --format='value(projectId)'"),
    S("gcp-support", "gcp", "triage", ["artex", "ransomware", "credential-compromise", "data-exfil", "supply-chain"],
      "external",
      "Get Google help: open a Cloud Customer Care support case for suspected unauthorized activity. For a P1/P2, "
      "engage Mandiant Incident Response (two-hour response under a retainer; emergency engagement otherwise).", "",
      "Make sure Essential Contacts has a Security-category address that responders read: Google sends incident "
      "and abuse notices there."),
    S("gcp-abuse-notice", "gcp", "triage", ["credential-compromise", "artex", "malware", "supply-chain", "cryptomining"],
      "read-only",
      "If Google sent an abuse notice (cryptomining, leaked key, outbound attacks) or suspended resources, treat it "
      "as confirmation of compromise, not a billing problem: record what it names, check whether Google already "
      "auto-disabled an exposed service account key (default unless iam.serviceAccountKeyExposureResponse is "
      "WAIT_FOR_ABUSE), and plan to submit the appeal only after remediation.",
      "gcloud iam service-accounts keys list --iam-account=<SA_EMAIL> --format='table(name,disabled,validAfterTime)'",
      "Cryptomining is usually the visible symptom of a leaked credential: rotate everything in the affected "
      "projects, not just the miner's VM (Google)."),
    S("gcp-scc", "gcp", "triage", ALL, "read-only",
      "Pull active Security Command Center findings (Event Threat Detection, Container Threat Detection, etc.), "
      "then pivot on the principal email of each.",
      "gcloud scc findings list organizations/<ORG_ID> --filter='state=\"ACTIVE\" AND (severity=\"CRITICAL\" OR "
      "severity=\"HIGH\")' --format=json > scc-findings.json"),
    S("gcp-preserve-logs", "gcp", "preserve", ALL, "additive",
      "Export Cloud Audit Logs for the window now, and add an org-level sink to an evidence bucket in a separate "
      "project with a retention lock. Admin Activity is kept 400 days (_Required); Data Access, VPC Flow, DNS, "
      "firewall and LB logs only 30 days (_Default) and only if they were on.",
      "gcloud logging read 'logName:\"cloudaudit.googleapis.com\" AND timestamp>=\"<ISO>\"' --organization=<ORG_ID> "
      "--format=json > gcp-audit.json\n"
      "gcloud logging sinks create ir-<ID> storage.googleapis.com/<GCP_EVIDENCE_BUCKET> --organization=<ORG_ID> "
      "--include-children --log-filter='logName:\"cloudaudit.googleapis.com\" OR logName:\"vpc_flows\"'",
      "A sink only captures logs from now on; the `logging read` export is what saves the past. Also export the "
      "Google Workspace / Cloud Identity Admin console audit logs (180 days)."),
    S("gcp-iam-snapshot", "gcp", "preserve", ALL, "read-only",
      "Snapshot IAM as it is now: every policy binding in the org, service accounts and their keys.",
      "gcloud asset search-all-iam-policies --scope=organizations/<ORG_ID> --format=json > gcp-iam.json\n"
      "gcloud iam service-accounts list --project=<PROJECT> --format=json > sa.json\n"
      "gcloud iam service-accounts keys list --iam-account=<SA_EMAIL> --managed-by=user --format=json"),
    S("gcp-disk-snapshot", "gcp", "preserve", ["artex", "malware", "web-compromise", "ransomware"], "additive",
      "Snapshot every disk of an affected VM and label it with the case id; turn on deletion protection. Analyse "
      "by attaching a disk made from the snapshot, read-only, to a forensics VM in an isolated project.",
      "gcloud compute snapshots create ir-<ID>-<DISK> --source-disk=<DISK> --source-disk-zone=<ZONE> "
      "--labels=ir-case=<ID>\ngcloud compute instances update <VM> --zone=<ZONE> --deletion-protection",
      "Memory: capture from inside the guest (AVML/LiME, WinPmem) before isolation if you can; a snapshot is "
      "disk only."),
    S("gcp-audit-hunt", "gcp", "scope", ["artex", "credential-compromise", "supply-chain", "malicious-app"],
      "read-only",
      "Hunt the GCP attack matrix in Logs Explorer (or run `ir.py sweep` on gcp-audit.json): permission-denied "
      "bursts (status code 7) mapping a stolen credential, then key creation, IAM changes, impersonation, SSH keys "
      "in metadata, new compute and firewall rules, and log-sink tampering by the same principal.",
      "logName:\"cloudaudit.googleapis.com\" AND timestamp>=\"<ISO>\" AND (\n"
      "  protoPayload.status.code=7 OR\n"
      "  protoPayload.methodName:(\"CreateServiceAccountKey\" OR \"CreateServiceAccount\" OR \"SetIamPolicy\" OR\n"
      "    \"GenerateAccessToken\" OR \"setMetadata\" OR \"setCommonInstanceMetadata\" OR \"instances.insert\" OR\n"
      "    \"firewalls.insert\" OR \"DeleteSink\" OR \"UpdateSink\" OR \"CreateExclusion\" OR \"AccessSecretVersion\"))",
      "Fields that matter: methodName, authenticationInfo.principalEmail, requestMetadata.callerIp and "
      "callerSuppliedUserAgent, serviceAccountDelegationInfo, status.code. See environments/gcp.md for reading them."),
    S("gcp-blast-radius", "gcp", "scope", ["credential-compromise", "artex", "supply-chain", "malicious-app"],
      "read-only",
      "Map everything the compromised principal can reach (org, folder, project and resource-level bindings, "
      "including through groups) with Policy Analyzer / Asset Inventory; that list is the rotation and hunt scope.",
      "gcloud asset search-all-iam-policies --scope=organizations/<ORG_ID> --query='policy:<PRINCIPAL_EMAIL>'\n"
      "gcloud asset analyze-iam-policy --organization=<ORG_ID> --identity='user:<PRINCIPAL_EMAIL>'"),
    S("gcp-impersonation-hunt", "gcp", "scope", ["artex", "credential-compromise"], "read-only",
      "Find what the compromised identity did through service accounts it could impersonate: events where it is "
      "the first-party principal, and the GenerateAccessToken calls that started them.",
      "protoPayload.authenticationInfo.serviceAccountDelegationInfo.firstPartyPrincipal.principalEmail=\"<PRINCIPAL>\"\n"
      "protoPayload.methodName=\"GenerateAccessToken\" AND timestamp>=\"<ISO>\""),
    S("gcp-workspace-hunt", "gcp", "scope", ["credential-compromise", "artex", "malicious-app"], "read-only",
      "Check the Workspace / Cloud Identity side: logins without 2-Step Verification, suspicious_login, 2sv_disable, "
      "password changes, assign_role and create_user by admins, group membership changes, OAuth authorize events "
      "for unfamiliar apps (Admin console > Reporting > Audit, or the Admin SDK Reports API).",
      "GET https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login?startTime=<ISO>\n"
      "GET https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token?startTime=<ISO>"),
    S("gcp-data-scope", "gcp", "scope", ["data-exfil", "ransomware", "artex"], "read-only",
      "Scope data access: Cloud Storage reads/deletes (Data Access logs or bucket usage logs, only if enabled), "
      "buckets made public, BigQuery jobs and exports, Cloud SQL exports, Secret Manager AccessSecretVersion.",
      "gcloud storage buckets describe gs://<BUCKET> --format='json(iamConfiguration,retentionPolicy)'\n"
      "gcloud storage buckets get-iam-policy gs://<BUCKET>"),
    S("gcp-network-scope", "gcp", "scope", ["artex", "malware", "data-exfil", "web-compromise"], "read-only",
      "Read the network logs that exist (VPC Flow, Cloud DNS, firewall rule logging, HTTP(S) LB; all off by "
      "default): high egress bytes, remote-access ports, DNS to unusual domains or failing lookups, LB requests "
      "with odd URIs and return-code ratios.",
      "gcloud logging read 'logName:\"compute.googleapis.com%2Fvpc_flows\" AND timestamp>=\"<ISO>\"' "
      "--project=<PROJECT> --format=json > vpc-flows.json"),
    S("gcp-deny-policy", "gcp", "contain", ["credential-compromise", "artex", "supply-chain"], "reversible",
      "Block a compromised service account with an IAM deny policy on the project or folder. Stops its active "
      "tokens on the denied permissions without destroying the account or breaking its legitimate twin workloads "
      "you haven't moved yet (Google's recommended first move).",
      "cat > deny.json <<'Y'\n{\"displayName\":\"IR <ID>\",\"rules\":[{\"denyRule\":{\"deniedPrincipals\":"
      "[\"principal://iam.googleapis.com/projects/-/serviceAccounts/<SA_EMAIL>\"],\"deniedPermissions\":"
      "[\"<PERMISSIONS_IN_V2_FORMAT e.g. iam.googleapis.com/serviceAccountKeys.create>\"]}}]}\nY\n"
      "gcloud iam policies create ir-<ID> --attachment-point=cloudresourcemanager.googleapis.com/projects/<PROJECT> "
      "--kind=denypolicies --policy-file=deny.json",
      "Not every permission can be denied; check the supported-permissions list for the ones you need.",
      needs=["gcp-iam-snapshot"]),
    S("gcp-disable-sa", "gcp", "contain", ["credential-compromise", "artex", "malware", "web-compromise"],
      "reversible",
      "Disable the compromised service account (blocks its keys and tokens), or just the leaked key.",
      "gcloud iam service-accounts keys disable <KEY_ID> --iam-account=<SA_EMAIL>\n"
      "gcloud iam service-accounts disable <SA_EMAIL>",
      "Every workload using the account loses access at once. Leave it disabled at least 60 minutes (token "
      "lifetime, or the extended-lifetime constraint if set) before re-enabling.", needs=["gcp-iam-snapshot"]),
    S("gcp-revoke-impersonation", "gcp", "contain", ["credential-compromise", "artex"], "reversible",
      "Remove Token Creator / Workload Identity User bindings from principals that shouldn't be able to mint "
      "tokens for the service account.",
      "gcloud iam service-accounts remove-iam-policy-binding <SA_EMAIL> --member=<MEMBER> "
      "--role=roles/iam.serviceAccountTokenCreator"),
    S("gcp-user-tokens", "gcp", "contain", ["credential-compromise", "artex"], "reversible",
      "For a compromised user: as a Workspace admin, remove Google Cloud CLI from the user's connected apps, sign "
      "the user out, force a password change, and turn on Google Cloud session control with a short "
      "reauthentication interval. Revoke a known stolen token directly.",
      "curl -d 'token=<TOKEN>' -H 'Content-Type: application/x-www-form-urlencoded' -X POST "
      "https://oauth2.googleapis.com/revoke",
      "Suspending the user or resetting the password does NOT invalidate gcloud access tokens the attacker "
      "already holds (Google)."),
    S("gcp-workforce-sessions", "gcp", "contain", ["credential-compromise", "artex"], "reversible",
      "If the user signs in through Workforce Identity Federation, revoke their workforce sessions now (before or "
      "instead of deleting them from the identity provider).",
      "", "Invalidates console sessions, cookies, short-lived OAuth tokens and credentials for that subject; needs "
          "iam.googleapis.com/workforcePoolSubjects.revokeSessions (Workforce Pool Admin). Do it even if you also "
          "delete the user: deletion is an asynchronous 30-day soft delete. Also revoke the session at the IdP."),
    S("gcp-wif-disable", "gcp", "contain", ["supply-chain", "credential-compromise"], "reversible",
      "If a federated identity (workload or workforce identity pool) is the path in, disable the provider or the "
      "pool; active federated tokens last up to an hour, so also deny or remove the principal's roles.",
      "gcloud iam workload-identity-pools providers update-oidc <PROVIDER> --workload-identity-pool=<POOL> "
      "--location=global --disabled"),
    S("gcp-isolate-vm", "gcp", "contain", ["artex", "malware", "web-compromise", "ransomware"], "reversible",
      "Isolate the VM with priority-0 deny-all firewall rules on a quarantine network tag (allow your forensics "
      "host first if you need access). Confirm in flow logs that traffic stopped.",
      "gcloud compute firewall-rules create ir-<ID>-deny-in --network=<NETWORK> --priority=0 --direction=INGRESS "
      "--action=DENY --rules=all --target-tags=ir-quarantine\n"
      "gcloud compute firewall-rules create ir-<ID>-deny-out --network=<NETWORK> --priority=0 --direction=EGRESS "
      "--action=DENY --rules=all --destination-ranges=0.0.0.0/0 --target-tags=ir-quarantine\n"
      "gcloud compute instances add-tags <VM> --zone=<ZONE> --tags=ir-quarantine",
      "Removing the VM's service account needs the VM stopped, which loses memory; block the account with "
      "gcp-deny-policy / gcp-disable-sa instead.", needs=["gcp-disk-snapshot"]),
    S("gcp-oslogin", "gcp", "contain", ["artex", "credential-compromise", "malware"], "reversible",
      "Stop metadata SSH-key persistence: enforce OS Login project-wide (project-wide metadata keys stop working) "
      "after saving the current keys as evidence.",
      "gcloud compute project-info describe --project=<PROJECT> --format=json > project-metadata.json\n"
      "gcloud compute project-info add-metadata --project=<PROJECT> --metadata=enable-oslogin=TRUE"),
    S("gcp-bucket-lock", "gcp", "contain", ["data-exfil", "ransomware", "artex"], "reversible",
      "Save the bucket's IAM policy, then enforce public access prevention on the exposed bucket.",
      "gcloud storage buckets get-iam-policy gs://<BUCKET> --format=json > <BUCKET>-iam.json\n"
      "gcloud storage buckets update gs://<BUCKET> --public-access-prevention"),
    S("gcp-armor-rate", "gcp", "contain", ["artex", "web-compromise"], "reversible",
      "Add a Cloud Armor rate-based ban (and preconfigured WAF rules) to the targeted backend's security policy; "
      "preview mode first, then enforce.",
      "gcloud compute security-policies rules create 1000 --security-policy=<POLICY> --expression='true' "
      "--action=rate-based-ban --rate-limit-threshold-count=300 --rate-limit-threshold-interval-sec=60 "
      "--ban-duration-sec=600 --conform-action=allow --exceed-action=deny-429 --enforce-on-key=IP --preview"),
    S("gcp-org-guardrails", "gcp", "contain", ["artex", "credential-compromise", "supply-chain"], "reversible",
      "Stop new service-account keys from being minted org-wide while you investigate.",
      "gcloud resource-manager org-policies enable-enforce iam.disableServiceAccountKeyCreation "
      "--organization=<ORG_ID>", "Breaks any pipeline that creates keys; IC decision."),
    S("gcp-miners-stop", "gcp", "contain", ["cryptomining"], "irreversible",
      "Delete attacker-created mining VMs and GKE workloads in every zone once listed and confirmed (evidence is in "
      "the audit log). Isolate, don't delete, a legitimate VM that is running a miner.",
      "gcloud compute instances list --format='table(name,zone,machineType,creationTimestamp,serviceAccounts[0].email)'\n"
      "gcloud compute instances delete <VM> --zone=<ZONE>",
      needs=["gcp-preserve-logs"]),
    S("gcp-remove-keys", "gcp", "eradicate", ["credential-compromise", "artex", "supply-chain"], "irreversible",
      "Delete compromised and attacker-created service account keys (create and deploy replacements first if a "
      "workload needs one; prefer keyless).",
      "gcloud iam service-accounts keys delete <KEY_ID> --iam-account=<SA_EMAIL>",
      needs=["gcp-iam-snapshot", "gcp-preserve-logs"]),
    S("gcp-remove-persistence", "gcp", "eradicate", ["artex", "credential-compromise", "supply-chain"],
      "irreversible",
      "Remove what the attacker created, from the audit-log list: IAM bindings (especially external or gmail.com "
      "members), service accounts, SSH keys in metadata, startup scripts, firewall rules and routes, VMs, Cloud "
      "Functions / Cloud Run services, Cloud Scheduler jobs, API keys, log sinks or exclusions.",
      "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> --role=<ROLE>\n"
      "gcloud compute firewall-rules delete <RULE>; gcloud scheduler jobs delete <JOB> --location=<REGION>",
      needs=["gcp-iam-snapshot", "gcp-preserve-logs"]),
    S("gcp-rotate", "gcp", "eradicate", ["artex", "credential-compromise", "data-exfil"], "irreversible",
      "Rotate what was read: add new Secret Manager versions and disable old ones, reset OAuth client secrets "
      "(breaks the client until the new secret is deployed), regenerate or restrict API keys (any Viewer can read "
      "unrestricted ones), rotate database passwords and any credential on an affected VM (gcloud's credential "
      "database under ~/.config/gcloud, service account key files).",
      "gcloud secrets versions add <SECRET> --data-file=<NEW_VALUE_FILE>\n"
      "gcloud secrets versions disable <OLD_VERSION> --secret=<SECRET>"),
    S("gcp-db-access", "gcp", "eradicate", ["artex", "credential-compromise", "data-exfil"], "irreversible",
      "Close database paths: check Cloud SQL authorized networks and App Engine authorizations against what you "
      "expect, then change passwords for (or delete) database users the attacker could have used. Prefer the "
      "Cloud SQL / AlloyDB Auth Proxy with IAM auth afterward so DB access follows the Google identity.",
      "gcloud sql instances describe <INSTANCE> --format='json(settings.ipConfiguration.authorizedNetworks)'\n"
      "gcloud sql users set-password <DB_USER> --instance=<INSTANCE> --prompt-for-password",
      needs=["gcp-preserve-logs"]),
    S("gcp-redeploy-serverless", "gcp", "eradicate", ["artex", "web-compromise", "supply-chain"], "irreversible",
      "Redeploy App Engine, Cloud Run and Cloud Functions from known-good source. App Engine's default service "
      "account is project Editor by default, so anyone who could deploy there could plant a backdoor.",
      "gcloud app versions list; gcloud run revisions list --service=<SERVICE> --region=<REGION>",
      needs=["gcp-preserve-logs"]),
    S("gcp-rebuild", "gcp", "eradicate", ["artex", "malware", "web-compromise", "ransomware"], "irreversible",
      "Replace compromised VMs and GKE nodes from known-good images; delete originals only after snapshots are "
      "verified. Anyone who had root on a VM can hide another way back in, so recreate rather than clean, and "
      "check custom base images weren't modified.", "gcloud compute instances delete <VM> --zone=<ZONE>", needs=["gcp-disk-snapshot"]),
    S("gcp-restore", "gcp", "recover", ["ransomware", "data-exfil"], "reversible",
      "Restore objects from versioning, soft delete or backups outside the attacker's reach (bucket lock, "
      "Backup and DR vaults); verify before reconnecting. A retention policy only protects what the attacker "
      "couldn't remove: Bucket Lock makes it permanent.",
      "gcloud storage ls --all-versions gs://<BUCKET>/<PREFIX>\ngcloud storage objects list gs://<BUCKET> --soft-deleted"),
    S("gcp-reenable", "gcp", "recover", ALL, "reversible",
      "Re-enable disabled service accounts and remove deny policies only after rotation and at least 60 minutes "
      "after disabling (token lifetime).",
      "gcloud iam service-accounts enable <SA_EMAIL>\n"
      "gcloud iam policies delete ir-<ID> --attachment-point=cloudresourcemanager.googleapis.com/projects/<PROJECT> "
      "--kind=denypolicies", needs=["any-rotate-blast"]),
    S("gcp-harden", "gcp", "recover", ALL, "reversible",
      "Close the paths used: Data Access logs on for sensitive services, VPC Flow and DNS logging on, SCC "
      "Premium/Enterprise, org policies (disable SA key creation and upload, iam.serviceAccountKeyExposureResponse "
      "left at its default to auto-disable leaked keys, uniform bucket-level access, "
      "public access prevention, restrict VM external IPs, require OS Login), remove the default Compute "
      "service account's Editor role, VPC Service Controls around data projects."),

    # ================================================================ kubernetes
    S("k8s-preserve", "kubernetes", "preserve", ALL, "read-only",
      "Capture cluster state and the control-plane audit log for the window (EKS: CloudWatch log group "
      "/aws/eks/<CLUSTER>/cluster; AKS: diagnostic settings kube-audit).",
      "kubectl get pods,deploy,ds,sts,jobs,cronjobs -A -o yaml > k8s-workloads.yaml\n"
      "kubectl get clusterrolebindings,rolebindings -A -o yaml > k8s-rbac.yaml\n"
      "kubectl get events -A --sort-by=.lastTimestamp > k8s-events.txt\n"
      "kubectl logs -n <NS> <POD> --all-containers --previous > <POD>.log"),
    S("k8s-scope", "kubernetes", "scope", ["artex", "malware", "web-compromise", "supply-chain"], "read-only",
      "Find what the compromised pod's service account can do, privileged/hostPath pods, and images not from "
      "your registry.",
      "kubectl auth can-i --list --as=system:serviceaccount:<NS>:<SA>\n"
      "kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} "
      "{.spec.containers[*].image} {.spec.containers[*].securityContext.privileged}{\"\\n\"}{end}'"),
    S("k8s-quarantine", "kubernetes", "contain", ["artex", "malware", "web-compromise"], "reversible",
      "Quarantine the pod with a deny-all NetworkPolicy on a quarantine label (needs a CNI that enforces "
      "NetworkPolicy), and take it out of its Service by changing its app label so the controller starts a clean "
      "replacement. Cordon the node.",
      "kubectl label pod <POD> -n <NS> ir-quarantine=<ID> app- --overwrite\n"
      "kubectl apply -n <NS> -f - <<'Y'\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: "
      "{name: ir-quarantine}\nspec: {podSelector: {matchLabels: {ir-quarantine: <ID>}}, policyTypes: [Ingress, "
      "Egress]}\nY\nkubectl cordon <NODE>"),
    S("k8s-sa-revoke", "kubernetes", "contain", ["artex", "credential-compromise"], "irreversible",
      "Invalidate the service account's tokens (delete legacy token secrets; rotate the SA) and, on EKS, revoke "
      "the IRSA/Pod Identity role's sessions (aws-revoke-sessions).",
      "kubectl get secrets -n <NS> --field-selector type=kubernetes.io/service-account-token\n"
      "kubectl delete secret -n <NS> <TOKEN_SECRET>", needs=["k8s-preserve"]),
    S("k8s-rebuild", "kubernetes", "eradicate", ["artex", "malware", "web-compromise", "supply-chain"],
      "irreversible",
      "Remove attacker RBAC bindings and workloads, redeploy from pinned, known-good image digests, drain and "
      "replace the node.", "kubectl drain <NODE> --ignore-daemonsets --delete-emptydir-data",
      needs=["k8s-preserve"]),

    # ================================================================ linux
    S("lx-volatile", "linux", "preserve", ["artex", "malware", "web-compromise", "ransomware"], "read-only",
      "Capture volatile state before anything else touches the host, read-only, saving each output to external "
      "media or the evidence share (not the suspect disk). Then capture memory with AVML or LiME if you can.",
      "OUT=<EVIDENCE_DIR>/<HOST>-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p \"$OUT\"\n"
      "ps auxww --forest > \"$OUT/ps.txt\"\n"
      "ss -tanp > \"$OUT/sockets.txt\" 2>/dev/null || netstat -tanp > \"$OUT/sockets.txt\"\n"
      "ls -la /proc/*/exe 2>/dev/null | grep -E 'deleted|/tmp|/dev/shm' > \"$OUT/deleted-exe.txt\"\n"
      "who -a > \"$OUT/who.txt\"; last -Faiwx | head -200 > \"$OUT/last.txt\"\n"
      "crontab -l > \"$OUT/crontab.txt\" 2>&1; ls -la /etc/cron.* /var/spool/cron 2>/dev/null > \"$OUT/cron.txt\"\n"
      "systemctl list-units --type=service --all > \"$OUT/services.txt\"; systemctl list-timers --all > \"$OUT/timers.txt\"\n"
      "find /etc/systemd /lib/systemd /usr/lib/systemd -newermt '<DATE>' -type f -ls 2>/dev/null > \"$OUT/systemd-new.txt\"\n"
      "cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys > \"$OUT/authorized_keys.txt\" 2>/dev/null\n"
      "find /var/www /opt /home /tmp /dev/shm -xdev -newermt '<DATE>' -type f -ls 2>/dev/null | head -2000 > \"$OUT/new-files.txt\"\n"
      "ls -la /root/.*history /home/*/.*history > \"$OUT/history-mtimes.txt\" 2>/dev/null\n"
      "docker ps -a > \"$OUT/docker.txt\" 2>/dev/null\n"
      "sha256sum \"$OUT\"/* > \"$OUT.sha256\"",
      "Don't reboot: memory holds the implant, keys and live connections."),
    S("lx-webshell-hunt", "linux", "scope", ["artex", "web-compromise"], "read-only",
      "Look for web-server processes with shell children, new scripts in web roots and upload dirs, and DB "
      "general-log settings pointed at a web directory (ARTEX log poisoning).",
      "ps -eo pid,ppid,user,lstart,cmd --forest | grep -B2 -A3 -E 'php-fpm|httpd|apache2|nginx|java'\n"
      "find <WEBROOT> -type f \\( -name '*.php*' -o -name '*.jsp*' -o -name '*.phtml' \\) -newermt '<DATE>' -ls\n"
      "mysql -e \"SHOW VARIABLES LIKE 'general_log%'\""),
    S("lx-secret-reads", "linux", "scope", ["artex", "credential-compromise"], "read-only",
      "Establish which secrets on the host were reachable: agents read /etc/shadow, .env, config files, private "
      "keys and cloud credential files in bursts.",
      "ausearch -f /etc/shadow -ts <DATE> 2>/dev/null | tail\n"
      "find / -xdev \\( -name '.env' -o -name 'credentials' -o -name 'id_*' -o -name '*.pem' \\) "
      "-readable 2>/dev/null"),
    S("lx-egress-block", "linux", "contain", ["artex", "malware", "web-compromise", "ransomware"], "reversible",
      "Cut the host off except from the responder's address (or isolate with the EDR / cloud SG instead).",
      "nft add table inet ir; nft add chain inet ir out '{ type filter hook output priority 0; policy drop; }'\n"
      "nft add rule inet ir out ip daddr <RESPONDER_IP> accept",
      "Undo with: nft delete table inet ir", needs=["lx-volatile"]),
    S("lx-rebuild", "linux", "eradicate", ["artex", "malware", "web-compromise", "ransomware"], "irreversible",
      "Rebuild from a clean image; don't clean in place. Rotate every credential the host held or could read.",
      "", needs=["lx-volatile"]),

    # ================================================================ windows / AD
    S("win-volatile", "windows", "preserve", ["artex", "malware", "web-compromise", "ransomware"], "read-only",
      "Capture process tree with command lines and network connections; collect a triage image (KAPE, Velociraptor "
      "or your EDR's live response) before isolation if it won't cost containment time.",
      "Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,CreationDate,CommandLine | "
      "Export-Csv procs.csv\nGet-NetTCPConnection | Export-Csv net.csv"),
    S("win-iis-hunt", "windows", "scope", ["artex", "web-compromise", "malware"], "read-only",
      "Look for w3wp.exe children (cmd, powershell, certutil, curl), new .aspx/.ashx in web roots, and the "
      "FleetAgent V8 persistence seen after NemesIIS exploitation.",
      "Get-ChildItem C:\\inetpub -Recurse -Include *.aspx,*.ashx,*.asmx,*.config | ? LastWriteTime -gt '<DATE>'\n"
      "reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
      "Get-ScheduledTask | ? TaskName -match 'WinUpdate|WinComponent'"),
    S("win-ad-hunt", "windows", "scope", ["artex", "credential-compromise"], "read-only",
      "Hunt the AD steps ARTEX ran: Kerberoasting (4769 with RC4, 0x17), DCSync (4662 with replication GUIDs "
      "from a non-DC), LAPS reads, new accounts and group adds (4720, 4728, 4732, 4756), mass LDAP enumeration. "
      "Defender for Identity alerts cover these.",
      "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4769;StartTime='<DATE>'} | "
      "? { $_.Message -match '0x17' } | Select TimeCreated,Message -First 50"),
    S("win-isolate", "windows", "contain", ["artex", "malware", "ransomware", "web-compromise"], "reversible",
      "Isolate hosts with the EDR (Defender for Endpoint, CrowdStrike contain), and disable compromised "
      "accounts. Make sure every host has a sensor: one ARTEX operator inventoried hosts without CrowdStrike.",
      "Disable-ADAccount -Identity <SAM>", needs=["win-volatile"]),
    S("win-krbtgt", "windows", "eradicate", ["artex", "credential-compromise", "ransomware"], "irreversible",
      "If DCSync or domain-admin compromise is confirmed: reset krbtgt twice, waiting at least the replication "
      "interval and max ticket lifetime between resets (use Microsoft's New-KrbtgtKeys.ps1); reset service "
      "accounts that were Kerberoastable; rotate LAPS.",
      "Reset-LapsPassword -Identity <COMPUTER>", needs=["win-ad-hunt"]),
    S("win-rebuild", "windows", "eradicate", ["artex", "malware", "web-compromise", "ransomware"], "irreversible",
      "Rebuild compromised servers (IIS hosts especially) from clean media and patch the entry vulnerability "
      "before reconnecting.", "", needs=["win-volatile"]),

    # ================================================================ github / CI
    S("gh-preserve", "github", "preserve", ALL, "additive",
      "Export the org audit log for the window and mirror-clone affected repos (history, including branches the "
      "attacker may later force-push over) to evidence storage.",
      "gh api '/orgs/<GH_ORG>/audit-log?phrase=created:>=<DATE>' --paginate > gh-audit.json\n"
      "git clone --mirror https://github.com/<OWNER>/<REPO>.git <EVIDENCE_DIR>/<REPO>.git"),
    S("gh-secret-scan", "github", "scope", ["credential-compromise", "artex", "supply-chain"], "read-only",
      "List leaked secrets: ARTEX campaigns mine public repositories for them, and history counts.",
      "gh api /orgs/<GH_ORG>/secret-scanning/alerts --paginate --jq '.[] | [.secret_type, .repository.full_name, "
      ".state, .created_at] | @tsv'\n"
      "gitleaks git --redact <REPO_PATH>   # if installed; read-only"),
    S("gh-audit", "github", "scope", ["supply-chain", "credential-compromise", "artex"], "read-only",
      "Review the org audit log for new deploy keys, PATs, OAuth apps, webhooks, workflow changes and "
      "repo visibility changes (audit log API needs Enterprise Cloud).",
      "gh api '/orgs/<GH_ORG>/audit-log?phrase=created:>=<DATE>' --paginate\n"
      "gh api /repos/<OWNER>/<REPO>/keys; gh api /repos/<OWNER>/<REPO>/hooks"),
    S("gh-revoke-at-issuer", "github", "contain", ["credential-compromise", "artex", "supply-chain"],
      "irreversible",
      "Revoke each leaked secret at its issuer (cloud provider, SaaS, database) first. Removing it from git "
      "history does not un-leak it.", ""),
    S("gh-push-protect", "github", "contain", ["credential-compromise", "artex"], "additive",
      "Turn on secret scanning push protection for the org so the next leak is blocked at push.", ""),
    S("gh-disable-workflows", "github", "contain", ["supply-chain"], "reversible",
      "Disable suspect workflows and self-hosted runners until reviewed.",
      "gh workflow disable <WORKFLOW> -R <OWNER>/<REPO>"),
    S("gh-clean", "github", "eradicate", ["supply-chain", "credential-compromise"], "irreversible",
      "Remove attacker deploy keys, webhooks, apps and PATs; rotate Actions secrets; rebuild artifacts from a "
      "verified commit.", "gh api -X DELETE /repos/<OWNER>/<REPO>/keys/<KEY_ID>", needs=["gh-preserve", "gh-audit"]),

    # ================================================================ web application layer
    S("web-logs", "web", "preserve", ALL, "read-only",
      "Copy web server, application, WAF/CDN and load balancer logs for the window off the host.",
      "", "Agents iterate fast, so the attack is usually all there: thousands of requests in minutes."),
    S("web-hunt", "web", "scope", ["artex", "web-compromise", "data-exfil"], "read-only",
      "Sweep the access logs for bursts, fuzzing, sequential ID enumeration, injection, SSRF to metadata, "
      "web-shell paths and ARTEX user agents; then pull the full request history for each flagged source.",
      "python3 SKILL_DIR/scripts/ir.py sweep --id <ID> --input <ACCESS_LOG_DIR>"),
    S("web-records-scope", "web", "scope", ["artex", "data-exfil", "web-compromise"], "read-only",
      "For each enumeration finding, count the 2xx responses: each one is a record that left. Map the IDs to "
      "customers for the notification decision.", ""),
    S("web-rate-limit", "web", "contain", ["artex", "web-compromise"], "reversible",
      "Rate-limit and bot-protect the targeted routes (login, search, record lookup, upload); put WAF in "
      "blocking mode after a short detection run.", ""),
    S("web-disable-route", "web", "contain", ["web-compromise", "artex", "data-exfil"], "reversible",
      "Disable the exploited endpoint (feature flag, route block, or maintenance page) until it is fixed.", ""),
    S("web-deception", "web", "contain", ["artex"], "additive",
      "Feed the agent decoys: honeytokens, decoy endpoints, tarpits and fake wins pull autonomous agents off "
      "real assets and give high-confidence alerts (Microsoft).", ""),
    S("web-quarantine-shells", "web", "eradicate", ["web-compromise", "artex"], "irreversible",
      "Hash and copy each web shell into evidence, then remove it, and close the write path (upload "
      "validation, DB log path, deploy creds).", "sha256sum <FILE> && cp -p <FILE> <EVIDENCE_DIR>/",
      needs=["web-logs"]),
    S("web-rotate-signing", "web", "eradicate", ["artex", "web-compromise", "credential-compromise"],
      "irreversible",
      "Rotate session/JWT signing keys and invalidate sessions: the FBI saw admin tokens forged with unrotated "
      "keys. Logs everyone out.", ""),
    S("web-fix-root-cause", "web", "eradicate", ["web-compromise", "artex", "data-exfil"], "read-only",
      "Find and fix the entry bug class (IDOR, SQLi, SSTI, XXE, upload, SSRF, auth bypass) everywhere it occurs in "
      "the app's code, not only on the route that was hit. Run your SAST and secret scanners on the repo.", "",
      "Agents find the sibling route the same day. If the web-app-hardening companion skill is installed, it "
      "scans for these classes."),
    S("web-redeploy", "web", "recover", ["web-compromise", "artex"], "reversible",
      "Redeploy from a clean build with run-from-package or an immutable image so deployed files can't be "
      "modified in place, then watch the same routes for renewed attempts: agents come back through new paths "
      "after containment.", ""),
]

STEPS += [

    # ================================================================ network appliances
    S("net-no-reboot", "network", "triage", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Do NOT reboot, upgrade, reload or factory-reset a suspect device. Every vendor's forensic guide says the "
      "same: a reboot destroys running memory, which is where implants on network devices usually live, and an "
      "upgrade overwrites the evidence of the exploited version.", "",
      "Containment happens around the device (upstream ACLs, peer firewalls, cloud security groups), not by "
      "restarting it."),
    S("net-advisory", "network", "triage", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Record platform, model, serial and exact software version, then check the vendor's advisories and CISA KEV "
      "for that version. A known exploited edge CVE plus any anomaly is P1.",
      "Cisco: show version\nPAN-OS: show system info\nJunos: show version; show system uptime\n"
      "FortiOS: get system status",
      "Advisories: sec.cloudapps.cisco.com/security/center, security.paloaltonetworks.com, "
      "supportportal.juniper.net (security bulletins), fortiguard.com/psirt."),
    S("net-vendor", "network", "triage", ['edge-device', 'artex', 'malware', 'supply-chain'], "external",
      "Open a vendor case before collecting, so the collection matches what they'll analyse. Cisco: a TAC "
      "service request (the forensic guides assume one), PSIRT if it may be a new or advisory-related flaw, Talos "
      "IR for an active incident. Palo Alto: Customer Support Portal case (and Unit 42 IR). Juniper: JTAC case "
      "and SIRT. Fortinet: TAC, FortiGuard IR.", "",
      "Cisco TAC US/Canada 800-553-2447. Ask the vendor for the current forensic collection script for your "
      "platform (Cisco publishes one for NX-OS)."),
    S("net-offbox", "network", "preserve", ['edge-device', 'artex', 'malware', 'supply-chain'], "additive",
      "Secure the off-device record first: syslog / SIEM, AAA (TACACS+/RADIUS) accounting of every command "
      "entered, NetFlow / IPFIX, firewall traffic logs, VPN session logs and config backups (RANCID, Oxidized, "
      "Panorama). An attacker with device access can clear local logs.", ""),
    S("net-collect-cisco", "network", "preserve", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Cisco (IOS, IOS XE, NX-OS, ASA, FTD): run the platform's forensic data collection procedure from "
      "sec.cloudapps.cisco.com in enable mode, redirecting output off the device. Core of it: tech-support, a "
      "recursive file listing, the running image's hash and signature, platform integrity, and the files and "
      "memory exports TAC asks for.",
      "show tech-support | redirect ftp://<USER>@<SERVER>/<HOST>-showtech.txt   (ASA: show tech-support detail; "
      "NX-OS: show tech-support details > ... vrf management)\n"
      "dir /recursive all-filesystems\n"
      "show version | include System image\nverify /sha512 <LOCATION>:<IMAGE>   (compare with cisco.com hashes)\n"
      "show software authenticity running\nshow platform integrity sign nonce <RANDOM>   (IOS XE)\n"
      "show running-config ; show startup-config ; show history ; show clock detail ; show users",
      "IOS XE: copy any tracelogs/system_shell* files. ASA: also check ROMMON and the webvpn config for "
      "tampering. Memory exports and core files (text segment, core dump) only with TAC guidance."),
    S("net-collect-panw", "network", "preserve", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Palo Alto PAN-OS / Panorama: export the running and candidate configuration and a tech support file, and "
      "pull traffic, threat, system and config logs off the box. A VM-Series or Panorama VM: snapshot or shut "
      "down and keep the disk (Palo Alto's remediation guidance) rather than wiping it.",
      "> show system info\n> request tech-support dump\n"
      "# API (asynchronous job): https://<FW>/api?type=export&category=tech-support  then action=status / action=get\n"
      "# GUI: Device > Support > Generate Tech Support File (needs superuser)\n"
      "# GUI: Device > Setup > Operations > Export named configuration snapshot"),
    S("net-collect-juniper", "network", "preserve", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Juniper Junos: save a support-information bundle and the logs, check Veriexec enforcement (fingerprint "
      "mismatches mean modified files) and, where the platform has a TPM, request integrity attestation.",
      "> request support information | save /var/tmp/<HOST>-rsi.txt\n"
      "> file archive compress source /var/log/* destination /var/tmp/<HOST>-logs.tgz\n"
      "> show system commit ; show system users ; show configuration | display set\n"
      "% sysctl security.mac.veriexec.state      (expect: loaded active enforce)\n"
      "> show log messages | match veriexec\n"
      "> request system integrity attestation   (TPM platforms; see Juniper Remote Integrity Verification)",
      "Copy the files off with scp from a trusted host."),
    S("net-collect-fortinet", "network", "preserve", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Fortinet FortiOS: preserve logs, a configuration backup and diagnostic output before any reformat "
      "(Fortinet's compromised-device guidance). Recent FortiOS releases refuse to boot with failed integrity: "
      "ask TAC to run filesystem integrity checks.",
      "get system status\nshow full-configuration\ndiagnose sys top\nget system performance status\n"
      "execute backup config tftp <FILENAME> <SERVER>"),
    S("net-config-diff", "network", "scope", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Diff the running config against the last known-good backup from version control, and look for what "
      "attackers add: local accounts and keys, privilege changes, new ACL or NAT entries, tunnels and GRE, SNMP "
      "communities, logging disabled or redirected, EEM / scheduled scripts, Guest Shell / app-hosting "
      "containers, unexpected files on flash, and VPN portal (webvpn) changes.",
      "diff -u <KNOWN_GOOD_CONFIG> <COLLECTED_RUNNING_CONFIG>",
      "Treat the device's own view as untrusted: an implant can hide from show commands. Off-device logs and "
      "the vendor's image verification carry more weight."),
    S("net-traffic-scope", "network", "scope", ['edge-device', 'artex', 'malware', 'supply-chain'], "read-only",
      "Use what the device saw: VPN sessions and the accounts behind them, connections the device itself "
      "originated, traffic it forwarded to unusual destinations, and every credential it holds or proxies "
      "(local users, LDAP/RADIUS bind accounts, VPN users, certificates).",
      "python3 SKILL_DIR/scripts/ir.py sweep --id <ID> --input <SYSLOG_OR_FIREWALL_EXPORT>"),
    S("net-isolate-upstream", "network", "contain", ['edge-device', 'artex', 'malware', 'supply-chain'], "reversible",
      "Contain around the device: restrict its management plane (SSH, HTTPS GUI, SNMP, API) to a jump host at "
      "the upstream router or peer firewall, take exploited internet-facing services (VPN portal, GUI) off the "
      "internet there, and fail over to a standby unit if one exists. Palo Alto advises isolating a compromised "
      "device from the internet until it is rebuilt.", "",
      "Config changes made on the compromised device itself can't be trusted to hold.",
      needs=["net-offbox"]),
    S("net-reimage", "network", "eradicate", ['edge-device', 'artex', 'malware', 'supply-chain'], "irreversible",
      "Rebuild the device, don't clean it: install a vendor image whose hash you verified (Cisco hashes on "
      "cisco.com; Fortinet SHA-512 checksums), on a fixed release. Palo Alto hardware: Enhanced Factory Reset "
      "with Customer Support (self-service EFR on newer models); VM-Series / Panorama VM: deploy a new instance. "
      "Fortinet: format flash and clean-install via TFTP, then format the log disk. Cisco and Juniper: follow "
      "TAC/JTAC's reimage guidance for the platform.", "",
      needs=["net-offbox", "net-collect-cisco|net-collect-panw|net-collect-juniper|net-collect-fortinet"]),
    S("net-rotate", "network", "eradicate", ['edge-device', 'artex', 'malware', 'supply-chain'], "irreversible",
      "Rotate every secret the device held: local and admin passwords, enable secrets, SSH keys, SNMP "
      "communities, TACACS+/RADIUS shared secrets, LDAP bind accounts, IPsec pre-shared keys, VPN user "
      "credentials, API keys, and certificates with private keys (revoke and reissue). PAN-OS: change the "
      "master key and use AES-256-GCM for secrets. Assume VPN users' passwords seen by the device are exposed.",
      "", needs=["net-offbox"]),
    S("net-restore", "network", "recover", ['edge-device', 'artex', 'malware', 'supply-chain'], "reversible",
      "Restore configuration from a known-good, reviewed backup (or rebuild it), not from the compromised "
      "device's export; review any export line by line before reusing it. Reconnect only after the fixed "
      "release is running and secrets are rotated.", ""),
    S("net-harden", "network", "recover", ['edge-device', 'artex', 'malware', 'supply-chain'], "reversible",
      "Apply the vendor hardening guide (Cisco IOS/NX-OS hardening guides; Fortinet admin best practices): "
      "management only from an out-of-band network or jump hosts, no admin interface on internet-facing ports, "
      "MFA for admins, AAA command accounting to a central server, config backups in version control, image "
      "signature verification and secure boot where supported.", ""),

    # ================================================================ DDoS (cross-environment)
    S("ddos-triage", "any", "triage", ["ddos"], "read-only",
      "Confirm it's an attack, not a launch, campaign, partner integration or viral spike: check with the app "
      "owner and marketing, then classify the vector (volumetric L3/4, protocol, or L7) and the target "
      "(CDN, load balancer, API, DNS, or a directly exposed origin).",
      "", "Restoring availability comes first: collect evidence in parallel with containment, never before it. "
          "Status updates every 15 min at P1, 30 min at P2."),
    S("ddos-diversion", "any", "scope", ["ddos"], "read-only",
      "Check whether the flood is cover for something else: credential, data-access or persistence findings in "
      "the same window (GuardDuty, SCC, Defender, `ir.py sweep` on CloudTrail / Entra / GCP audit logs). If so, "
      "open the matching incident type in this case too.", ""),
    S("ddos-extortion", "any", "triage", ["ddos"], "external",
      "If there's a ransom demand (ransom DDoS), don't pay or engage; preserve the demand, involve counsel and "
      "the insurer, and report it. Demands often come with a short demo attack and a deadline.", ""),
    S("ddos-outbound", "any", "triage", ["ddos"], "read-only",
      "If your resources are the *source* of DoS traffic (GuardDuty Backdoor:EC2/DenialOfService.*, an abuse "
      "notice from your cloud provider), it's a host compromise: open the malware playbook and isolate the "
      "hosts. This playbook doesn't apply.", ""),
    S("ddos-isp", "any", "contain", ["ddos"], "external",
      "For volumetric attacks beyond what your edge can absorb, call your ISP, hosting provider or DDoS "
      "mitigation provider: give them attacking ranges and ask for upstream filtering (port, protocol and packet "
      "size), blackholing of the target, or scrubbing. Reflection attacks come from legitimate, spoofed-for "
      "servers, so blocking those IPs is a stopgap.", ""),
    S("ddos-evidence", "any", "preserve", ["ddos"], "additive",
      "Keep the attack record while you mitigate: provider attack details, WAF sampled requests and full WAF "
      "logs, CDN / load balancer access logs, flow logs, metric snapshots of request rate, errors and latency, "
      "and scaling activity. Needed for SLA credits, the provider's post-attack report and law enforcement.", ""),
    S("ddos-exposure", "any", "eradicate", ["ddos"], "reversible",
      "Close what made the attack work: origins reachable directly (bypassing the CDN/LB), expensive "
      "unauthenticated routes (search, export, login) with no per-client limits or caching, single-region or "
      "single-DNS-provider dependencies, and any open resolvers, NTP or memcached on your own network that "
      "attackers can use as reflectors.", ""),
    S("ddos-report", "any", "notify", ["ddos"], "external",
      "Report to the FBI (field office or ic3.gov) or CISA (report@cisa.gov, 888-282-0870); state and local "
      "government entities can also report to MS-ISAC. Customer status-page updates if impact exceeds your "
      "threshold; availability SLA breaches may have contractual or regulatory notice duties.", ""),
    S("ddos-harden", "any", "lessons", ["ddos"], "read-only",
      "After the attack: confirm origins only accept traffic from the CDN/LB, keep the emergency rules as "
      "templates, set autoscaling ceilings, run a DDoS simulation with an approved test vendor, and get the "
      "provider's post-attack report.", ""),
    S("aws-shield-event", "aws", "triage", ["ddos"], "read-only",
      "Read Shield's view of the attack and the metrics behind it (AWS/DDoSProtection DDoSDetected, "
      "DDoSAttackBitsPerSecond, DDoSAttackRequestsPerSecond; ALB 5xx and TargetResponseTime; CloudFront 5xx; "
      "WAF BlockedRequests).",
      "aws shield list-attacks --start-time FromInclusive=<ISO> --end-time ToExclusive=<ISO>\n"
      "aws shield describe-attack --attack-id <ATTACK_ID>"),
    S("aws-srt", "aws", "contain", ["ddos"], "external",
      "Engage the Shield Response Team (needs Shield Advanced plus Business or Enterprise support, and the SRT "
      "access role pre-authorized): Shield console > event > Contact the SRT, or a Critical support case with "
      "the Shield event id. Without Shield Advanced, open a support case for AWS CIRT.",
      "aws shield describe-drt-access   # confirms the SRT role and log buckets are authorized"),
    S("aws-ddos-waf", "aws", "contain", ["ddos"], "reversible",
      "L7: add an emergency rate-based rule at priority 1 (block), then geographic match or IP-set rules for "
      "concentrated sources, plus Bot Control and the Amazon IP reputation / anonymous IP managed groups. Expect "
      "some legitimate users blocked: the account owner authorizes.",
      "aws wafv2 get-web-acl --name <ACL> --scope <REGIONAL|CLOUDFRONT> --id <ACL_ID>   # take LockToken\n"
      "aws wafv2 update-web-acl ... --rules '[{\"Name\":\"EmergencyRateLimit\",\"Priority\":1,\"Statement\":"
      "{\"RateBasedStatement\":{\"Limit\":300,\"AggregateKeyType\":\"IP\"}},\"Action\":{\"Block\":{}},...}]'"),
    S("aws-ddos-nacl", "aws", "contain", ["ddos"], "reversible",
      "Direct-to-origin L3/4 attack bypassing CloudFront/ALB: deny the largest source CIDRs with network ACL "
      "rules (20 rules per direction by default), and restrict the origin to CloudFront's managed prefix list.",
      "aws ec2 create-network-acl-entry --network-acl-id <NACL> --ingress --rule-number 10 --protocol -1 "
      "--cidr-block <CIDR> --rule-action deny"),
    S("aws-ddos-scaling", "aws", "contain", ["ddos"], "reversible",
      "Cap autoscaling so the attack doesn't become a bill, while leaving room for real users; consider "
      "CloudFront origin failover to a static page if the origin is saturated. Shield Advanced cost protection "
      "can credit scaling charges caused by a DDoS.",
      "aws autoscaling update-auto-scaling-group --auto-scaling-group-name <ASG> --max-size <CEILING>"),
    S("az-ddos-drr", "azure", "contain", ["ddos"], "external",
      "With Azure DDoS Network Protection: engage DDoS Rapid Response through a support request (Issue type "
      "Technical, Service DDOS Protection, select the DDoS plan, Severity A, Problem type 'Under attack'). Check "
      "mitigation telemetry and alerts on the protected public IPs first.",
      "az network ddos-protection list -o table\n"
      "az monitor metrics list --resource <PUBLIC_IP_ID> --metric IfUnderDDoSAttack"),
    S("az-ddos-waf", "azure", "contain", ["ddos"], "reversible",
      "L7: rate-limit and geo rules on Front Door or Application Gateway WAF, in prevention mode.", ""),
    S("gcp-ddos-armor", "gcp", "contain", ["ddos"], "reversible",
      "L7: apply Cloud Armor Adaptive Protection's suggested rule if it alerted, then rate-based bans and geo or "
      "IP rules on the backend's security policy (preview first only if time allows). Managed Protection Plus "
      "subscribers can get Google's DDoS response support and bill protection.",
      "gcloud compute security-policies describe <POLICY>\n"
      "gcloud compute security-policies rules create 900 --security-policy=<POLICY> --expression='true' "
      "--action=rate-based-ban --rate-limit-threshold-count=300 --rate-limit-threshold-interval-sec=60 "
      "--ban-duration-sec=600 --conform-action=allow --exceed-action=deny-429 --enforce-on-key=IP"),

    # ================================================================ insider threat (cross-environment)
    S("insider-legal-auth", "any", "triage", ["insider"], "external",
      "STOP until Legal authorizes. Counsel (with HR) decides whether to investigate, at what tier: monitor only, "
      "reduce access without alerting, or full revocation. Record the decision and tier; every later insider "
      "step is refused by the tool until this is done. Counsel also checks the monitoring is lawful where the "
      "person works (employment, privacy and works-council rules) and that the person isn't a whistleblower "
      "making a protected report.",
      "python3 SKILL_DIR/scripts/ir.py step --id <ID> --step insider-legal-auth --status done --by <IR_LEAD> "
      "--approved-by <COUNSEL> --note 'tier: monitor|reduce|revoke; scope: <systems, window>'"),
    S("insider-need-to-know", "any", "triage", ["insider"], "read-only",
      "Keep the case to a named need-to-know group (IR lead, counsel, HR lead, and the account owner if needed). "
      "Don't use tickets, chat channels or shared drives the subject, their team or their manager can read; the "
      "subject must not be tipped off.", ""),
    S("insider-safety", "any", "triage", ["insider"], "external",
      "If there's any threat of violence or self-harm, people come before evidence: security and HR's threat "
      "management team, and law enforcement or emergency services if the threat is imminent.", ""),
    S("insider-hold", "any", "preserve", ["insider"], "additive",
      "Preserve under legal hold: the subject's activity logs for the full window, copied with checksums to an "
      "evidence store with Object Lock / retention lock that the subject can't reach. Evidence may be used in "
      "court: chain of custody on every item.", "", needs=["insider-legal-auth"]),
    S("insider-scope", "any", "scope", ["insider"], "read-only",
      "Investigate activity, not the person: what the subject's identities read, copied, shared, created or "
      "granted in the authorized window, compared with their job function. Bulk reads of sensitive data, access "
      "outside their role, self-granted permissions or keys, external sharing and personal-account transfers "
      "matter. Personal characteristics and lawful off-work behaviour are out of scope.",
      "python3 SKILL_DIR/scripts/ir.py sweep --id <ID> --input <EXPORTED_LOGS>   # self-escalation, bulk reads",
      needs=["insider-legal-auth"]),
    S("insider-evidence-only", "any", "notify", ["insider"], "read-only",
      "Hand Legal and HR a factual evidence report (what, when, from which identity, with log references). The "
      "IR team doesn't interview or confront the subject, recommend discipline, or decide on referral to law "
      "enforcement; those are Legal and HR decisions.",
      "python3 SKILL_DIR/scripts/ir.py report --id <ID> --out <PATH>", needs=["insider-legal-auth"]),
    S("insider-offboard", "any", "eradicate", ["insider"], "irreversible",
      "When Legal authorizes revocation (often timed with HR's conversation): disable every identity at once, "
      "including SSO, cloud, VPN, SaaS, source control, shared and service accounts the person knew the secrets "
      "for, then rotate those secrets. Check for access they created for later: keys, tokens, OAuth apps, "
      "forwarding rules, SSH keys, scheduled jobs.", "", needs=["insider-legal-auth", "insider-hold"]),
    S("aws-insider-monitor", "aws", "scope", ["insider"], "additive",
      "Monitor-only tier: add S3 data events for the buckets the subject reaches and a metric filter and alarm "
      "on their principal's activity, without changing their access.",
      "aws cloudtrail put-event-selectors --trail-name <TRAIL> --advanced-event-selectors '[{\"Name\":\"IR-<ID>\","
      "\"FieldSelectors\":[{\"Field\":\"eventCategory\",\"Equals\":[\"Data\"]},{\"Field\":\"resources.type\","
      "\"Equals\":[\"AWS::S3::Object\"]},{\"Field\":\"resources.ARN\",\"StartsWith\":[\"arn:aws:s3:::<BUCKET>/\"]}]}]'\n"
      "aws logs put-metric-filter --log-group-name <CT_LOG_GROUP> --filter-name ir-<ID>-subject "
      "--filter-pattern '{ $.userIdentity.arn = \"*<SUBJECT>*\" }' --metric-transformations "
      "metricName=IR<ID>SubjectCalls,metricNamespace=IR,metricValue=1",
      "put-event-selectors replaces the trail's selectors: read them first and include the existing ones.",
      needs=["insider-legal-auth"]),
    S("aws-insider-reduce", "aws", "contain", ["insider"], "reversible",
      "Reduce-access tier: a permissions boundary removing sensitive data stores, bucket-policy denies for the "
      "subject's principal on the most sensitive buckets, and a VPC endpoint policy denying S3 calls to buckets "
      "in other accounts. Normal work continues.",
      "aws iam put-user-permissions-boundary --user-name <SUBJECT> --permissions-boundary <BOUNDARY_ARN>",
      "A custom boundary is IAM-admin work: the IR-Containment role from iac/ may only set IR-DenyAll as a "
      "boundary. Run this through break-glass.", needs=["insider-legal-auth", "aws-iam-snapshot"]),
    S("aws-insider-revoke", "aws", "contain", ["insider"], "reversible",
      "Revocation tier: attach the deny-all policy to the subject's principal (immediate, all sessions), "
      "deactivate their access keys, and deny the roles they can assume. Remove the console password later, in "
      "eradication.",
      "aws iam attach-user-policy --user-name <SUBJECT> --policy-arn arn:aws:iam::aws:policy/AWSDenyAll\n"
      "aws iam list-access-keys --user-name <SUBJECT>\n"
      "aws iam update-access-key --user-name <SUBJECT> --access-key-id <AKID> --status Inactive",
      needs=["insider-legal-auth", "insider-hold"]),
    S("az-insider-scope", "azure", "scope", ["insider"], "read-only",
      "Use Microsoft Purview (Insider Risk Management, Audit, eDiscovery hold) for the subject's file, mail and "
      "SharePoint activity; Entra audit for self-granted roles or app credentials.", "",
      needs=["insider-legal-auth"]),
    S("gcp-insider-scope", "gcp", "scope", ["insider"], "read-only",
      "Pull the subject's audit-log activity (and Data Access logs if on) plus Workspace Drive, login and token "
      "audit events; check sharing to personal accounts and Takeout use.",
      "gcloud logging read 'protoPayload.authenticationInfo.principalEmail=\"<SUBJECT_EMAIL>\" AND "
      "timestamp>=\"<ISO>\"' --organization=<ORG_ID> --format=json > subject-audit.json",
      needs=["insider-legal-auth"]),
    S("gh-insider-scope", "github", "scope", ["insider"], "read-only",
      "Check the subject's source-control activity: clones of repos outside their work, forks to personal "
      "accounts, new personal access tokens and deploy keys, visibility changes.",
      "gh api '/orgs/<GH_ORG>/audit-log?phrase=actor:<LOGIN>+created:>=<DATE>' --paginate",
      needs=["insider-legal-auth"]),

]

STEPS += [

    # ================================================================ business email compromise (any + mail platforms)
    S("bec-wire-recall", "any", "triage", ["bec"], "external",
      "If money already went out: call the sending bank's fraud desk now and ask for a recall for fraud (SWIFT "
      "or Fedwire recall) and a Hold Harmless Letter / Letter of Indemnity. Then file at ic3.gov with every "
      "banking field filled in, which feeds the FBI's Financial Fraud Kill Chain; for a large wire also call the "
      "local FBI field office.",
      "python3 SKILL_DIR/scripts/ir.py first-hour --id <ID>   # prints the bank fraud desk from the Day-0 profile",
      "Hours matter: funds are frozen only while they are still in the receiving account. Have ready: sending and "
      "receiving bank names, SWIFT/BIC and ABA routing numbers, beneficiary account number and name, amount, "
      "transaction reference and exact time. The IC approves the call; don't wait on counsel to call your own "
      "bank, loop them in parallel. The 72-hour window often quoted for the international kill chain is [VERIFY] "
      "with the bank and FBI."),
    S("bec-payment-freeze", "any", "triage", ["bec"], "reversible",
      "Tell accounts payable, payroll and treasury now: hold every pending wire and every vendor or employee "
      "bank-detail change from the last 30 days until it's confirmed by phone to a number already on file (not "
      "one from the email).", "",
      "Attackers send follow-up 'updated details' emails and reply in existing threads. Warn finance by phone or "
      "the out-of-band channel, not by email from the compromised domain."),
    S("bec-lookalike", "any", "scope", ["bec"], "read-only",
      "Check how the fraudulent mail reached its targets: from the real mailbox (account takeover), a lookalike "
      "domain, or a spoofed display name. Read the full headers: From vs Reply-To, Return-Path, the sending IP, "
      "and SPF/DKIM/DMARC results. Note lookalike domains for takedown and blocking.", "",
      "A lookalike-domain fraud with no account takeover is still BEC, but containment moves to blocking and "
      "takedown, and customers need the warning just the same."),
    S("az-bec-hunt", "azure", "scope", ["bec"], "read-only",
      "Exchange Online: list every way mail is being redirected or read (inbox rules including hidden ones, "
      "forwarding, delegates and SendAs, transport rules), then find what the attacker sent and to whom. Save each "
      "output to the evidence folder before anyone changes anything.",
      "Connect-ExchangeOnline -Organization <TENANT_DOMAIN>\n"
      "Get-InboxRule -Mailbox <UPN> -IncludeHidden | fl Name,Enabled,From,SubjectContainsWords,ForwardTo,RedirectTo,ForwardAsAttachmentTo,MoveToFolder,DeleteMessage,MarkAsRead\n"
      "Get-Mailbox <UPN> | fl ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward,GrantSendOnBehalfTo\n"
      "Get-MailboxPermission <UPN> | ? { $_.User -notlike 'NT AUTHORITY*' }\n"
      "Get-RecipientPermission <UPN>\n"
      "Get-TransportRule | fl Name,State,WhenChanged,RedirectMessageTo,BlindCopyTo,AddToRecipients,SetSCL\n"
      "Get-MessageTraceV2 -SenderAddress <UPN> -StartDate <ISO> -EndDate <ISO>\n"
      "Search-UnifiedAuditLog -StartDate <ISO> -EndDate <ISO> -UserIds <UPN> -ResultSize 5000 -Operations "
      "New-InboxRule,Set-InboxRule,UpdateInboxRules,Set-Mailbox,Add-MailboxPermission,Add-RecipientPermission,Send,SendAs,SendOnBehalf,MailItemsAccessed,HardDelete,SoftDelete",
      "Also look in Sent Items, Deleted Items and Recoverable Items for fraudulent payment instructions sent to "
      "customers or vendors (Purview content search), and check for new MFA methods and OAuth consents "
      "(az-audit-hunt, az-app-review). Rules that move mail to RSS Subscriptions, Notes or Junk, or delete "
      "replies from a vendor, are the classic BEC tell (Microsoft)."),
    S("az-bec-contain", "azure", "contain", ["bec"], "reversible",
      "Cut the attacker's mail paths after saving the az-bec-hunt output: disable the rules and forwarding "
      "(az-inbox-disable), remove delegates and SendAs grants nobody approved, and disable rogue transport rules.",
      "Remove-MailboxPermission <UPN> -User <DELEGATE> -AccessRights FullAccess -Confirm:$false\n"
      "Remove-RecipientPermission <UPN> -Trustee <DELEGATE> -AccessRights SendAs -Confirm:$false\n"
      "Disable-TransportRule -Identity '<RULE>'",
      "Each is reversible by re-adding it, which is why the hunt output must be saved first.",
      needs=["az-bec-hunt"]),
    S("gcp-bec-hunt", "gcp", "scope", ["bec"], "read-only",
      "Google Workspace: check the user's Gmail forwarding, filters, delegates, send-as addresses, POP/IMAP and "
      "OAuth tokens, then search what they sent. Admin console > Reporting > Audit and investigation: Gmail log "
      "events (messages sent to outside recipients in the window), Admin log events (forwarding or delegation set "
      "by an admin), User log events (logins, 2SV changes) and Drive log events (external shares and downloads).",
      "# GAM is a third-party open-source CLI; the Admin console pages above show the same settings.\n"
      "gam user <EMAIL> show forward\n"
      "gam user <EMAIL> show filters\n"
      "gam user <EMAIL> show delegates\n"
      "gam user <EMAIL> show sendas\n"
      "gam user <EMAIL> show tokens",
      "Gmail routing rules set at the org level (Apps > Google Workspace > Gmail > Routing) can redirect mail "
      "for everyone. Check them too.", run_in="Terminal with GAM authorized for the domain, or the Admin console"),
    S("gcp-bec-contain", "gcp", "contain", ["bec"], "reversible",
      "After saving the gcp-bec-hunt output: turn off forwarding, remove delegates nobody approved, sign the user "
      "out of all sessions and reset sign-in cookies (Admin console > Users > the user > Security), and revoke "
      "OAuth tokens for apps you don't recognise.",
      "gam user <EMAIL> forward off\n"
      "gam user <EMAIL> delete delegate <DELEGATE>\n"
      "gam user <EMAIL> signout",
      "Delete malicious filters only after exporting them; a deleted filter is evidence gone.",
      needs=["gcp-bec-hunt"], run_in="Terminal with GAM authorized for the domain, or the Admin console"),
    S("bec-warn-contacts", "any", "notify", ["bec"], "external",
      "Warn customers and vendors who received fraudulent instructions: by phone to known numbers, with what to "
      "ignore and how to verify. Counsel decides whether mailbox access is a reportable breach (mailboxes hold "
      "personal data).", "",
      "Message trace and Gmail log events from the hunt give the recipient list."),
    S("bec-harden", "any", "recover", ["bec"], "reversible",
      "Make the next attempt fail: call-back verification for any payment or bank-detail change, block external "
      "auto-forwarding by default, DMARC at p=reject, external-sender banners, phishing-resistant MFA for finance "
      "and executives, and lookalike-domain monitoring.", ""),

    # ================================================================ ransomware: backup systems
    S("any-backup-protect", "any", "preserve", ["ransomware"], "reversible",
      "Protect the backups before anything else: operators look for them first. For each backup platform (Veeam, "
      "Rubrik, Cohesity, Commvault, Datto, Druva, Acronis, or cloud backup): from a clean device, check the console "
      "audit log for deleted jobs, repositories, snapshots or retention changes; cut the backup server's "
      "management interface off from the domain network; rotate the console admin credentials and turn on MFA "
      "and any multi-person approval for deletes; and confirm an immutable or offline copy exists and when its "
      "last good point is.", "",
      "Don't restore yet, and don't let the backup software run a scheduled job over good copies with encrypted "
      "data. A backup server joined to the compromised domain, or using domain admin credentials, should be treated "
      "as compromised. Tell the MSP and the backup vendor's support team: most offer an incident line."),

    # ================================================================ okta
    S("okta-preserve-logs", "okta", "preserve", ALL, "read-only",
      "Export the Okta System Log for the window now (the API keeps about 90 days). Use a read-only admin or an "
      "API service app with okta.logs.read, and follow the Link: rel=\"next\" header until it stops.",
      "curl -sS -D headers.txt -H \"Authorization: SSWS $OKTA_API_TOKEN\" -H 'Accept: application/json' "
      "\"https://<OKTA_ORG>/api/v1/logs?since=<ISO>&limit=1000\" > okta-syslog-001.json\n"
      "grep -i '^link:.*rel=\"next\"' headers.txt   # fetch that URL into okta-syslog-002.json, and so on",
      "Then `ir.py sweep --input okta-syslog-*.json` runs the okta-* rules (spray, admin changes, machine speed)."),
    S("okta-admin-snapshot", "okta", "preserve", ALL, "read-only",
      "Snapshot the configuration attackers change: who holds admin roles, identity providers, sign-on and "
      "authentication policies, network zones, API tokens and authorization servers.",
      "for P in iam/assignees/users idps 'policies?type=OKTA_SIGN_ON' 'policies?type=ACCESS_POLICY' zones api-tokens authorizationServers; do\n"
      "  curl -sS -H \"Authorization: SSWS $OKTA_API_TOKEN\" \"https://<OKTA_ORG>/api/v1/$P\" > \"okta-$(echo $P | tr '/?=' '___').json\"\n"
      "done"),
    S("okta-hunt", "okta", "scope", ["credential-compromise", "artex", "insider", "bec"], "read-only",
      "Hunt in the System Log: sign-ins and MFA events for the suspect user (new devices, countries, ASNs), "
      "admin role grants, new API tokens, new or changed identity providers and routing rules, policy and network "
      "zone changes, MFA factor resets, and help-desk password or factor resets just before a takeover.",
      "eventType eq \"user.session.start\" and actor.alternateId eq \"<USER>\"\n"
      "eventType sw \"system.api_token\" or eventType sw \"system.idp.lifecycle\" or eventType eq \"user.account.privilege.grant\"\n"
      "eventType eq \"user.mfa.factor.reset_all\" or eventType eq \"user.account.reset_password\"",
      "A help-desk reset of a password or factors followed by an admin sign-in from a new device is the "
      "social-engineering takeover pattern.",
      run_in="Okta Admin Console > Reports > System Log (Advanced filters box), or the filter= parameter of /api/v1/logs"),
    S("okta-clear-sessions", "okta", "contain", ["credential-compromise", "artex", "bec", "malware"], "reversible",
      "Revoke every Okta session for the compromised user, and their OIDC/OAuth tokens. Then revoke sessions in "
      "the apps themselves (Microsoft 365, Google, AWS IAM Identity Center, Salesforce): Okta's revocation "
      "doesn't end sessions apps created on their own.",
      "curl -sS -X DELETE -H \"Authorization: SSWS $OKTA_API_TOKEN\" "
      "\"https://<OKTA_ORG>/api/v1/users/<OKTA_USER_ID>/sessions?oauthTokens=true\"",
      "Needs okta.users.manage. With oauthTokens=true it also revokes refresh and access tokens (Okta API docs).",
      needs=["okta-preserve-logs"]),
    S("okta-suspend-user", "okta", "contain", ["credential-compromise", "artex", "bec", "insider"], "reversible",
      "Suspend the compromised user (reversible with unsuspend) while you investigate.",
      "curl -sS -X POST -H \"Authorization: SSWS $OKTA_API_TOKEN\" "
      "\"https://<OKTA_ORG>/api/v1/users/<OKTA_USER_ID>/lifecycle/suspend\""),
    S("okta-revoke-api-token", "okta", "contain", ["credential-compromise", "artex", "supply-chain"], "irreversible",
      "Revoke API tokens the attacker created, or that belonged to a compromised admin: a token acts with its "
      "creator's admin rights until revoked.",
      "curl -sS -X DELETE -H \"Authorization: SSWS $OKTA_API_TOKEN\" \"https://<OKTA_ORG>/api/v1/api-tokens/<TOKEN_ID>\"",
      "Integrations using a legitimate token break; record which ones so they can be reissued.",
      needs=["okta-admin-snapshot"]),
    S("okta-remove-persistence", "okta", "eradicate", ["credential-compromise", "artex", "supply-chain"],
      "irreversible",
      "Remove what the attacker added: admin role assignments, identity providers and routing rules that send "
      "users to an attacker IdP, policy and zone changes, enrolled factors on the victim account, and OAuth "
      "apps. Compare against okta-admin-snapshot and confirm each with its owner.", "",
      needs=["okta-admin-snapshot"]),
    S("okta-reset-factors", "okta", "eradicate", ["credential-compromise", "artex", "bec"], "irreversible",
      "Reset the user's password and MFA factors after verifying their identity out of band (video call with ID, "
      "or a manager in person), then re-enroll phishing-resistant factors.",
      "curl -sS -X POST -H \"Authorization: SSWS $OKTA_API_TOKEN\" "
      "\"https://<OKTA_ORG>/api/v1/users/<OKTA_USER_ID>/lifecycle/reset_factors\"",
      "Help desks are a target: never reset factors on the strength of a phone call alone.",
      needs=["okta-preserve-logs"]),
    S("okta-harden", "okta", "recover", ALL, "reversible",
      "Phishing-resistant authenticators (FIDO2 / Okta FastPass) for every admin, admin console session binding, "
      "protected actions for high-risk admin changes, API tokens restricted to a network zone, and alerts on the "
      "okta-* sweep rules' event types.", ""),

    # ================================================================ macos
    S("mac-volatile", "macos", "preserve", ["malware", "credential-compromise", "artex", "bec", "insider"],
      "read-only",
      "Capture live state, read-only, to external media or the evidence share: processes, connections, launch "
      "agents and daemons, background items, configuration profiles, recent logins. Then a unified-log archive.",
      "OUT=/Volumes/<USB>/<HOST>-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p \"$OUT\"\n"
      "ps auxww > \"$OUT/ps.txt\"; sudo lsof -nP -i > \"$OUT/net.txt\"\n"
      "sudo launchctl list > \"$OUT/launchctl.txt\"\n"
      "ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons > \"$OUT/launch-plists.txt\" 2>&1\n"
      "sudo sfltool dumpbtm > \"$OUT/background-items.txt\"\n"
      "sudo profiles show -all > \"$OUT/profiles.txt\" 2>&1\n"
      "last -50 > \"$OUT/last.txt\"\n"
      "sudo log collect --last 3d --output \"$OUT/unified.logarchive\"\n"
      "shasum -a 256 \"$OUT\"/*.txt > \"$OUT.sha256\"",
      "Don't log in as the user or open their browser: that changes what you're looking at. If the EDR offers "
      "live response or a collection package, use it instead."),
    S("mac-isolate", "macos", "contain", ["malware", "credential-compromise", "artex", "ransomware"], "reversible",
      "Network-contain the Mac from the EDR console (CrowdStrike: Network contain; SentinelOne: Disconnect from "
      "network; Microsoft Defender: Isolate device; Jamf Protect or the MDM if that's what you have). Keep it "
      "powered on.", "", needs=["mac-volatile"]),
    S("mac-stealer-scope", "macos", "scope", ["malware", "credential-compromise", "bec"], "read-only",
      "Assume an info-stealer took everything the user could reach: browser cookies and saved passwords (live SSO, "
      "Microsoft 365, Google, Okta and AWS console sessions), ~/.aws, ~/.ssh, ~/.kube/config, ~/.config/gcloud, "
      "~/.azure, .npmrc, .git-credentials, password-manager exports, and crypto wallets. Look for the fake "
      "password prompt that stealers use to unlock the Keychain.",
      "ls -la ~/.aws ~/.ssh ~/.kube ~/.config/gcloud ~/.azure ~/.npmrc ~/.git-credentials 2>/dev/null\n"
      "log show --last 7d --predicate 'process == \"osascript\"' --style syslog | grep -i -E 'password|dialog' | head -50",
      "The browser cookies are why session revocation (okta-clear-sessions, az-revoke-user, gcp-user-tokens) "
      "matters more than a password reset: a stolen session survives the reset."),
    S("mac-rotate", "macos", "eradicate", ["malware", "credential-compromise", "bec"], "irreversible",
      "Rotate everything mac-stealer-scope listed: revoke sessions at every IdP and SaaS app, rotate cloud keys, "
      "SSH keys, tokens and personal access tokens, and move off any crypto wallet on the device.", "",
      needs=["mac-volatile|mac-stealer-scope"]),
    S("mac-reimage", "macos", "eradicate", ["malware", "artex", "ransomware"], "irreversible",
      "Erase and reinstall through the MDM (Jamf, Kandji, Intune: Erase device) after the evidence is captured, "
      "then restore user data only from before the infection, scanned.", "", needs=["mac-volatile"]),
    S("mac-harden", "macos", "recover", ["malware", "credential-compromise"], "reversible",
      "Block unsigned or unnotarized apps through MDM, remove local admin from daily accounts, alert on new "
      "LaunchAgents and background items, and keep EDR in prevention mode.", ""),
]

_IDS = [s["id"] for s in STEPS]
assert len(_IDS) == len(set(_IDS)), "duplicate step id"


def expand_types(types):
    out, todo = [], list(types)
    while todo:
        t = todo.pop(0)
        if t not in out:
            out.append(t)
            todo += IMPLIES.get(t, [])
    return out


def need_ids(step):
    return [n for need in step["needs"] for n in need.split("|")]


def select(envs, types):
    envs = set(envs) | {"any"}
    types = set(expand_types(types))
    return [s for s in STEPS if s["env"] in envs and (s["types"] == ALL or types & set(s["types"]))]


# ---------------------------------------------------------------- what outside responders will ask for
# Each item: (what, why it matters to them, plan steps that produce it). Used by `ir.py handoff` to show what's
# ready and what's missing when an IR firm, a vendor or a cloud provider's team engages.

HANDOFF = {
    "any": [
        ("Incident summary: what was noticed, when (UTC), by whom, current severity and scope",
         "First thing every responder asks for; saves the first call", ["any-declare"]),
        ("Timeline of observations, decisions and actions so far, with who approved each change",
         "Tells them what the environment looked like before you touched it", ["any-timeline"]),
        ("Network diagram and asset list for the affected systems, with owners",
         "Scoping and access requests go faster", []),
        ("Sweep results over exported logs, with the log files themselves",
         "Their tooling re-runs on the raw logs; the findings show where to start", ["any-sweep"]),
        ("Out-of-band contact details for the IC, counsel and system owners",
         "Corporate email/chat may be compromised", ["any-oob"]),
    ],
    "aws": [
        ("CloudTrail for every region and account in scope, copied to a separate locked bucket",
         "AWS CIRT and IR firms reconstruct everything from it; lookup-events only covers 90 days",
         ["aws-trail-export"]),
        ("IAM snapshot and credential report", "Shows what existed before containment changed it",
         ["aws-iam-snapshot"]),
        ("EBS snapshots of affected instances (tagged with the case id), and memory images if taken",
         "Host forensics", ["aws-snapshot", "aws-snapshot-lock"]),
        ("GuardDuty and Security Hub findings export", "Their starting leads", ["aws-guardduty"]),
        ("VPC Flow Logs, ALB/CloudFront/WAF logs, S3 data events or access logs for the window",
         "Exfiltration volume and C2", ["aws-s3-scope"]),
        ("Read-only access for the responders: the IR investigator role, or AWS Security Incident Response "
         "containment + triage roles (StackSet) if you subscribe",
         "Lets them work in the console without your admin credentials", ["aws-ir-role"]),
    ],
    "azure": [
        ("Entra sign-in (all four types) and audit logs, and the M365 Unified Audit Log, exported for the window",
         "Short default retention; Microsoft IR asks for these first", ["az-preserve-logs"]),
        ("Snapshot of app registrations, service principals and credentials, consent grants, roles, "
         "Conditional Access", "Shows attacker-added persistence before cleanup", ["az-snapshot-config"]),
        ("Defender XDR incidents and alerts; Graph activity logs if enabled", "Their starting leads", []),
    ],
    "gcp": [
        ("Cloud Audit Logs export (Admin Activity, Data Access if on) and the org-level sink to the evidence "
         "bucket", "30-day buckets roll over", ["gcp-preserve-logs"]),
        ("IAM policy snapshot (search-all-iam-policies) and service account / key list",
         "Shows the attacker's bindings and keys", ["gcp-iam-snapshot"]),
        ("Disk snapshots of affected VMs, labelled with the case id", "Host forensics", ["gcp-disk-snapshot"]),
        ("SCC findings and Workspace / Cloud Identity audit (login, token, admin)", "Their starting leads",
         ["gcp-scc", "gcp-workspace-hunt"]),
    ],
    "kubernetes": [
        ("Control-plane audit log, workload and RBAC dumps, previous container logs", "Pods vanish",
         ["k8s-preserve"]),
    ],
    "linux": [
        ("Volatile capture (processes, connections, users) and a memory image, then a disk image",
         "Implants and keys live in memory", ["lx-volatile"]),
    ],
    "windows": [
        ("Triage image (KAPE / Velociraptor / EDR live response): event logs, prefetch, amcache, registry, "
         "process list with command lines", "Standard first collection for Windows IR", ["win-volatile"]),
        ("EDR alert and timeline export for affected hosts", "Their starting leads", []),
    ],
    "github": [
        ("Org audit log export and mirror clones of affected repos", "History can be force-pushed over",
         ["gh-preserve"]),
        ("Secret scanning alerts, with which secrets were revoked at the issuer and when", "Scoping", ["gh-secret-scan"]),
    ],
    "web": [
        ("Web server, application, WAF/CDN and load balancer logs for the window", "The attack is usually all there",
         ["web-logs"]),
        ("Copies and hashes of any web shells found, before removal", "Malware analysis and IOCs",
         ["web-quarantine-shells"]),
    ],
    "okta": [
        ("Okta System Log export for the window (all pages), plus the admin, IdP, policy, zone and API-token "
         "snapshot", "The API keeps about 90 days; the snapshot shows what the attacker changed",
         ["okta-preserve-logs", "okta-admin-snapshot"]),
    ],
    "macos": [
        ("Live-state capture and unified-log archive from each affected Mac, or the EDR's collection package",
         "Persistence and stealer activity", ["mac-volatile"]),
        ("List of credentials and sessions that were on the device, and which have been revoked",
         "Scoping what the stealer can still use", ["mac-stealer-scope"]),
    ],
    "network": [
        ("Vendor case number (TAC / CSP / JTAC) and the vendor's forensic collection output",
         "The vendor analyses it; collection must match their procedure",
         ["net-vendor", "net-collect-cisco", "net-collect-panw", "net-collect-juniper", "net-collect-fortinet"]),
        ("Off-device syslog, AAA command accounting, NetFlow and VPN session logs", "Local logs may be wiped",
         ["net-offbox"]),
        ("Running config, the last known-good config, and their diff", "Shows attacker changes", ["net-config-diff"]),
        ("Exact platform, model, serial, software version and image hash verification result",
         "Matches against advisories and known-good hashes", ["net-advisory", "net-collect-cisco"]),
    ],
}
