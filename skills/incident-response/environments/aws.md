# Environment: AWS

Plan env: `aws`. Commands are in `IR plan --id <CASE>`. This file covers the judgement around them. Structure follows aws-samples/aws-incident-response-playbooks (NIST 800-61r3 aligned) and its triage guide.

## Get help early

- **AWS Customer Incident Response Team (CIRT):** open a Support case, category Security. It's available on every support plan, with no subscription needed.
- **AWS Security Incident Response:** if the org is subscribed, open a case there. It adds automated triage, case management and AWS responders.
- Both are `aws-cirt`.

## Work from a dedicated IR role

Use a role with broad read-only permissions plus only the containment actions the org authorizes. An AccessDenied from that role is intentional scoping, not an error to work around: log it and escalate (`aws-ir-role`). When one source is blocked, use an equivalent: LookupEvents denied means reading the trail's S3 files, GuardDuty denied means CloudTrail, Security Hub or Config. Pass `--region` on everything, because attackers use every region.

## What to export for `IR sweep`

**Export as JSON, not CSV.** The portal's Download button often defaults to CSV, and the sweep reads CSV as plain text: it gets indicator matching only, not the behavioural rules (spray, machine speed, permission mapping). In CloudTrail Event history, choose **Download events > Download as JSON**, or better, use the trail's S3 files.

| Source | How | Notes |
| --- | --- | --- |
| CloudTrail management events | Trail bucket (`AWSLogs/<acct>/CloudTrail/...json.gz`; point `IR sweep` at the folder, no need to gunzip) or `aws cloudtrail lookup-events` JSON | Lookup only covers 90 days, and only management events. Org trails sit in the log-archive account. |
| CloudTrail data events | Same bucket, if they were on | Needed to see S3 `GetObject` and Lambda invokes. Often off. If so, say "unknown". |
| S3 server access logs | Target bucket | The fallback for object reads when data events were off |
| VPC Flow Logs | CloudWatch or S3 | Egress volume, C2 and tunnels |
| ALB / CloudFront / WAF logs | S3 | Web layer. The sweep reads ALB logs as text today. Convert to combined log format for the behavioural rules. |
| GuardDuty / Security Hub findings | `aws-guardduty` JSON | Run the sweep on them as text for IOC hits |

## What ARTEX looks like in AWS (FBI)

- **Permission mapping:** bursts of `Client.DryRunOperation` and `AccessDenied` across many APIs from one principal, seconds apart (`aws-dryrun-mapping`, `aws-denied-enum`).
- **Footholds:** `RunInstances` with an instance profile carrying a high-value role, `AllocateAddress`, `ImportKeyPair`/`CreateKeyPair`, a `CreateVolume` of 100 GB or more for staging, and custom boot scripts (user data) on new instances that harvest data.
- **Persistence and escalation:** `CreateAccessKey`, `CreateLoginProfile`, policy attachments, and new roles with trust to an external account.
- **Credential theft:** IMDS through SSRF or XXE from a web app, which yields the instance role's credentials. GuardDuty's `InstanceCredentialExfiltration` findings catch those credentials being used outside AWS.
- **Collection:** `GetSecretValue` bursts and mass S3 reads.

## Traps

- **Changing a security group doesn't always cut existing connections.** Tracked connections can persist. Pair the isolation SG with a NACL, or use the EDR's isolation.
- **Don't terminate before you snapshot.** Turn on termination protection early (`aws-termination-protect`). Auto Scaling may replace an "unhealthy" isolated instance and destroy the evidence, so detach the instance or suspend the ASG processes.
- **Deleting a key loses the thread.** Deactivate it (`aws-deactivate-key`). Its id stays searchable in CloudTrail either way, but a deleted key can't be re-enabled if you've made a mistake.
- **Session revocation is per role.** `AWSRevokeOlderSessions` denies tokens issued before a timestamp. Legitimate workloads re-fetch credentials and keep working. The attacker's stolen STS token stops.
- **Root is always P1.** Root bypasses IAM policies, SCPs and permission boundaries. There should be no root access keys at all. A changed root password, MFA device or email means takeover: if you've lost root, AWS Support has to recover it, and only Support can help once the account has left the Organization or been closed (`aws-root-check`, `aws-root-lockdown`).
- **Temporary credentials hide their origin.** `ASIA*` keys are STS. Follow the AssumeRole chain back to the first principal, and treat cross-account AssumeRole from an account you don't own as P1. IMDSv1 (`HttpTokens=optional`) lets SSRF steal instance credentials (`aws-sts-trace`, `aws-imds-check`, `aws-trust-restrict`).
- **Detach from the Auto Scaling group before isolating,** or the group may terminate the "unhealthy" instance and the evidence with it (`aws-asg-detach`).
- **For ransomware, block the destructive calls rather than the whole account.** An SCP can deny KMS key deletion, backup and snapshot deletion, and lifecycle changes for everyone except the IR role. Lock EBS snapshots and copy RDS snapshots to the forensic account (`aws-ransom-scp`, `aws-snapshot-lock`). KMS key deletion has a waiting period of at least 7 days, so a scheduled deletion can still be cancelled.
- **For an exploited API, contain before you patch.** Block the source in WAF (or throttle the API Gateway stage, which affects every caller), and disable compromised API keys and Cognito users (`aws-waf-block`, `aws-api-creds`). Also check whether the attacker weakened WAF rules.
- **Cryptomining is the exception to "never terminate"** for instances the attacker launched. See the cryptomining playbook.
- **Verify the account before every write.** Run `aws sts get-caller-identity` first (`aws-whoami`). Responders working in the wrong account is a common incident-within-an-incident.
- **Costs:** snapshots, GuardDuty protection plans and log copies all cost money. Say so, and do them anyway for P1/P2.

## AI and agent workloads

If the compromised system is an agent on Amazon Bedrock AgentCore, also read the AgentCore playbooks in aws-samples/aws-incident-response-playbooks: identity and credential compromise, agent integrity (prompt injection, memory poisoning), authorization bypass (Cedar policy flipped to LOG_ONLY), tool abuse (Code Interpreter and Browser SSRF), and observability tampering. For agents in your own code, review the agent's tool permissions and prompt-injection paths (the optional `llm-app-hardening` companion skill automates this).
