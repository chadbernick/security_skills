# Incident response as code

Templates for the parts of a response that should exist **before** an incident, plus the containment changes you may want to make **as reviewed code** during one. The skill never runs them. `ir.py iac --target <t> --out <dir>` copies a template into a directory you choose, where you review it and apply it through your normal pipeline.

| Target | What it is |
| --- | --- |
| `aws-terraform` (`terraform/aws/`) | One account: evidence bucket (versioning, KMS, Object Lock, public access blocked), MFA-gated `IR-Investigator` and `IR-Containment` roles, a ready-to-attach `IR-DenyAll` policy, empty isolation security groups, EventBridge alerts for logging tampering, root use and IAM persistence (`modules/alerts`, one instance per Region), and variable-driven containment |
| `aws-cloudformation` (`cloudformation/ir-readiness-roles.yaml`) | The investigator role, containment role and deny-all policy, built for deployment across an Organization as a **StackSet** (service-managed permissions, target the organization, one Region because IAM is global) |
| `gcp-terraform` (`terraform/gcp/`) | Organization: evidence bucket (uniform access, public access prevention, versioning, retention policy), an org-level sink exporting audit and VPC flow logs to it, priority-0 quarantine firewall rules on the `ir-quarantine` tag, an optional pre-staged responder group with org-level read-only roles, and an optional IAM deny policy for compromised service accounts |
| `azure-terraform` (`terraform/azure/`) | One subscription and its Entra ID tenant: Log Analytics workspace, separate evidence and log-archive storage accounts with immutability, Entra ID and Activity Log diagnostic settings, optional Key Vault audit logging, and an optional pre-staged read-only responder group |

What has been checked: each Terraform module passes `terraform init -backend=false`, `terraform validate` and `terraform fmt -check` with Terraform 1.9 (resolved providers at validation time: aws 6.75, google 8.12, azurerm 4.81, azuread 3.10), and `terraform test` plans with mocked providers confirmed the variable logic (network parsing, preconditions, optional resources, per-Region alert rules). The CloudFormation template passes `cfn-lint`. None of them has been applied to a real account, so nothing here proves the cloud APIs accept every setting: plan and apply in a sandbox account first.

## How the parts fit

- **Readiness (deploy now).** The response steps that destroy evidence when improvised at 3 a.m. need things that already exist: a locked place to put evidence, roles responders can assume with MFA, a deny-all policy to attach, isolation groups, logs that are actually being kept, and alerts on the API calls attackers use to blind you. The `aws-ir-role`, `aws-trail-export`, `aws-isolate-ec2`, `aws-deny-user`, `gcp-preserve-logs`, `gcp-isolate-vm` and `az-preserve-logs` plan steps all assume these exist.
- **Containment as code (during an incident).** The Terraform variables `contain_user_names`, `contain_role_names`, `revoke_role_sessions_before` and `blocked_cidrs` (AWS) and `contain_service_accounts` (GCP) default to empty. Containing a principal means adding it to the list in a pull request. The incident commander reads the `terraform plan`, and an apply makes the change. Removing the entry reverses it. Record the change in the case: `ir.py step --id <ID> --step aws-deny-user --status done --approved-by <IC> --note "PR #123"`.
- **When speed matters more than review** (an active P1), the CLI commands in the plan are faster. Afterwards, bring the state back into code so Terraform doesn't revert the containment on its next apply, or remove it deliberately.

## The AWS containment role

`IR-Containment` is the same in the Terraform module and the CloudFormation template. It can make the reversible changes the plan's containment steps need, and its IAM permissions are deliberately narrow:

- **Attach and detach only the deny-all policies.** `iam:Attach*Policy` and `iam:Detach*Policy` for users, roles and groups are allowed only when the policy is `IR-DenyAll` or AWS's `AWSDenyAll`. The role can't attach `AdministratorAccess` or any other policy.
- **Permissions boundaries only to a deny-all policy.** `iam:PutUserPermissionsBoundary` and `iam:PutRolePermissionsBoundary` are allowed only with one of the two deny-all policies as the boundary. Removing a boundary isn't granted, so lifting it goes through the pipeline or the break-glass path.
- **No policy content writes.** No `PutUserPolicy`, `PutRolePolicy`, `UpdateAssumeRolePolicy`, `CreatePolicy`, `CreatePolicyVersion` or `SetDefaultPolicyVersion`. Attaching a deny-all policy already cuts off sessions issued earlier, because IAM evaluates policies on every request, so session revocation doesn't need an inline policy.
- **The IR roles are protected.** A `ProtectIRRoles` statement denies every IAM action on `role/<prefix>-*` and on the `IR-DenyAll` policy, so a containment session can't change the IR roles or rewrite the deny-all policy.
- **`NeverDestroy` stays.** An explicit deny on terminate, delete and log-disabling actions (instances, snapshots, volumes, users, roles, access keys, login profiles, buckets and objects, KMS key deletion and disabling, CloudTrail, GuardDuty, Security Hub, Config, flow logs, log groups, backups, network ACL entries) holds even if someone attaches a broader policy to the role later. Irreversible eradication runs under a separate, more privileged break-glass path with a named approver, the same rule the plan enforces.
- **What it can do otherwise:** deactivate access keys; build and swap isolation security groups and revoke their rules; add or replace network ACL entries; change instance metadata options and detach instance profiles; detach, standby or suspend Auto Scaling; throttle API Gateway stages and disable API keys; disable and sign out Cognito users; block S3 public access; cancel KMS key deletion; update WAF rules and IP sets; take and lock snapshots; tag. It is not granted `ec2:AuthorizeSecurityGroupIngress` or `Egress`.

Any IAM write is security-sensitive, even this narrow set: the role can lock any user or role in the account out with a deny-all policy. Some of its non-IAM permissions can also loosen things (`ModifyInstanceAttribute` can change a stopped instance's user data, `PutBucketPublicAccessBlock` and `UpdateWebACL` can relax as well as tighten, and network ACL entries can allow as well as deny). Keep it MFA-gated, trusted only from your IR identity, and treat it as break-glass: alert on every `AssumeRole` into it.

Plan steps that need more than this role allows:

- `aws-revoke-sessions` (the `AWSRevokeOlderSessions` inline policy), `aws-trust-restrict` (`update-assume-role-policy`), `aws-insider-revoke` (an inline deny-all policy) and `aws-insider-reduce` (a custom permissions boundary) write policy content. Attach `IR-DenyAll` with this role instead where that fits, or run them through the pipeline or the break-glass path.
- In Terraform, `revoke_role_sessions_before` still creates the `AWSRevokeOlderSessions` inline policy with an `aws:TokenIssueTime` condition. That is applied by the pipeline's own deploy identity, not by `IR-Containment`, so the change goes through review like any other.

## AWS alerts in every Region

EventBridge rules only see events delivered to their own Region. IAM and Organizations are global services whose events reach EventBridge only in us-east-1. Everything else (EC2, KMS, GuardDuty, Backup, CloudTrail, Config, Security Hub, root API use) arrives in the Region where it happened. Console sign-in is also regional: root sign-ins are recorded in us-east-1, us-east-2 or us-west-2, and IAM user sign-ins can land in other Regions depending on the endpoint.

The alert rules therefore live in `modules/alerts`, which has two rules:

- a **global-service rule** (IAM persistence and privilege escalation, MFA removal, `LeaveOrganization`, root use of IAM), created when `enable_global_service_rules = true`;
- a **regional rule** (logging and detection tampering, key and backup destruction, root API use and root console sign-in), created in every instance.

The root module calls it once in its own Region with `enable_global_service_rules` (default `true`). Apply the root module in us-east-1 and keep it `true` there. If you apply it elsewhere, set it to `false` and add a us-east-1 instance of the module; a `check` block warns if the global rule is created outside us-east-1. Then add one instance per other Region you use, including us-east-2 and us-west-2 for root sign-in:

```hcl
provider "aws" {
  alias  = "eu_west_1"
  region = "eu-west-1"
}

module "ir_alerts_eu_west_1" {
  source                      = "./modules/alerts"
  providers                   = { aws = aws.eu_west_1 }
  name_prefix                 = "IR"
  alert_emails                = ["ir@example.com"]
  enable_global_service_rules = false
}
```

Each instance creates its own SNS topic, and each email subscriber must confirm once per Region. EventBridge receives "AWS API Call via CloudTrail" events only while a CloudTrail trail is logging management events in that account and Region (an organization or multi-Region trail covers this). This module doesn't create the trail.

## GCP responder group

Set `responder_group` to a Google group email (no `group:` prefix) to grant it, at the organization level, `roles/logging.viewer`, `roles/logging.privateLogViewer` (Data Access logs), `roles/iam.securityReviewer`, `roles/securitycenter.findingsViewer`, `roles/cloudasset.viewer` and `roles/browser`. All read-only. Leave it empty and nothing is bound. On the day, adding an outside responder to the group is the only change needed. Use `responder_members` separately for read access to the evidence bucket.

`quarantine_networks` accepts `projects/PROJECT/global/networks/NAME` or the full self-link, and rejects anything else at plan time. `contain_project_id` must be set when `contain_service_accounts` is non-empty; the plan fails otherwise.

## Azure

Entra ID and Azure keep little by default. Entra sign-in logs are kept 7 days on the Free tier and 30 days on P1/P2, and the subscription Activity Log 90 days. Microsoft Graph activity logs, Key Vault data-plane logs and storage access logs aren't collected at all until a diagnostic setting exists. Most Azure investigations stall on exactly these gaps, so the module creates the settings ahead of time:

- **Log Analytics workspace** (`log_retention_days`, default 365). Ingestion is billed per GB, and retention past the free period (31 days, 90 with Sentinel) is billed per GB per month. A busy tenant's sign-in logs can be several GB a day.
- **Evidence storage account** (`evidence_storage_account_name`) for evidence responders upload: blob versioning, blob and container soft delete, no public blobs, TLS 1.2 minimum, Shared Key access always off (only Entra ID identities can read or write), and a time-based immutability policy on the `evidence` container. Grant evidence collectors `Storage Blob Data Contributor` on that container.
- **Log-archive storage account** (`log_archive_storage_account_name`) that every diagnostic setting below writes to: the same versioning, soft delete, public-access and TLS settings, and a time-based immutability policy on every `insights-*` container Azure Monitor writes to. The log containers allow protected append writes so hourly log blobs can grow without becoming editable. It is a separate account because Azure Monitor archive delivery can fail or drop logs when Shared Key is disabled on the destination, so `log_archive_shared_access_key_enabled` defaults to `true`. Turn it off only after confirming in a sandbox that diagnostic delivery still works with it off (new blobs keep arriving in every `insights-*` container). The immutability policies stop key holders from changing or deleting archived logs either way.
- `lock_immutability_policy` applies to both accounts and mirrors the AWS Object Lock choice: unlocked (default) is like GOVERNANCE, and an admin can shorten or remove the policy; locked is like COMPLIANCE, and nobody can.
- **Permissions for whoever applies it.** The provider sets `storage_use_azuread = true`, so containers are created with Entra ID, not account keys. The identity running `terraform apply` needs `Storage Blob Data Contributor` (or `Storage Blob Data Owner`) on the resource group or subscription, on top of the rights to create the resources. Without it, the containers fail with a 403.
- **Entra ID diagnostic setting** (tenant-wide) to the workspace and the log-archive account: sign-in logs (interactive, non-interactive, service principal, managed identity), audit, provisioning, risky users, user and service principal risk events, and Graph activity logs. Creating it needs Global Administrator or Security Administrator. AuditLogs works on any tenant; sign-in, provisioning and Graph activity logs need Entra ID P1 or P2, and the risk categories need P2. Trim `entra_log_categories` to what the tenant is licensed for.
- **Activity Log diagnostic setting** for the subscription, to the same destinations.
- **Key Vault audit logs** (`AuditEvent`) for each ID in `key_vault_ids`.
- **Responder group** (optional). Set `responder_group_name` to create a role-assignable security group, or `responder_group_object_id` to use an existing role-assignable group. It gets Azure `Reader` and `Security Reader` on the subscription and the Entra `Security Reader` and `Global Reader` directory roles. Pre-stage this for your MSP or IR firm: granting directory roles needs a Privileged Role Administrator or Global Administrator, who may be unreachable or compromised during an incident, and an empty group costs nothing. Creating a role-assignable group needs the same roles.

Containment of Entra users, service principals and apps is **CLI-only**. Terraform can disable only service principals it manages, and importing a compromised one into state to flip `account_enabled` risks Terraform changing or deleting it later. Use the plan's `az-revoke-user`, `az-disable-sp`, `az-ca-block` and related `az-*` steps, and record them in the case.

## AWS Security Incident Response (the managed service)

If the organization subscribes, AWS's own containment roles let the service isolate EC2 instances, revoke IAM principal access and restrict S3 buckets, and optionally let its engineers run triage commands on instances through SSM. AWS publishes two CloudFormation templates for this, **containment-only** and **containment with EC2 triage**. Deploy one as a StackSet from the management account or a delegated administrator, with trusted access between StackSets and Organizations enabled. Use AWS's current template from the Security Incident Response user guide (*Deploy containment and EC2 Triage roles*) rather than a copy, because the service's permissions change. These roles complement the ones here: AWS's are for AWS's responders, and ours are for yours.

## Things to decide before you apply

- **Retention lock.** AWS Object Lock GOVERNANCE lets a privileged admin shorten retention, and COMPLIANCE means nobody can, not even root. GCP's `lock_retention` and Azure's `lock_immutability_policy` work the same way as COMPLIANCE once set. Lock only once counsel agrees on the period.
- **Where it lives.** Put the evidence store and log exports in a dedicated security account, project or subscription, not alongside workloads an attacker may control.
- **Who can assume the roles.** `ir_trusted_principal_arns` / `SecurityAccountId` should point at your IR team's identity, which itself requires MFA. An outside IR firm gets the investigator role (or the GCP and Azure responder groups) for the engagement and loses it afterwards.
- **Cost.** Log exports, Log Analytics retention, Object Lock and immutable retention, and VPC flow logs cost money. Size retention to your legal and regulatory needs.

Approach informed by Firefly's *Building incident response playbooks-as-code with Terraform* and AWS's StackSet guidance. All template code here is our own.
