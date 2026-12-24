# incident-response readiness for one AWS account, as code.
#
# Deploy BEFORE an incident, through your normal review and apply pipeline. Nothing here touches existing
# resources unless you list them in the containment variables, which all default to empty. A containment change
# is then a reviewed pull request, a `terraform plan` the incident commander reads, and an apply: auditable and
# reversible by removing the entry.
#
# What it creates:
#   - an evidence bucket: versioned, KMS-encrypted, Object Lock (governance by default), public access blocked
#   - IR roles: a read-only investigator role and a containment role, both requiring MFA to assume
#   - IR-DenyAll: a managed deny-everything policy, ready to attach (aws-deny-user, aws-insider-revoke)
#   - an empty isolation security group per listed VPC (aws-isolate-ec2)
#   - EventBridge alerts on logging tampering, root use and IAM persistence, to an SNS topic (./modules/alerts;
#     global-service rules belong in us-east-1, regional rules in every active Region)
#   - optional, variable-driven containment: deny-all on named users/roles, revoke a role's older sessions,
#     a WAF IP set of blocked CIDRs
#
# Pair with the official AWS Security Incident Response containment roles (StackSet, see ../../README.md) if
# you subscribe to that service.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# The principal running terraform (the role ARN, not the session ARN): always allowed to manage the bucket
# policy, so later applies don't lock themselves out.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  tags       = merge({ "ir:managed-by" = "incident-response" }, var.tags)
}

# ------------------------------------------------------------------ evidence store

resource "aws_kms_key" "evidence" {
  description             = "IR evidence bucket key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  tags                    = local.tags
}

resource "aws_s3_bucket" "evidence" {
  bucket              = var.evidence_bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = local.tags
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = var.evidence_lock_mode
      days = var.evidence_retention_days
    }
  }
  # Object Lock needs versioning; order the calls explicitly rather than relying on the bucket reference.
  depends_on = [aws_s3_bucket_versioning.evidence]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "OnlyEvidenceAdminsMayDeleteOrChangePolicy"
        Effect    = "Deny"
        Principal = "*"
        Action = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
        "s3:PutBucketObjectLockConfiguration", "s3:BypassGovernanceRetention"]
        Resource = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
        Condition = { StringNotLike = { "aws:PrincipalArn" = concat(
        [data.aws_iam_session_context.current.issuer_arn], var.evidence_admin_principal_arns) } }
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

# ------------------------------------------------------------------ IR roles

data "aws_iam_policy_document" "ir_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.ir_trusted_principal_arns
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "investigator" {
  name                 = "${var.name_prefix}-Investigator"
  description          = "IR read-only investigation (CloudTrail, GuardDuty, config, logs). MFA required."
  assume_role_policy   = data.aws_iam_policy_document.ir_trust.json
  max_session_duration = 14400
  tags                 = local.tags
}

resource "aws_iam_role_policy_attachment" "investigator_audit" {
  role       = aws_iam_role.investigator.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "investigator_readonly" {
  role       = aws_iam_role.investigator.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "investigator_evidence" {
  name = "WriteEvidence"
  role = aws_iam_role.investigator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
      Resource = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"] },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = aws_kms_key.evidence.arn },
      { Effect = "Allow", Action = ["ec2:CreateSnapshot", "ec2:CreateTags", "ec2:LockSnapshot"], Resource = "*" }
    ]
  })
}

resource "aws_iam_role" "containment" {
  name                 = "${var.name_prefix}-Containment"
  description          = "IR containment: the reversible steps in the incident-response plan. MFA required."
  assume_role_policy   = data.aws_iam_policy_document.ir_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

# The containment role may only make reversible changes, and any IAM write it can make is limited to attaching
# or detaching a deny-all policy (or setting one as a permissions boundary). It cannot write policy content,
# change trust policies, or touch the IR roles themselves, so it cannot be used to grant itself or anyone else
# more access. Attaching a deny-all policy also cuts off sessions already issued, because IAM evaluates
# policies on every request. Still treat it as break-glass: any IAM write is security-sensitive.
locals {
  deny_all_policy_arns = [aws_iam_policy.deny_all.arn, "arn:${local.partition}:iam::aws:policy/AWSDenyAll"]
}

resource "aws_iam_role_policy" "containment" {
  name = "ReversibleContainment"
  role = aws_iam_role.containment.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "IdentityRead", Effect = "Allow", Resource = "*", Action = ["iam:Get*", "iam:List*"] },
      { Sid = "DeactivateAccessKeys", Effect = "Allow", Resource = "*", Action = ["iam:UpdateAccessKey"] },
      { Sid = "AttachDenyAllOnly", Effect = "Allow", Resource = "*",
        Action = ["iam:AttachUserPolicy", "iam:DetachUserPolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
        "iam:AttachGroupPolicy", "iam:DetachGroupPolicy"],
      Condition = { ArnEquals = { "iam:PolicyARN" = local.deny_all_policy_arns } } },
      { Sid    = "DenyAllBoundaryOnly", Effect = "Allow", Resource = "*",
        Action = ["iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary"],
      Condition = { StringEquals = { "iam:PermissionsBoundary" = local.deny_all_policy_arns } } },
      { Sid = "Compute", Effect = "Allow", Resource = "*", Action = [
        "ec2:Describe*", "ec2:CreateSecurityGroup", "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifyInstanceAttribute", "ec2:ModifyNetworkInterfaceAttribute", "ec2:ModifyInstanceMetadataOptions",
        "ec2:DisassociateIamInstanceProfile", "ec2:CreateNetworkAclEntry", "ec2:ReplaceNetworkAclEntry",
        "ec2:CreateSnapshot", "ec2:LockSnapshot", "ec2:CreateTags",
        "autoscaling:Describe*", "autoscaling:DetachInstances", "autoscaling:EnterStandby", "autoscaling:ExitStandby",
      "autoscaling:SuspendProcesses", "autoscaling:ResumeProcesses", "autoscaling:UpdateAutoScalingGroup"] },
      { Sid = "ApiGatewayRead", Effect = "Allow", Action = ["apigateway:GET"],
      Resource = "arn:${local.partition}:apigateway:*::/*" },
      { Sid = "ApiGatewayThrottleAndDisableKeys", Effect = "Allow", Action = ["apigateway:PATCH"],
      Resource = ["arn:${local.partition}:apigateway:*::/restapis/*/stages/*", "arn:${local.partition}:apigateway:*::/apikeys/*"] },
      { Sid = "AppUsers", Effect = "Allow", Resource = "*", Action = [
      "cognito-idp:AdminGetUser", "cognito-idp:AdminDisableUser", "cognito-idp:AdminEnableUser", "cognito-idp:AdminUserGlobalSignOut"] },
      { Sid = "Data", Effect = "Allow", Resource = "*", Action = [
        "s3:PutBucketPublicAccessBlock", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock",
      "kms:CancelKeyDeletion", "kms:EnableKey", "kms:DescribeKey"] },
      { Sid = "Edge", Effect = "Allow", Resource = "*", Action = [
      "wafv2:Get*", "wafv2:List*", "wafv2:UpdateWebACL", "wafv2:UpdateIPSet", "wafv2:CreateIPSet"] },
      # Explicit denies win over any allow, including a broader policy someone attaches to this role later.
      { Sid = "NeverDestroy", Effect = "Deny", Resource = "*", Action = [
        "ec2:TerminateInstances", "ec2:DeleteSnapshot", "ec2:DeleteVolume", "ec2:DeleteNetworkAclEntry",
        "ec2:DeleteFlowLogs", "iam:DeleteUser", "iam:DeleteRole", "iam:DeleteAccessKey", "iam:DeleteLoginProfile",
        "s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion", "kms:ScheduleKeyDeletion", "kms:DisableKey",
        "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector", "guardduty:UpdateDetector", "securityhub:DisableSecurityHub",
        "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "logs:DeleteLogGroup",
      "backup:DeleteBackupVault", "backup:DeleteRecoveryPoint"] },
      { Sid = "ProtectIRRoles", Effect = "Deny", Action = "iam:*", Resource = [
      "arn:${local.partition}:iam::${local.account_id}:role/${var.name_prefix}-*", aws_iam_policy.deny_all.arn] }
    ]
  })
}

# Ready-to-attach deny-everything policy (aws-deny-user, aws-insider-revoke).
resource "aws_iam_policy" "deny_all" {
  name        = "${var.name_prefix}-DenyAll"
  description = "Attach to a compromised user or role to stop all its actions, keeping it for evidence."
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
  tags = local.tags
}

# ------------------------------------------------------------------ isolation security groups

resource "aws_security_group" "isolation" {
  for_each               = toset(var.isolation_vpc_ids)
  name                   = "${var.name_prefix}-isolation"
  description            = "IR isolation: no ingress, no egress. Swap onto a compromised instance."
  vpc_id                 = each.value
  revoke_rules_on_delete = true
  tags                   = merge(local.tags, { Name = "${var.name_prefix}-isolation" })
  # Empty egress list: Terraform removes AWS's default allow-all egress rule. No ingress either.
  egress  = []
  ingress = []
}

# ------------------------------------------------------------------ alerting on the events responders need to know about at once
# EventBridge rules only see events delivered to their own Region. IAM and Organizations events arrive only in
# us-east-1; everything else (EC2, KMS, GuardDuty, Backup, CloudTrail, console sign-in, root API use) arrives in the
# Region where it happens. This module's own Region gets both rule sets when enable_global_service_rules is true
# (apply it in us-east-1). For every other active Region, call ./modules/alerts with a provider alias and
# enable_global_service_rules = false (see README). CloudTrail must already be logging management events: EventBridge
# receives "AWS API Call via CloudTrail" events only from an enabled trail.

module "alerts" {
  source                      = "./modules/alerts"
  name_prefix                 = var.name_prefix
  alert_emails                = var.alert_emails
  enable_global_service_rules = var.enable_global_service_rules
  tags                        = local.tags
}

# ------------------------------------------------------------------ containment as code (all empty by default)
# Each entry is one reviewed change. Removing the entry and applying reverses it.

resource "aws_iam_user_policy_attachment" "contain_users" {
  for_each   = toset(var.contain_user_names)
  user       = each.value
  policy_arn = aws_iam_policy.deny_all.arn
}

resource "aws_iam_role_policy_attachment" "contain_roles" {
  for_each   = toset(var.contain_role_names)
  role       = each.value
  policy_arn = aws_iam_policy.deny_all.arn
}

# aws-revoke-sessions: deny credentials issued before the given time. Legitimate workloads re-fetch and continue.
# This writes an inline policy, so it is applied by the pipeline identity running terraform, not by IR-Containment
# (which cannot write policy content). To revoke sessions with IR-Containment instead, attach IR-DenyAll.
resource "aws_iam_role_policy" "revoke_older_sessions" {
  for_each = var.revoke_role_sessions_before
  name     = "AWSRevokeOlderSessions"
  role     = each.key
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*",
    Condition = { DateLessThan = { "aws:TokenIssueTime" = each.value } } }]
  })
}

# aws-waf-block / aws-ddos-waf: reference this IP set from a block rule in your web ACL.
resource "aws_wafv2_ip_set" "blocked" {
  count              = length(var.blocked_cidrs) > 0 ? 1 : 0
  name               = "${var.name_prefix}-blocked"
  description        = "IR: sources blocked during an incident"
  scope              = var.waf_scope
  ip_address_version = "IPV4"
  addresses          = var.blocked_cidrs
  tags               = local.tags
}
