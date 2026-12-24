# EventBridge alerts for one Region: logging and detection tampering, root use and IAM persistence, to an SNS topic.
#
# EventBridge only sees events delivered to its own Region:
#   - IAM and Organizations are global services. Their CloudTrail events reach EventBridge only in us-east-1
#     (us-gov-west-1 in GovCloud, cn-north-1 in China). Set enable_global_service_rules = true in exactly one
#     instance of this module, the one in that Region.
#   - Everything else arrives in the Region where it happens: EC2, KMS, GuardDuty, Backup, CloudTrail, Config,
#     Security Hub, root API calls, and console sign-in (root sign-in lands in us-east-1, us-east-2 or us-west-2; IAM
#     user sign-in can land in other Regions). Keep enable_regional_rules = true in every Region you use, including
#     those Regions.
#
# EventBridge receives "AWS API Call via CloudTrail" events only while a CloudTrail trail is logging management
# events. This module does not create the trail.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0" }
  }
}

data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  global_events_region = lookup({ "aws" = "us-east-1", "aws-us-gov" = "us-gov-west-1", "aws-cn" = "cn-north-1" },
  data.aws_partition.current.partition, "us-east-1")
  global_sources = ["aws.iam", "aws.organizations"]
  rule_arns      = concat(aws_cloudwatch_event_rule.global_services[*].arn, aws_cloudwatch_event_rule.regional[*].arn)
}

check "global_rules_in_global_region" {
  assert {
    condition     = !var.enable_global_service_rules || data.aws_region.current.region == local.global_events_region
    error_message = "enable_global_service_rules is true outside ${local.global_events_region}. IAM and Organizations events are delivered only there, so this rule will never fire."
  }
}

resource "aws_sns_topic" "ir_alerts" {
  name              = "${var.name_prefix}-alerts"
  kms_master_key_id = "alias/aws/sns"
  tags              = var.tags
}

resource "aws_sns_topic_subscription" "ir_email" {
  for_each  = toset(var.alert_emails)
  topic_arn = aws_sns_topic.ir_alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

# Global services (IAM, Organizations): MFA removal, leaving the org, new credentials, roles, policies, policy versions
# or group memberships, trust policy changes, and root use of IAM. IR-Containment's own deny-all attachments also
# match, which is intended: every containment change gets an alert. CreateRole can be noisy where pipelines create
# roles; filter in the subscriber rather than dropping it here. EventBridge caps an event pattern at 2048 characters
# by default; this one is well under.
resource "aws_cloudwatch_event_rule" "global_services" {
  count       = var.enable_global_service_rules ? 1 : 0
  name        = "${var.name_prefix}-iam-root-persistence"
  description = "IAM persistence, MFA removal, leaving the organization and root IAM use (sweep rules aws-persistence, aws-root, aws-evasion)."
  event_pattern = jsonencode({
    source        = local.global_sources
    "detail-type" = ["AWS API Call via CloudTrail"]
    "$or" = [
      { detail = { eventName = [
        "CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "DeactivateMFADevice",
        "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy", "AttachGroupPolicy", "PutGroupPolicy",
        "AddUserToGroup", "CreateRole", "UpdateAssumeRolePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
      "LeaveOrganization"] } },
      { detail = { userIdentity = { type = ["Root"] } } }
    ]
  })
  tags = var.tags
}

# Regional services: logging and detection tampering, destruction of backups and keys, root API use and root sign-in.
# Global-service sources are excluded so us-east-1 doesn't alert twice on root IAM calls.
resource "aws_cloudwatch_event_rule" "regional" {
  count       = var.enable_regional_rules ? 1 : 0
  name        = "${var.name_prefix}-tamper-root"
  description = "Logging/detection tampering and root use in this Region (sweep rules aws-evasion, aws-root)."
  event_pattern = jsonencode({
    source        = [{ "anything-but" = local.global_sources }]
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
    "$or" = [
      { detail = { eventName = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector",
        "UpdateDetector", "DeleteFlowLogs", "DisableSecurityHub", "StopConfigurationRecorder",
      "ScheduleKeyDeletion", "DeleteBackupVault", "DeleteRecoveryPoint"] } },
      { detail = { userIdentity = { type = ["Root"] } } }
    ]
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "global_services_sns" {
  count = var.enable_global_service_rules ? 1 : 0
  rule  = aws_cloudwatch_event_rule.global_services[0].name
  arn   = aws_sns_topic.ir_alerts.arn
}

resource "aws_cloudwatch_event_target" "regional_sns" {
  count = var.enable_regional_rules ? 1 : 0
  rule  = aws_cloudwatch_event_rule.regional[0].name
  arn   = aws_sns_topic.ir_alerts.arn
}

resource "aws_sns_topic_policy" "events_publish" {
  count = length(local.rule_arns) > 0 ? 1 : 0
  arn   = aws_sns_topic.ir_alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "events.amazonaws.com" }, Action = "sns:Publish",
      Resource = aws_sns_topic.ir_alerts.arn,
    Condition = { ArnEquals = { "aws:SourceArn" = local.rule_arns } } }]
  })
}
