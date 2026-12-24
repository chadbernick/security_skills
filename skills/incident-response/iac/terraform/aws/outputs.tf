output "evidence_bucket" {
  value = aws_s3_bucket.evidence.bucket
}

output "investigator_role_arn" {
  value = aws_iam_role.investigator.arn
}

output "containment_role_arn" {
  value = aws_iam_role.containment.arn
}

output "deny_all_policy_arn" {
  value = aws_iam_policy.deny_all.arn
}

output "isolation_security_groups" {
  value = { for vpc, sg in aws_security_group.isolation : vpc => sg.id }
}

output "alerts_topic_arn" {
  value = module.alerts.topic_arn
}

output "blocked_ip_set_arn" {
  value = try(aws_wafv2_ip_set.blocked[0].arn, null)
}
