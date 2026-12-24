output "topic_arn" {
  value = aws_sns_topic.ir_alerts.arn
}

output "rule_arns" {
  value = local.rule_arns
}
