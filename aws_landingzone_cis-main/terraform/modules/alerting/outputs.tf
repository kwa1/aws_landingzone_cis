output "sns_topic_arn" {
  description = "ARN of the security alerts SNS topic."
  value       = aws_sns_topic.security_alerts.arn
}

output "sns_topic_name" {
  description = "Name of the security alerts SNS topic."
  value       = aws_sns_topic.security_alerts.name
}

output "cis_alarm_arns" {
  description = "Map of CIS alarm name → ARN."
  value       = { for k, v in aws_cloudwatch_metric_alarm.cis : k => v.arn }
}
