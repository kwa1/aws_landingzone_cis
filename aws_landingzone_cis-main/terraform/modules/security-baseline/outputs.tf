output "cloudtrail_trail_arn" {
  description = "ARN of the CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "security_hub_enabled" {
  description = "Indicates Security Hub account was successfully enabled."
  value       = true
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.this.id
}

output "config_recorder_name" {
  description = "Name of the AWS Config configuration recorder."
  value       = aws_config_configuration_recorder.this.name
}

output "cloudtrail_log_group_name" {
  description = "Name of the CloudTrail CloudWatch log group."
  value       = aws_cloudwatch_log_group.cloudtrail.name
}
