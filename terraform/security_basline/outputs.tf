output "log_kms_key_arn" {
  description = "ARN of the KMS key used for logs and encryption."
  value       = aws_kms_key.logs.arn
}

output "cloudtrail_trail_arn" {
  description = "ARN of the CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "security_hub_enabled" {
  description = "Indicates Security Hub account was enabled."
  value       = true
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.this.id
}
