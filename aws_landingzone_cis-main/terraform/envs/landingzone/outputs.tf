##############################################################################
# envs/landingzone/outputs.tf
##############################################################################

# ── KMS ──────────────────────────────────────────────────────────────────────
output "kms_key_arn" {
  description = "ARN of the shared CMK used for all log encryption."
  value       = module.kms.key_arn
}

output "kms_key_alias" {
  description = "Alias of the shared CMK."
  value       = module.kms.alias_name
}

# ── VPC ──────────────────────────────────────────────────────────────────────
output "vpc_id" {
  description = "ID of the created VPC."
  value       = module.vpc.vpc_id
}

output "vpc_cidr_block" {
  description = "CIDR block of the VPC."
  value       = module.vpc.vpc_cidr_block
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = module.vpc.public_subnet_ids
}

output "private_app_subnet_ids" {
  description = "Private application subnet IDs."
  value       = module.vpc.private_app_subnet_ids
}

output "private_data_subnet_ids" {
  description = "Private isolated/data subnet IDs."
  value       = module.vpc.private_data_subnet_ids
}

output "vpc_endpoint_security_group_id" {
  description = "Security group used by interface VPC endpoints."
  value       = module.vpc.vpc_endpoint_security_group_id
}

# ── Logging ───────────────────────────────────────────────────────────────────
output "log_bucket_name" {
  description = "Central log S3 bucket name."
  value       = module.logging.log_bucket_name
}

output "log_bucket_arn" {
  description = "Central log S3 bucket ARN."
  value       = module.logging.log_bucket_arn
}

# ── Security baseline ─────────────────────────────────────────────────────────
output "cloudtrail_trail_arn" {
  description = "CloudTrail trail ARN."
  value       = module.security_baseline.cloudtrail_trail_arn
}

output "security_hub_enabled" {
  description = "Whether Security Hub was enabled by this stack."
  value       = module.security_baseline.security_hub_enabled
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = module.security_baseline.guardduty_detector_id
}

output "config_recorder_name" {
  description = "AWS Config configuration recorder name."
  value       = module.security_baseline.config_recorder_name
}

output "cloudtrail_log_group_name" {
  description = "CloudTrail CloudWatch log group name."
  value       = module.security_baseline.cloudtrail_log_group_name
}

# ── Alerting ──────────────────────────────────────────────────────────────────
output "security_alerts_sns_arn" {
  description = "ARN of the security alerts SNS topic (CIS 4.x alarms)."
  value       = module.alerting.sns_topic_arn
}

# ── Enterprise scanning ───────────────────────────────────────────────────────
output "access_analyzer_arn" {
  description = "IAM Access Analyzer ARN."
  value       = module.inspector_macie_analyzer.access_analyzer_arn
}
