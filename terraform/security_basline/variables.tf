variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "aws_region" {
  description = "AWS region for regional security services."
  type        = string
}

variable "log_bucket_name" {
  description = "S3 bucket name for CloudTrail/Config logs."
  type        = string
}

variable "log_bucket_arn" {
  description = "S3 bucket ARN for CloudTrail/Config logs."
  type        = string
}

variable "cloudtrail_log_retention_days" {
  description = "CloudWatch log retention for CloudTrail."
  type        = number
  default     = 365
}

variable "enable_security_hub_cis" {
  description = "Enable CIS AWS Foundations Benchmark in Security Hub."
  type        = bool
  default     = true
}

variable "enable_security_hub_afsbp" {
  description = "Enable AWS Foundational Security Best Practices in Security Hub."
  type        = bool
  default     = true
}

variable "security_hub_cis_standard_arn" {
  description = "Security Hub CIS standard ARN for the selected region/partition. Verify for your region and CIS version."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
