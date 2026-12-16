variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "aws_region" {
  description = "AWS region for regional security services."
  type        = string
}

variable "kms_key_arn" {
  description = "ARN of the KMS CMK used for CloudTrail, EBS, and CloudWatch log encryption."
  type        = string
}

variable "log_bucket_name" {
  description = "S3 bucket name for CloudTrail/Config log delivery."
  type        = string
}

variable "log_bucket_arn" {
  description = "S3 bucket ARN for IAM policy conditions."
  type        = string
}

variable "cloudtrail_log_retention_days" {
  description = "CloudWatch log group retention in days for CloudTrail."
  type        = number
  default     = 365
}

variable "enable_security_hub_cis" {
  description = "Subscribe Security Hub to the CIS AWS Foundations Benchmark standard."
  type        = bool
  default     = true
}

variable "enable_security_hub_afsbp" {
  description = "Subscribe Security Hub to AWS Foundational Security Best Practices."
  type        = bool
  default     = true
}

variable "security_hub_cis_standard_arn" {
  description = "Override Security Hub CIS standard ARN for non-commercial partitions or specific CIS versions."
  type        = string
  default     = ""
}

# MEDIUM-2 — configurable GuardDuty publishing frequency
variable "guardduty_finding_frequency" {
  description = "How often GuardDuty sends findings to Security Hub/SNS: FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.guardduty_finding_frequency)
    error_message = "guardduty_finding_frequency must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

# R-08 — CloudTrail Insights
variable "enable_cloudtrail_insights" {
  description = "Enable CloudTrail Insights to detect unusual API call rates and error rates (additional cost)."
  type        = bool
  default     = true
}

variable "is_organization_trail" {
  description = "Set to true when deploying from an AWS Organizations management account to create an org-level CloudTrail trail."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
