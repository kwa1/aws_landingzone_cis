variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS key ARN for Config encryption."
  type        = string
}

variable "log_bucket_name" {
  description = "Central log S3 bucket name."
  type        = string
}

variable "log_bucket_arn" {
  description = "Central log S3 bucket ARN."
  type        = string
}

variable "guardduty_finding_frequency" {
  description = "How often GuardDuty exports active findings to CloudWatch Events."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.guardduty_finding_frequency)
    error_message = "Must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "is_aggregator_region" {
  description = "Set true in the primary region to create a Security Hub all-regions aggregator."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
