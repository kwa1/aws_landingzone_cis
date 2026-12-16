variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS key ARN to encrypt the SNS topic."
  type        = string
}

variable "cloudtrail_log_group_name" {
  description = "Name of the CloudTrail CloudWatch log group to attach metric filters to."
  type        = string
}

variable "alarm_email" {
  description = "Email address to subscribe to the security alerts SNS topic. Leave empty to skip."
  type        = string
  default     = ""
}

# LOW-1: opt-in OK-state notifications; default false to avoid alert fatigue
variable "alarm_ok_notifications" {
  description = "Send an SNS notification when a CIS alarm returns to OK state. Defaults to false to reduce noise."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
