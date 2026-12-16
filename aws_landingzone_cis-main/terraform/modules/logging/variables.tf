variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS key ARN used to encrypt the log bucket."
  type        = string
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}

variable "log_bucket_force_destroy" {
  description = "Allow destroying the log bucket even if it contains objects (use false in production)."
  type        = bool
  default     = false
}

variable "log_expiration_days" {
  description = "Days before log objects expire from S3."
  type        = number
  default     = 3650
}

# R-09: S3 Object Lock (WORM)
variable "enable_object_lock" {
  description = "Enable S3 Object Lock (WORM) on the log bucket. Must be set at bucket creation — cannot be enabled on an existing bucket. Recommended for PCI-DSS, HIPAA, SOX environments."
  type        = bool
  default     = false
}

variable "object_lock_days" {
  description = "Default COMPLIANCE mode retention in days for all objects in the log bucket. Only applies when enable_object_lock = true."
  type        = number
  default     = 365
}

# G-06: S3 server access logging
variable "access_log_target_bucket_id" {
  description = "ID of the S3 bucket to receive server access logs for the central log bucket. Defaults to the log bucket itself (self-logging) when empty."
  type        = string
  default     = ""
}

# G-07: Cross-region replication
variable "replication_destination_bucket_arn" {
  description = "ARN of the destination S3 bucket in a secondary region for cross-region replication. Leave empty to disable replication."
  type        = string
  default     = ""
}

variable "replication_destination_kms_key_arn" {
  description = "KMS key ARN in the destination region used to encrypt replicated objects. Defaults to the source key when empty (only valid within the same region)."
  type        = string
  default     = ""
}
