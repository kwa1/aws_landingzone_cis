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
