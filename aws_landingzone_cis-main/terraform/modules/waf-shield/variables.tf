variable "name_prefix" { type = string }
variable "waf_scope" {
  description = "CLOUDFRONT (us-east-1 provider) or REGIONAL (workload region)."
  type        = string
  default     = "REGIONAL"
  validation {
    condition     = contains(["CLOUDFRONT", "REGIONAL"], var.waf_scope)
    error_message = "Must be CLOUDFRONT or REGIONAL."
  }
}
variable "rate_limit_per_5min" {
  description = "Max requests per IP per 5 minutes before blocking."
  type        = number
  default     = 2000
}
variable "log_bucket_arn" { description = "Central log bucket ARN for WAF logs."; type = string }
variable "kms_key_arn" { description = "KMS key ARN for Firehose encryption."; type = string }
variable "enable_shield_advanced" {
  description = "Subscribe to AWS Shield Advanced (USD ~3000/month minimum commitment)."
  type        = bool
  default     = false
}
variable "shield_protected_resources" {
  description = "Map of name → ARN for resources to protect with Shield Advanced (ALBs, CloudFront, EIPs, Route53, etc.)."
  type        = map(string)
  default     = {}
}
variable "tags" { type = map(string); default = {} }
