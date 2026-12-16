variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "enable_inspector" {
  description = "Enable AWS Inspector v2 for EC2, ECR, and Lambda scanning."
  type        = bool
  default     = true
}

variable "enable_macie" {
  description = "Enable AWS Macie v2 for S3 sensitive data discovery."
  type        = bool
  default     = true
}

variable "macie_finding_frequency" {
  description = "Frequency at which Macie publishes findings: FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.macie_finding_frequency)
    error_message = "macie_finding_frequency must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "enable_access_analyzer" {
  description = "Enable IAM Access Analyzer."
  type        = bool
  default     = true
}

variable "access_analyzer_type" {
  description = "IAM Access Analyzer type: ACCOUNT or ORGANIZATION."
  type        = string
  default     = "ACCOUNT"

  validation {
    condition     = contains(["ACCOUNT", "ORGANIZATION"], var.access_analyzer_type)
    error_message = "access_analyzer_type must be ACCOUNT or ORGANIZATION."
  }
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
