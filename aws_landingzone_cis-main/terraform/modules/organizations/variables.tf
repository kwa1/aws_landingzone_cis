variable "name_prefix" {
  description = "Prefix for resource naming."
  type        = string
}

variable "is_management_account" {
  description = "Set true only when deploying from the AWS Organizations management account. SCPs and delegated admin require this."
  type        = bool
  default     = false
}

variable "org_root_id" {
  description = "AWS Organizations root ID (r-xxxx). Required when is_management_account = true."
  type        = string
  default     = ""
}

variable "security_account_id" {
  description = "AWS account ID of the security/audit account. Used for delegated admin registrations. Leave empty to skip."
  type        = string
  default     = ""
}

variable "approved_regions" {
  description = "List of AWS regions where API calls are allowed. All other regions are denied via SCP."
  type        = list(string)
  default     = ["eu-west-2", "eu-west-1", "us-east-1"]
}

variable "required_tags" {
  description = "List of tag keys that must be present on key resource types (EC2, RDS, S3, Lambda, EKS, ECS). Empty list disables tag enforcement SCP."
  type        = list(string)
  default     = ["Project", "Environment", "Owner", "CostCenter"]
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
