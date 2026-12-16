variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "is_management_account" {
  description = "Set to true when deploying from the Organizations management account."
  type        = bool
  default     = false
}

variable "org_root_id" {
  description = "Organizations root ID (r-xxxx). Required when is_management_account = true."
  type        = string
  default     = ""
}

variable "sso_instance_arn" {
  description = "ARN of the IAM Identity Center (SSO) instance. Find it in the SSO console or via aws sso-admin list-instances."
  type        = string
  default     = ""
}

variable "account_assignments" {
  description = "List of permission set → group/user → account assignments."
  type = list(object({
    account_id     = string
    permission_set = string # admin | power_user | read_only | security_audit
    principal_id   = string # IAM Identity Center group/user ID
    principal_type = string # GROUP or USER
  }))
  default = []
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
