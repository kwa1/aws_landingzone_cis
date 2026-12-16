variable "name_prefix" {
  description = "Prefix used for naming the state bucket and lock table."
  type        = string
  default     = "lz"
}

# G-08: CI/CD OIDC role that needs KMS access to read/write Terraform state.
# Set to the ARN of the GitHub Actions OIDC IAM role created in your AWS account.
# Example: "arn:aws:iam::123456789012:role/github-actions-terraform"
variable "cicd_role_arn" {
  description = "ARN of the GitHub Actions OIDC IAM role. When set, the KMS key policy grants this role kms:Decrypt/GenerateDataKey/DescribeKey scoped to S3. Leave empty to skip the grant."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Tags to apply to bootstrap resources."
  type        = map(string)
  default     = {}
}
