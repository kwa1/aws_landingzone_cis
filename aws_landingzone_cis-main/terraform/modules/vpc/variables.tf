variable "name_prefix" {
  description = "Prefix used for naming resources."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
}

variable "az_count" {
  description = "Number of AZs to use."
  type        = number
  default     = 3

  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "az_count must be 2 or 3 for this module."
  }
}

variable "enable_nat_gateway" {
  description = "Create NAT gateways for private egress."
  type        = bool
  default     = true
}

variable "single_nat_gateway" {
  description = "Use one NAT gateway for all private subnets (cheaper, less HA)."
  type        = bool
  default     = false
}

variable "enable_vpc_endpoints" {
  description = "Create common VPC endpoints for private access to AWS services."
  type        = bool
  default     = true
}

variable "flow_log_bucket_arn" {
  description = "S3 bucket ARN for VPC Flow Logs delivery."
  type        = string
}

variable "flow_log_kms_key_arn" {
  description = "KMS key ARN for CloudWatch log group encryption."
  type        = string
}

variable "cloudwatch_kms_key_arn" {
  description = "KMS key ARN for CloudWatch log encryption."
  type        = string
}

variable "log_retention_days" {
  description = "Retention for VPC Flow Logs CloudWatch log group."
  type        = number
  default     = 365
}

variable "enable_network_firewall" {
  description = "Create dedicated /28 firewall subnets and redirect private egress through Network Firewall endpoints."
  type        = bool
  default     = false
}

variable "firewall_endpoint_ids" {
  description = "Map of AZ name → Network Firewall VPC endpoint ID. Required when enable_network_firewall = true. Provided by the network-firewall module after deployment."
  type        = map(string)
  default     = {}
}

variable "tags" {
  description = "Tags to apply to resources."
  type        = map(string)
  default     = {}
}
