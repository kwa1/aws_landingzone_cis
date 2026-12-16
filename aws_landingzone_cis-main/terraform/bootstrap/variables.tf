variable "name_prefix" {
  description = "Short name prefix for state bucket and lock table (e.g. 'acme-lz')."
  type        = string
  default     = "lz"
}

variable "aws_region" {
  description = "AWS region to create bootstrap resources in."
  type        = string
  default     = "eu-west-2"
}

variable "tags" {
  description = "Tags to apply to bootstrap resources."
  type        = map(string)
  default     = {}
}
