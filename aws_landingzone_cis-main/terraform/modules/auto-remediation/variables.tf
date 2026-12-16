variable "name_prefix" { type = string }
variable "kms_key_arn" { description = "KMS key ARN for Lambda environment encryption and log group."; type = string }
variable "security_sns_arn" { description = "ARN of the security alerts SNS topic."; type = string }
variable "tags" { type = map(string); default = {} }
