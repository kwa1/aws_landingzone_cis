output "key_arn" {
  description = "ARN of the KMS CMK."
  value       = aws_kms_key.logs.arn
  sensitive   = true # LOW-2: treat CMK ARN as sensitive — exposure assists key-abuse
}

output "key_id" {
  description = "ID of the KMS CMK."
  value       = aws_kms_key.logs.key_id
  sensitive   = true
}

output "alias_name" {
  description = "Alias name of the KMS CMK."
  value       = aws_kms_alias.logs.name
}
