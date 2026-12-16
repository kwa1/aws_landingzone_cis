output "remediation_role_arn" {
  description = "IAM role ARN used by all remediation Lambda functions."
  value       = aws_iam_role.remediation.arn
}
output "revoke_sg_lambda_arn" {
  description = "ARN of the security group revocation Lambda."
  value       = aws_lambda_function.revoke_sg.arn
}
output "deactivate_key_lambda_arn" {
  description = "ARN of the IAM key deactivation Lambda."
  value       = aws_lambda_function.deactivate_key.arn
}
