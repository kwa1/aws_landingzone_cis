output "log_bucket_name" {
  description = "Name of the central log bucket."
  value       = aws_s3_bucket.logs.id
}

output "log_bucket_arn" {
  description = "ARN of the central log bucket."
  value       = aws_s3_bucket.logs.arn
}
