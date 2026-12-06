output "vpc_id" {
  description = "ID of the created VPC."
  value       = module.vpc.vpc_id
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = module.vpc.public_subnet_ids
}

output "private_app_subnet_ids" {
  description = "Private application subnet IDs."
  value       = module.vpc.private_app_subnet_ids
}

output "private_data_subnet_ids" {
  description = "Private isolated/data subnet IDs."
  value       = module.vpc.private_data_subnet_ids
}

output "log_bucket_name" {
  description = "Central log S3 bucket name."
  value       = module.logging.log_bucket_name
}

output "cloudtrail_trail_arn" {
  description = "CloudTrail trail ARN."
  value       = module.security_baseline.cloudtrail_trail_arn
}

output "security_hub_enabled" {
  description = "Whether Security Hub was enabled by this stack."
  value       = module.security_baseline.security_hub_enabled
}
