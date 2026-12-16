output "tfstate_bucket_name" {
  description = "Name of the Terraform remote state S3 bucket."
  value       = aws_s3_bucket.tfstate.id
}

output "tfstate_bucket_arn" {
  description = "ARN of the Terraform remote state S3 bucket."
  value       = aws_s3_bucket.tfstate.arn
}

output "tfstate_kms_key_arn" {
  description = "ARN of the KMS key used to encrypt remote state."
  value       = aws_kms_key.tfstate.arn
}

output "tfstate_kms_key_id" {
  description = "ID of the KMS key used to encrypt remote state."
  value       = aws_kms_key.tfstate.key_id
}

output "dynamodb_lock_table_name" {
  description = "Name of the DynamoDB state lock table."
  value       = aws_dynamodb_table.tflock.name
}

output "backend_config_snippet" {
  description = "Copy-paste ready backend config block for versions.tf in other workspaces."
  value       = <<-EOT
    backend "s3" {
      bucket         = "${aws_s3_bucket.tfstate.id}"
      key            = "<workspace>/terraform.tfstate"
      region         = "${data.aws_region.current.name}"
      encrypt        = true
      kms_key_id     = "${aws_kms_key.tfstate.key_id}"
      dynamodb_table = "${aws_dynamodb_table.tflock.name}"
    }
  EOT
}
