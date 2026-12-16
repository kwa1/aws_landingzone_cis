output "inspector_enabled" {
  description = "Whether Inspector v2 was enabled."
  value       = var.enable_inspector
}

output "macie_enabled" {
  description = "Whether Macie v2 was enabled."
  value       = var.enable_macie
}

output "access_analyzer_arn" {
  description = "IAM Access Analyzer ARN (null if disabled)."
  value       = try(aws_accessanalyzer_analyzer.this[0].arn, null)
}
