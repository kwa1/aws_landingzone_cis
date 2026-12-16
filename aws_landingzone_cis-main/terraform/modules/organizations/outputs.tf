output "scp_deny_security_id" {
  description = "ID of the SCP that protects core security services."
  value       = try(aws_organizations_policy.deny_disable_security[0].id, null)
}

output "scp_restrict_regions_id" {
  description = "ID of the region-restriction SCP."
  value       = try(aws_organizations_policy.restrict_regions[0].id, null)
}

output "scp_require_imdsv2_id" {
  description = "ID of the IMDSv2 enforcement SCP."
  value       = try(aws_organizations_policy.require_imdsv2[0].id, null)
}

output "scp_enforce_tagging_id" {
  description = "ID of the mandatory tagging SCP (null if required_tags is empty)."
  value       = try(aws_organizations_policy.enforce_tagging[0].id, null)
}

output "config_aggregator_arn" {
  description = "ARN of the AWS Config organization aggregator."
  value       = try(aws_config_configuration_aggregator.org[0].arn, null)
}
