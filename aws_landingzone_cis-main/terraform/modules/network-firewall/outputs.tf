output "firewall_arn" {
  description = "ARN of the Network Firewall."
  value       = aws_networkfirewall_firewall.egress.arn
}
output "firewall_endpoint_ids" {
  description = "Map of AZ → firewall endpoint ID. Use as the target in private route tables for egress traffic."
  value = {
    for s in aws_networkfirewall_firewall.egress.firewall_status[0].sync_states :
    s.availability_zone => s.attachment[0].endpoint_id
  }
}
output "policy_arn" {
  description = "ARN of the firewall policy."
  value       = aws_networkfirewall_firewall_policy.egress.arn
}
