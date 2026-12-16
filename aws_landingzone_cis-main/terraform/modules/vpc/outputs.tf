output "vpc_id" {
  description = "VPC ID."
  value       = aws_vpc.this.id
}

output "vpc_cidr_block" {
  description = "VPC CIDR block."
  value       = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = aws_subnet.public[*].id
}

output "private_app_subnet_ids" {
  description = "Private app subnet IDs."
  value       = aws_subnet.private_app[*].id
}

output "private_data_subnet_ids" {
  description = "Private data subnet IDs."
  value       = aws_subnet.private_data[*].id
}

output "default_security_group_id" {
  description = "Default security group ID (locked down)."
  value       = aws_default_security_group.default.id
}

output "firewall_subnet_ids" {
  description = "Firewall subnet IDs (one per AZ). Empty list when enable_network_firewall=false."
  value       = aws_subnet.firewall[*].id
}

output "firewall_subnet_cidrs" {
  description = "Firewall subnet CIDR blocks (one per AZ). Empty list when enable_network_firewall=false."
  value       = aws_subnet.firewall[*].cidr_block
}

output "vpc_endpoint_security_group_id" {
  description = "Security group ID for interface endpoints (if enabled)."
  value       = try(aws_security_group.endpoints[0].id, null)
}
