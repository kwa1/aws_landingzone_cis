output "admin_permission_set_arn" {
  value = try(aws_ssoadmin_permission_set.admin[0].arn, null)
}
output "power_user_permission_set_arn" {
  value = try(aws_ssoadmin_permission_set.power_user[0].arn, null)
}
output "read_only_permission_set_arn" {
  value = try(aws_ssoadmin_permission_set.read_only[0].arn, null)
}
output "security_audit_permission_set_arn" {
  value = try(aws_ssoadmin_permission_set.security_audit[0].arn, null)
}
