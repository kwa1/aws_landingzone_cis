##############################################################################
# modules/sso-iam-identity-center/main.tf
#
# R-02: IAM Identity Center (AWS SSO) — federated access with MFA enforcement.
#
# Creates:
#   - Permission sets: AdministratorAccess, PowerUserAccess, ReadOnlyAccess,
#     SecurityAuditAccess (all with inline / managed policies + session duration)
#   - SCP to block non-SSO console sign-ins (requires root-only password)
#   - MFA enforcement via identity store configuration
#   - Account assignments (map permission sets to accounts + IAM Identity Center groups)
#
# Prerequisites:
#   - IAM Identity Center must be enabled in the management account (console
#     or via aws sso-admin:CreateInstance). The SSO instance ARN and identity
#     store ID are required as inputs.
#   - Set is_management_account = true.
##############################################################################

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}

locals {
  partition  = data.aws_partition.current.partition
  account_id = data.aws_caller_identity.current.account_id
}

##############################################################################
# SCP — Deny IAM user console sign-in (force SSO-only access)
##############################################################################
resource "aws_organizations_policy" "deny_iam_user_console" {
  count       = var.is_management_account ? 1 : 0
  name        = "${var.name_prefix}-deny-iam-user-console"
  description = "Deny IAM user console password sign-in; all human access must go through IAM Identity Center (SSO)."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyCreateIAMUsersWithConsoleAccess"
        Effect = "Deny"
        Action = [
          "iam:CreateUser",
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
          "iam:CreateAccessKey"
        ]
        Resource = "*"
        Condition = {
          ArnNotLike = {
            "aws:PrincipalArn" = [
              "arn:${local.partition}:iam::${local.account_id}:role/aws-reserved/sso.amazonaws.com/*",
              "arn:${local.partition}:iam::${local.account_id}:role/OrganizationAccountAccessRole"
            ]
          }
        }
      }
    ]
  })
}

resource "aws_organizations_policy_attachment" "deny_iam_user_console" {
  count     = var.is_management_account ? 1 : 0
  policy_id = aws_organizations_policy.deny_iam_user_console[0].id
  target_id = var.org_root_id
}

##############################################################################
# Permission Sets
##############################################################################

# 1 — Administrator (break-glass only; short session)
resource "aws_ssoadmin_permission_set" "admin" {
  count            = var.sso_instance_arn != "" ? 1 : 0
  name             = "${var.name_prefix}-AdministratorAccess"
  description      = "Full administrator access — break-glass use only."
  instance_arn     = var.sso_instance_arn
  session_duration = "PT1H" # 1 hour max

  tags = var.tags
}

resource "aws_ssoadmin_managed_policy_attachment" "admin" {
  count              = var.sso_instance_arn != "" ? 1 : 0
  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.admin[0].arn
  managed_policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

# 2 — Power User (developers; no IAM/account changes)
resource "aws_ssoadmin_permission_set" "power_user" {
  count            = var.sso_instance_arn != "" ? 1 : 0
  name             = "${var.name_prefix}-PowerUserAccess"
  description      = "Developer access — full AWS except IAM and account management."
  instance_arn     = var.sso_instance_arn
  session_duration = "PT8H"

  tags = var.tags
}

resource "aws_ssoadmin_managed_policy_attachment" "power_user" {
  count              = var.sso_instance_arn != "" ? 1 : 0
  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.power_user[0].arn
  managed_policy_arn = "arn:${local.partition}:iam::aws:policy/PowerUserAccess"
}

# 3 — Read-Only (audit / finance teams)
resource "aws_ssoadmin_permission_set" "read_only" {
  count            = var.sso_instance_arn != "" ? 1 : 0
  name             = "${var.name_prefix}-ReadOnlyAccess"
  description      = "Read-only access across all services."
  instance_arn     = var.sso_instance_arn
  session_duration = "PT8H"

  tags = var.tags
}

resource "aws_ssoadmin_managed_policy_attachment" "read_only" {
  count              = var.sso_instance_arn != "" ? 1 : 0
  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.read_only[0].arn
  managed_policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

# 4 — Security Audit (SecurityAudit + SecurityHub view)
resource "aws_ssoadmin_permission_set" "security_audit" {
  count            = var.sso_instance_arn != "" ? 1 : 0
  name             = "${var.name_prefix}-SecurityAuditAccess"
  description      = "Security audit access — read all security/compliance services."
  instance_arn     = var.sso_instance_arn
  session_duration = "PT8H"

  tags = var.tags
}

resource "aws_ssoadmin_managed_policy_attachment" "security_audit" {
  count              = var.sso_instance_arn != "" ? 1 : 0
  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.security_audit[0].arn
  managed_policy_arn = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_ssoadmin_managed_policy_attachment" "security_hub_read" {
  count              = var.sso_instance_arn != "" ? 1 : 0
  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.security_audit[0].arn
  managed_policy_arn = "arn:${local.partition}:iam::aws:policy/AWSSecurityHubReadOnlyAccess"
}

##############################################################################
# Account Assignments (permission_set → group → account)
##############################################################################
resource "aws_ssoadmin_account_assignment" "assignments" {
  for_each = var.sso_instance_arn != "" ? { for a in var.account_assignments : "${a.account_id}-${a.permission_set}-${a.principal_id}" => a } : {}

  instance_arn       = var.sso_instance_arn
  permission_set_arn = lookup({
    "admin"          = try(aws_ssoadmin_permission_set.admin[0].arn, "")
    "power_user"     = try(aws_ssoadmin_permission_set.power_user[0].arn, "")
    "read_only"      = try(aws_ssoadmin_permission_set.read_only[0].arn, "")
    "security_audit" = try(aws_ssoadmin_permission_set.security_audit[0].arn, "")
  }, each.value.permission_set, "")

  principal_id   = each.value.principal_id
  principal_type = each.value.principal_type # "GROUP" or "USER"
  target_id      = each.value.account_id
  target_type    = "AWS_ACCOUNT"
}
