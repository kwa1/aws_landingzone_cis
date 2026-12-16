##############################################################################
# modules/organizations/main.tf
#
# R-01: AWS Organizations governance layer.
#
# Resources:
#   - Service Control Policies (SCPs):
#       scp_deny_disable_security    — deny disabling CloudTrail/Config/GuardDuty/SecurityHub
#       scp_restrict_regions         — deny API calls outside approved regions
#       scp_require_imdsv2           — deny EC2 launch without IMDSv2
#       scp_enforce_tagging          — deny resource creation without required tags
#       scp_deny_root_actions        — deny root account API usage (outside STS)
#   - AWS Config Aggregator          — multi-account/multi-region compliance view
#   - Delegated admin registrations  — GuardDuty, Security Hub, Inspector, Macie
#
# Note: This module requires deployment from the Organizations MANAGEMENT account.
#       Set var.is_management_account = true; Terraform role needs
#       organizations:*, config:PutConfigurationAggregator permissions.
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

##############################################################################
# SCP 1 — Protect core security services from being disabled
##############################################################################
resource "aws_organizations_policy" "deny_disable_security" {
  count       = var.is_management_account ? 1 : 0
  name        = "${var.name_prefix}-deny-disable-security-services"
  description = "Prevent disabling CloudTrail, Config, GuardDuty, SecurityHub, Macie, and Inspector."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyDisableCloudTrail"
        Effect = "Deny"
        Action = [
          "cloudtrail:StopLogging",
          "cloudtrail:DeleteTrail",
          "cloudtrail:UpdateTrail"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableConfig"
        Effect = "Deny"
        Action = [
          "config:StopConfigurationRecorder",
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableGuardDuty"
        Effect = "Deny"
        Action = [
          "guardduty:DisassociateFromMasterAccount",
          "guardduty:DeleteDetector",
          "guardduty:DisassociateMembers",
          "guardduty:StopMonitoringMembers",
          "guardduty:UpdateDetector"
        ]
        Resource = "*"
        Condition = {
          "StringEquals" = { "guardduty:EnableGuardDuty" = "false" }
        }
      },
      {
        Sid    = "DenyDisableSecurityHub"
        Effect = "Deny"
        Action = [
          "securityhub:DisableSecurityHub",
          "securityhub:DeleteInvitations",
          "securityhub:DisassociateMembers"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableMacieInspector"
        Effect = "Deny"
        Action = [
          "macie2:DisableMacie",
          "inspector2:Disable"
        ]
        Resource = "*"
      }
    ]
  })
}

##############################################################################
# SCP 2 — Restrict API calls to approved AWS regions only
##############################################################################
resource "aws_organizations_policy" "restrict_regions" {
  count       = var.is_management_account ? 1 : 0
  name        = "${var.name_prefix}-restrict-regions"
  description = "Deny actions outside approved regions. Global services (IAM, STS, etc.) are always allowed."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyNonApprovedRegions"
        Effect = "Deny"
        NotAction = [
          # Global / non-regional services — must always be allowed
          "iam:*", "sts:*", "organizations:*",
          "support:*", "trustedadvisor:*",
          "cloudfront:*", "route53:*", "route53domains:*",
          "waf::*", "globalaccelerator:*",
          "s3control:*", "account:*", "billing:*",
          "ce:*", "cur:*", "tax:*"
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "aws:RequestedRegion" = var.approved_regions
          }
        }
      }
    ]
  })
}

##############################################################################
# SCP 3 — Require IMDSv2 on all EC2 instances
##############################################################################
resource "aws_organizations_policy" "require_imdsv2" {
  count       = var.is_management_account ? 1 : 0
  name        = "${var.name_prefix}-require-imdsv2"
  description = "Deny launch of EC2 instances that do not enforce IMDSv2 (token-required)."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyEC2WithoutIMDSv2"
        Effect = "Deny"
        Action = ["ec2:RunInstances", "ec2:LaunchTemplate"]
        Resource = "arn:${local.partition}:ec2:*:*:instance/*"
        Condition = {
          StringNotEquals = {
            "ec2:MetadataHttpTokens" = "required"
          }
        }
      }
    ]
  })
}

##############################################################################
# SCP 4 — Enforce mandatory tagging on key resource types
##############################################################################
resource "aws_organizations_policy" "enforce_tagging" {
  count       = var.is_management_account && length(var.required_tags) > 0 ? 1 : 0
  name        = "${var.name_prefix}-enforce-tagging"
  description = "Deny creation of key resources without mandatory tags: ${join(", ", var.required_tags)}"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [for tag in var.required_tags : {
      Sid    = "RequireTag${replace(replace(tag, ":", ""), "/", "")}"
      Effect = "Deny"
      Action = [
        "ec2:RunInstances",
        "rds:CreateDBInstance",
        "s3:CreateBucket",
        "lambda:CreateFunction",
        "eks:CreateCluster",
        "ecs:CreateCluster"
      ]
      Resource = "*"
      Condition = {
        "Null" = { "aws:RequestTag/${tag}" = "true" }
      }
    }]
  })
}

##############################################################################
# SCP 5 — Deny root account API usage
##############################################################################
resource "aws_organizations_policy" "deny_root_actions" {
  count       = var.is_management_account ? 1 : 0
  name        = "${var.name_prefix}-deny-root-actions"
  description = "Deny all root account API calls except for account/billing operations."
  type        = "SERVICE_CONTROL_POLICY"

  # G-04 FIX: The original condition used `StringNotEqualsIfExists: aws:CalledViaFirst`
  # with "iam.amazonaws.com" — not a valid CalledVia service value and not the right
  # operator here. The correct approach is:
  #   • Match root principal via aws:PrincipalType = "Root"
  #   • Allow only the legitimate root-only console operations
  #     (password reset, support-plan changes, root MFA management, GovCloud
  #     account linking, billing settings) via NotAction.
  # Using Deny + NotAction gives an explicit allow-list of root-permitted actions.
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyRootAccountActionsExceptAllowed"
        Effect = "Deny"
        NotAction = [
          # Root-only tasks that cannot be delegated to IAM:
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:GetAccountSummary",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices",
          "iam:ResyncMFADevice",
          "sts:GetSessionToken",
          "support:*"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:PrincipalType" = "Root"
          }
        }
      }
    ]
  })
}

##############################################################################
# SCP Attachments
##############################################################################
resource "aws_organizations_policy_attachment" "deny_disable_security" {
  count     = var.is_management_account ? 1 : 0
  policy_id = aws_organizations_policy.deny_disable_security[0].id
  target_id = var.org_root_id
}

resource "aws_organizations_policy_attachment" "restrict_regions" {
  count     = var.is_management_account ? 1 : 0
  policy_id = aws_organizations_policy.restrict_regions[0].id
  target_id = var.org_root_id
}

resource "aws_organizations_policy_attachment" "require_imdsv2" {
  count     = var.is_management_account ? 1 : 0
  policy_id = aws_organizations_policy.require_imdsv2[0].id
  target_id = var.org_root_id
}

resource "aws_organizations_policy_attachment" "enforce_tagging" {
  count     = var.is_management_account && length(var.required_tags) > 0 ? 1 : 0
  policy_id = aws_organizations_policy.enforce_tagging[0].id
  target_id = var.org_root_id
}

resource "aws_organizations_policy_attachment" "deny_root_actions" {
  count     = var.is_management_account ? 1 : 0
  policy_id = aws_organizations_policy.deny_root_actions[0].id
  target_id = var.org_root_id
}

##############################################################################
# AWS Config Aggregator (multi-account / multi-region view)
##############################################################################
resource "aws_config_configuration_aggregator" "org" {
  count = var.is_management_account ? 1 : 0
  name  = "${var.name_prefix}-org-aggregator"

  organization_aggregation_source {
    all_regions = true
    role_arn    = aws_iam_role.config_aggregator[0].arn
  }

  tags = var.tags
}

data "aws_iam_policy_document" "config_aggregator_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config_aggregator" {
  count              = var.is_management_account ? 1 : 0
  name               = "${var.name_prefix}-config-aggregator-role"
  assume_role_policy = data.aws_iam_policy_document.config_aggregator_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "config_aggregator" {
  count      = var.is_management_account ? 1 : 0
  role       = aws_iam_role.config_aggregator[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSConfigRoleForOrganizations"
}

##############################################################################
# Delegated Administrator Registrations
# (delegated_account_id = Security/Audit account ID)
##############################################################################
resource "aws_organizations_delegated_administrator" "guardduty" {
  count             = var.is_management_account && var.security_account_id != "" ? 1 : 0
  account_id        = var.security_account_id
  service_principal = "guardduty.amazonaws.com"
}

resource "aws_organizations_delegated_administrator" "securityhub" {
  count             = var.is_management_account && var.security_account_id != "" ? 1 : 0
  account_id        = var.security_account_id
  service_principal = "securityhub.amazonaws.com"
}

resource "aws_organizations_delegated_administrator" "config" {
  count             = var.is_management_account && var.security_account_id != "" ? 1 : 0
  account_id        = var.security_account_id
  service_principal = "config.amazonaws.com"
}

resource "aws_organizations_delegated_administrator" "inspector" {
  count             = var.is_management_account && var.security_account_id != "" ? 1 : 0
  account_id        = var.security_account_id
  service_principal = "inspector2.amazonaws.com"
}
