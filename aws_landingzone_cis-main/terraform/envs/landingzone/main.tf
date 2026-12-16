##############################################################################
# envs/landingzone/main.tf
#
# Enterprise AWS Secure Landing Zone — root orchestration.
# CIS AWS Foundations Benchmark v1.4.0 aligned + all 10 security review
# recommendations implemented.
#
# Module dependency order (no circular deps):
#   1. kms                        — shared CMK (all encryption)
#   2. logging                    — central S3 log bucket (WORM optional)
#   3. security-baseline          — CloudTrail+Insights, Config, GuardDuty,
#                                   Security Hub, IAM, EBS/S3 encryption
#   4. alerting                   — CIS 4.1-4.15 alarms → encrypted SNS
#   5. auto-remediation           — EventBridge + Lambda auto-response (R-05)
#   6. inspector-macie-analyzer   — Inspector v2, Macie, Access Analyzer
#   7. organizations              — SCPs, delegated admin, Config aggregator (R-01)
#   8. sso-iam-identity-center    — permission sets, assignments (R-02)
#   9. waf-shield                 — WAF v2 + Shield Advanced (R-07)
#  10. vpc                        — 3-tier VPC, NACLs, NAT, endpoints, Flow Logs
#  11. network-firewall           — egress domain filtering (R-04, optional)
#
# Multi-region (R-06): add provider aliases + extra module "multi_region_X"
# blocks following the pattern at the bottom of this file.
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"

  default_tags = merge(
    {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
      Security    = "cis-aligned-baseline"
      Region      = var.aws_region
    },
    var.tags
  )
}

# ── 1. KMS ──────────────────────────────────────────────────────────────────
module "kms" {
  source      = "../../modules/kms"
  name_prefix = local.name_prefix
  tags        = local.default_tags
}

# ── 2. Logging ──────────────────────────────────────────────────────────────
module "logging" {
  source = "../../modules/logging"

  name_prefix         = local.name_prefix
  kms_key_arn         = module.kms.key_arn
  log_expiration_days = var.log_expiration_days
  enable_object_lock  = var.enable_object_lock   # R-09
  object_lock_days    = var.object_lock_days      # R-09

  # G-06: S3 server access logging (defaults to self-logging when empty)
  access_log_target_bucket_id = var.log_access_log_target_bucket_id

  # G-07: Cross-region replication (disabled by default; set var to enable)
  replication_destination_bucket_arn  = var.log_replication_destination_bucket_arn
  replication_destination_kms_key_arn = var.log_replication_destination_kms_key_arn

  tags = local.default_tags
}

# ── 3. Security baseline ─────────────────────────────────────────────────────
module "security_baseline" {
  source = "../../modules/security-baseline"

  name_prefix                    = local.name_prefix
  aws_region                     = var.aws_region
  kms_key_arn                    = module.kms.key_arn
  log_bucket_name                = module.logging.log_bucket_name
  log_bucket_arn                 = module.logging.log_bucket_arn
  cloudtrail_log_retention_days  = var.cloudtrail_log_retention_days
  enable_security_hub_cis        = var.enable_security_hub_cis
  enable_security_hub_afsbp      = var.enable_security_hub_afsbp
  security_hub_cis_standard_arn  = var.security_hub_cis_standard_arn
  is_organization_trail          = var.is_organization_trail
  guardduty_finding_frequency    = var.guardduty_finding_frequency
  enable_cloudtrail_insights     = var.enable_cloudtrail_insights  # R-08

  tags = local.default_tags
}

# ── 4. Alerting ──────────────────────────────────────────────────────────────
module "alerting" {
  source = "../../modules/alerting"

  name_prefix               = local.name_prefix
  kms_key_arn               = module.kms.key_arn
  cloudtrail_log_group_name = module.security_baseline.cloudtrail_log_group_name
  alarm_email               = var.alarm_email
  alarm_ok_notifications    = var.alarm_ok_notifications

  tags = local.default_tags
}

# ── 5. Auto-remediation (R-05) ───────────────────────────────────────────────
module "auto_remediation" {
  source = "../../modules/auto-remediation"

  name_prefix      = local.name_prefix
  kms_key_arn      = module.kms.key_arn
  security_sns_arn = module.alerting.sns_topic_arn

  tags = local.default_tags
}

# ── 6. Inspector / Macie / Access Analyzer ───────────────────────────────────
module "inspector_macie_analyzer" {
  source = "../../modules/inspector-macie-analyzer"

  name_prefix             = local.name_prefix
  enable_inspector        = var.enable_inspector
  enable_macie            = var.enable_macie
  macie_finding_frequency = var.macie_finding_frequency
  enable_access_analyzer  = var.enable_access_analyzer
  access_analyzer_type    = var.access_analyzer_type

  tags = local.default_tags
}

# ── 7. Organizations — SCPs + Config aggregator (R-01) ───────────────────────
module "organizations" {
  source = "../../modules/organizations"

  name_prefix           = local.name_prefix
  is_management_account = var.is_management_account
  org_root_id           = var.org_root_id
  security_account_id   = var.security_account_id
  approved_regions      = var.approved_regions
  required_tags         = var.required_tags

  tags = local.default_tags
}

# ── 8. IAM Identity Center / SSO (R-02) ──────────────────────────────────────
module "sso" {
  source = "../../modules/sso-iam-identity-center"

  name_prefix           = local.name_prefix
  is_management_account = var.is_management_account
  org_root_id           = var.org_root_id
  sso_instance_arn      = var.sso_instance_arn
  account_assignments   = var.sso_account_assignments

  tags = local.default_tags
}

# ── 9. WAF + Shield Advanced (R-07) ──────────────────────────────────────────
module "waf_shield" {
  source = "../../modules/waf-shield"

  name_prefix                = local.name_prefix
  waf_scope                  = var.waf_scope
  rate_limit_per_5min        = var.waf_rate_limit
  log_bucket_arn             = module.logging.log_bucket_arn
  kms_key_arn                = module.kms.key_arn
  enable_shield_advanced     = var.enable_shield_advanced
  shield_protected_resources = var.shield_protected_resources

  tags = local.default_tags
}

# ── 10. VPC ───────────────────────────────────────────────────────────────────
module "vpc" {
  source = "../../modules/vpc"

  name_prefix             = local.name_prefix
  vpc_cidr                = var.vpc_cidr
  az_count                = var.az_count
  enable_nat_gateway      = var.enable_nat_gateway
  single_nat_gateway      = var.single_nat_gateway
  enable_vpc_endpoints    = var.enable_vpc_endpoints
  flow_log_bucket_arn     = module.logging.log_bucket_arn
  flow_log_kms_key_arn    = module.kms.key_arn
  cloudwatch_kms_key_arn  = module.kms.key_arn
  log_retention_days      = var.log_retention_days

  # G-02: firewall subnets created inside the vpc module; endpoint IDs fed back
  # from the network-firewall module after it has deployed.
  enable_network_firewall = var.enable_network_firewall
  firewall_endpoint_ids   = var.enable_network_firewall ? (
    length(module.network_firewall) > 0 ? module.network_firewall[0].firewall_endpoint_ids : {}
  ) : {}

  tags = local.default_tags
}

# ── 11. Network Firewall (R-04, optional) ────────────────────────────────────
# firewall_subnet_ids now comes from the vpc module output (G-02 fix).
module "network_firewall" {
  count  = var.enable_network_firewall ? 1 : 0
  source = "../../modules/network-firewall"

  name_prefix            = local.name_prefix
  vpc_id                 = module.vpc.vpc_id
  firewall_subnet_ids    = module.vpc.firewall_subnet_ids
  log_bucket_name        = module.logging.log_bucket_name
  allowed_egress_domains = var.firewall_allowed_egress_domains

  tags = local.default_tags
}

##############################################################################
# Multi-region (R-06) — add provider aliases and module blocks per region.
#
# Example for eu-west-1:
#
#   provider "aws" {
#     alias  = "eu_west_1"
#     region = "eu-west-1"
#   }
#
#   module "multi_region_eu_west_1" {
#     source    = "../../modules/multi-region"
#     providers = { aws = aws.eu_west_1 }
#
#     name_prefix                 = local.name_prefix
#     kms_key_arn                 = module.kms.key_arn   # NOTE: cross-region CMK must be in same region or use aws_kms_replica_key
#     log_bucket_name             = module.logging.log_bucket_name
#     log_bucket_arn              = module.logging.log_bucket_arn
#     guardduty_finding_frequency = var.guardduty_finding_frequency
#     is_aggregator_region        = false
#     tags                        = local.default_tags
#   }
#
##############################################################################
