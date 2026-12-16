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
    },
    var.tags
  )
}

module "logging" {
  source = "../../modules/logging"

  name_prefix = local.name_prefix
  kms_key_arn = module.security_baseline.log_kms_key_arn

  tags = local.default_tags
}

module "security_baseline" {
  source = "../../modules/security-baseline"

  name_prefix                    = local.name_prefix
  aws_region                     = var.aws_region
  log_bucket_name                = module.logging.log_bucket_name
  log_bucket_arn                 = module.logging.log_bucket_arn
  cloudtrail_log_retention_days  = var.cloudtrail_log_retention_days
  enable_security_hub_cis        = var.enable_security_hub_cis
  enable_security_hub_afsbp      = var.enable_security_hub_afsbp

  tags = local.default_tags
}

module "vpc" {
  source = "../../modules/vpc"

  name_prefix            = local.name_prefix
  vpc_cidr               = var.vpc_cidr
  az_count               = var.az_count
  enable_nat_gateway     = var.enable_nat_gateway
  single_nat_gateway     = var.single_nat_gateway
  enable_vpc_endpoints   = var.enable_vpc_endpoints
  flow_log_bucket_arn    = module.logging.log_bucket_arn
  flow_log_kms_key_arn   = module.security_baseline.log_kms_key_arn
  cloudwatch_kms_key_arn = module.security_baseline.log_kms_key_arn
  log_retention_days     = var.log_retention_days

  tags = local.default_tags
}
