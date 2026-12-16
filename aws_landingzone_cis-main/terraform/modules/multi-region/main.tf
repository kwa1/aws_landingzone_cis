##############################################################################
# modules/multi-region/main.tf
#
# R-06: Enable GuardDuty, Security Hub, and AWS Config in secondary regions.
#
# This module is called once per additional region using the alias provider
# pattern. The root workspace creates one provider alias per region and calls
# this module for each. See envs/landingzone/main.tf for the pattern.
#
# Resources per region:
#   - GuardDuty detector (delegated admin if security_account_id is set)
#   - Security Hub account + CIS and AFSBP standards subscriptions
#   - AWS Config recorder + delivery channel (logs to central S3 bucket in
#     primary region via cross-region delivery)
#   - Security Hub findings aggregator link (links to primary region hub)
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
}

##############################################################################
# GuardDuty
##############################################################################
resource "aws_guardduty_detector" "this" {
  enable                       = true
  finding_publishing_frequency = var.guardduty_finding_frequency

  tags = merge(var.tags, { Region = local.region })
}

resource "aws_guardduty_detector_feature" "s3_data_events" {
  detector_id = aws_guardduty_detector.this.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "eks_audit_logs" {
  detector_id = aws_guardduty_detector.this.id
  name        = "EKS_AUDIT_LOGS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "ebs_malware" {
  detector_id = aws_guardduty_detector.this.id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}

##############################################################################
# Security Hub + standards
##############################################################################
resource "aws_securityhub_account" "this" {}

resource "aws_securityhub_standards_subscription" "cis" {
  depends_on    = [aws_securityhub_account.this]
  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
}

resource "aws_securityhub_standards_subscription" "afsbp" {
  depends_on    = [aws_securityhub_account.this]
  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

# Link this region's hub to the primary region aggregator
resource "aws_securityhub_finding_aggregator" "this" {
  count        = var.is_aggregator_region ? 1 : 0
  linking_mode = "ALL_REGIONS"

  depends_on = [aws_securityhub_account.this]
}

##############################################################################
# AWS Config (record all, deliver to central S3 in primary region)
##############################################################################
resource "aws_iam_role" "config" {
  name = "${var.name_prefix}-config-role-${local.region}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_s3" {
  name = "${var.name_prefix}-config-s3-${local.region}"
  role = aws_iam_role.config.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketAcl", "s3:ListBucket", "s3:GetBucketLocation"]
        Resource = var.log_bucket_arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${var.log_bucket_arn}/config/${local.region}/AWSLogs/${local.account_id}/Config/*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = var.kms_key_arn
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name_prefix}-recorder-${local.region}"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = false # only primary region records global
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name_prefix}-delivery-${local.region}"
  s3_bucket_name = var.log_bucket_name
  s3_key_prefix  = "config/${local.region}"

  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}
