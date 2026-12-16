##############################################################################
# modules/waf-shield/main.tf
#
# R-07: AWS WAF v2 WebACL + AWS Shield Advanced subscription.
#
# Creates:
#   - WAF v2 WebACL with:
#       * AWS Managed Rules: Core Rule Set (CRS), Known Bad Inputs, IP Reputation
#       * Rate-based rule (DDoS L7 mitigation)
#       * Bot Control (optional)
#   - Shield Advanced subscription (account-level, one per payer)
#   - Shield Advanced protection for CloudFront/ALB/NLB/EIP resources
#   - WAF logging to central S3 bucket (Kinesis Firehose delivery stream)
#
# scope = "CLOUDFRONT"  → deployed in us-east-1 (CloudFront requirement)
# scope = "REGIONAL"    → deployed in workload region, associates with ALBs
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
}

##############################################################################
# WAF v2 WebACL
##############################################################################
resource "aws_wafv2_web_acl" "this" {
  name        = "${var.name_prefix}-web-acl"
  description = "Enterprise WAF — CRS, Known Bad Inputs, IP Reputation, Rate Limiting."
  scope       = var.waf_scope

  default_action {
    allow {}
  }

  # 1 — AWS Managed: Core Rule Set
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-crs"
      sampled_requests_enabled   = true
    }
  }

  # 2 — AWS Managed: Known Bad Inputs (Log4J, SSRF, etc.)
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-known-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  # 3 — AWS Managed: IP Reputation (Threat Intel feed)
  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 30
    override_action { none {} }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  # 4 — Rate-based rule (L7 DDoS / brute-force mitigation)
  rule {
    name     = "RateLimitRule"
    priority = 40
    action { block {} }
    statement {
      rate_based_statement {
        limit              = var.rate_limit_per_5min
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name_prefix}-web-acl"
    sampled_requests_enabled   = true
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-web-acl"
  })
}

##############################################################################
# WAF logging → Kinesis Firehose → S3
##############################################################################
resource "aws_iam_role" "firehose" {
  name = "${var.name_prefix}-waf-firehose-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "firehose.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "firehose_s3" {
  name = "${var.name_prefix}-waf-firehose-s3"
  role = aws_iam_role.firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject"]
        Resource = [var.log_bucket_arn, "${var.log_bucket_arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.kms_key_arn
      }
    ]
  })
}

# WAF log delivery stream — name MUST start with "aws-waf-logs-"
resource "aws_kinesis_firehose_delivery_stream" "waf" {
  name        = "aws-waf-logs-${var.name_prefix}"
  destination = "extended_s3"

  extended_s3_configuration {
    role_arn           = aws_iam_role.firehose.arn
    bucket_arn         = var.log_bucket_arn
    prefix             = "waf-logs/"
    error_output_prefix = "waf-logs-errors/"

    kms_key_arn = var.kms_key_arn

    buffering_size     = 5
    buffering_interval = 300
  }

  tags = var.tags
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  log_destination_configs = [aws_kinesis_firehose_delivery_stream.waf.arn]
  resource_arn            = aws_wafv2_web_acl.this.arn
}

##############################################################################
# AWS Shield Advanced
##############################################################################
resource "aws_shield_subscription" "this" {
  count      = var.enable_shield_advanced ? 1 : 0
  auto_renew = "ENABLED"
}

# Protect resources passed in as var.shield_protected_resources
resource "aws_shield_protection" "resources" {
  for_each = var.enable_shield_advanced ? var.shield_protected_resources : {}

  name         = "${var.name_prefix}-shield-${each.key}"
  resource_arn = each.value

  depends_on = [aws_shield_subscription.this]
}
