##############################################################################
# modules/inspector-macie-analyzer/main.tf
#
# Enterprise security scanning services:
#   - AWS Inspector v2  (EC2 + ECR + Lambda vulnerability scanning)
#   - AWS Macie        (S3 sensitive data discovery)
#   - IAM Access Analyzer (finds overly-permissive resource-based policies)
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

############################
# AWS Inspector v2
############################
resource "aws_inspector2_enabler" "this" {
  count = var.enable_inspector ? 1 : 0

  account_ids    = [data.aws_caller_identity.current.account_id]
  resource_types = ["ECR", "EC2", "LAMBDA"]
}

############################
# AWS Macie v2
############################
resource "aws_macie2_account" "this" {
  count = var.enable_macie ? 1 : 0

  # MEDIUM-2 FIX: FIFTEEN_MINUTES is the fastest option; use SIX_HOURS only
  # if cost is a concern. High-severity findings warrant immediate visibility.
  finding_publishing_frequency = var.macie_finding_frequency
  status                       = "ENABLED"
}

# HIGH-3 FIX: Filter action was ARCHIVE on High/Critical — that SUPPRESSED them.
# Correct logic: ARCHIVE (suppress) LOW/MEDIUM findings; High/Critical flow through
# to Security Hub and EventBridge unfiltered.
resource "aws_macie2_findings_filter" "suppress_low_medium" {
  count       = var.enable_macie ? 1 : 0
  name        = "${var.name_prefix}-suppress-low-medium"
  action      = "ARCHIVE"
  description = "Suppress LOW and MEDIUM severity findings; High/Critical flow through unfiltered"
  position    = 1

  finding_criteria {
    criterion {
      field  = "severity.description"
      eq     = ["Low", "Medium"]
      not_eq = []
    }
  }

  depends_on = [aws_macie2_account.this]
}

############################
# IAM Access Analyzer
############################
resource "aws_accessanalyzer_analyzer" "this" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.name_prefix}-access-analyzer"
  type          = var.access_analyzer_type # ACCOUNT or ORGANIZATION

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-access-analyzer"
  })
}
