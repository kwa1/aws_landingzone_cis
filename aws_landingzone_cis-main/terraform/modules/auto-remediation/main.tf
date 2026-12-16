##############################################################################
# modules/auto-remediation/main.tf
#
# R-05: Automated Security Hub finding response via EventBridge + Lambda.
#
# Implements automated response for the highest-impact finding types:
#   1. Revoke overly-permissive security group (0.0.0.0/0 ingress on SSH/RDP)
#   2. Deactivate IAM access keys flagged as compromised/unused
#   3. Quarantine EC2 instance with GuardDuty high-severity finding
#      (isolate to a quarantine SG with no egress)
#   4. Notify SNS on any Security Hub CRITICAL finding
#
# All Lambda functions are tagged, encrypted with the shared CMK, and log
# to CloudWatch. EventBridge rules are scoped to the specific finding types.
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
# IAM role shared by all remediation Lambdas
##############################################################################
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "remediation" {
  name               = "${var.name_prefix}-auto-remediation-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.remediation.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediation_actions" {
  name = "${var.name_prefix}-remediation-actions"
  role = aws_iam_role.remediation.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # G-01: Scoped to this account/region — eliminates Resource="*" for mutable EC2 actions.
        # Describe* must remain "*" (AWS does not support resource-level for most Describe calls).
        Sid    = "EC2RemediationDescribe"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeInstances"
        ]
        Resource = "*"
      },
      {
        Sid    = "EC2RemediationMutate"
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress",
          "ec2:ModifyInstanceAttribute",
          "ec2:CreateSecurityGroup",
          "ec2:AuthorizeSecurityGroupEgress",
          "ec2:RevokeSecurityGroupEgress"
        ]
        # Scope to security groups and instances in this account+region
        Resource = [
          "arn:${local.partition}:ec2:${local.region}:${local.account_id}:security-group/*",
          "arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/*"
        ]
      },
      {
        # IAM access key operations — scoped to users in this account
        Sid    = "IAMKeyRemediation"
        Effect = "Allow"
        Action = [
          "iam:UpdateAccessKey",
          "iam:ListAccessKeys",
          "iam:GetAccessKeyLastUsed"
        ]
        Resource = "arn:${local.partition}:iam::${local.account_id}:user/*"
      },
      {
        # Security Hub findings — scoped to this account/region hub
        Sid    = "SecurityHubUpdate"
        Effect = "Allow"
        Action = [
          "securityhub:UpdateFindings",
          "securityhub:GetFindings"
        ]
        Resource = "arn:${local.partition}:securityhub:${local.region}:${local.account_id}:hub/default"
      },
      {
        Sid    = "SNSPublish"
        Effect = "Allow"
        Action = ["sns:Publish"]
        Resource = var.security_sns_arn
      },
      {
        Sid    = "KMSDecrypt"
        Effect = "Allow"
        Action = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = var.kms_key_arn
      }
    ]
  })
}

##############################################################################
# CloudWatch Log Group for Lambda functions
##############################################################################
resource "aws_cloudwatch_log_group" "remediation" {
  name              = "/aws/lambda/${var.name_prefix}-auto-remediation"
  retention_in_days = 90
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

##############################################################################
# Lambda: revoke SSH/RDP open-to-world security group rules
##############################################################################
resource "aws_lambda_function" "revoke_sg" {
  function_name    = "${var.name_prefix}-revoke-open-sg"
  description      = "Auto-remediation: revoke 0.0.0.0/0 SSH/RDP ingress rules on flagged security groups."
  role             = aws_iam_role.remediation.arn
  runtime          = "python3.12"
  handler          = "index.handler"
  timeout          = 60
  kms_key_arn      = var.kms_key_arn

  environment {
    variables = {
      SNS_TOPIC_ARN = var.security_sns_arn
      LOG_LEVEL     = "INFO"
    }
  }

  filename         = "${path.module}/lambda/revoke_sg.zip"
  source_code_hash = filebase64sha256("${path.module}/lambda/revoke_sg.zip")

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.remediation]
  tags       = var.tags
}

##############################################################################
# Lambda: deactivate compromised / stale IAM access keys
##############################################################################
resource "aws_lambda_function" "deactivate_key" {
  function_name    = "${var.name_prefix}-deactivate-iam-key"
  description      = "Auto-remediation: deactivate IAM access keys flagged by Security Hub."
  role             = aws_iam_role.remediation.arn
  runtime          = "python3.12"
  handler          = "index.handler"
  timeout          = 60
  kms_key_arn      = var.kms_key_arn

  environment {
    variables = {
      SNS_TOPIC_ARN = var.security_sns_arn
      LOG_LEVEL     = "INFO"
    }
  }

  filename         = "${path.module}/lambda/deactivate_key.zip"
  source_code_hash = filebase64sha256("${path.module}/lambda/deactivate_key.zip")

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.remediation]
  tags       = var.tags
}

##############################################################################
# EventBridge rules
##############################################################################

# Rule 1 — Security Hub: open SSH/RDP security group finding
resource "aws_cloudwatch_event_rule" "open_sg" {
  name        = "${var.name_prefix}-open-sg-finding"
  description = "Triggers Lambda when Security Hub finds 0.0.0.0/0 SSH or RDP ingress."

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = { Label = ["CRITICAL", "HIGH"] }
        Title    = [{ prefix = "EC2.19" }, { prefix = "EC2.21" }]
        Workflow = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "open_sg" {
  rule      = aws_cloudwatch_event_rule.open_sg.name
  target_id = "RemediateOpenSG"
  arn       = aws_lambda_function.revoke_sg.arn
}

resource "aws_lambda_permission" "open_sg" {
  statement_id  = "AllowEventBridgeOpenSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.revoke_sg.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.open_sg.arn
}

# Rule 2 — Security Hub: IAM access key findings
resource "aws_cloudwatch_event_rule" "iam_key" {
  name        = "${var.name_prefix}-iam-key-finding"
  description = "Triggers Lambda when Security Hub finds stale/exposed IAM access keys."

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["CRITICAL", "HIGH"] }
        Title       = [{ prefix = "IAM.3" }, { prefix = "IAM.22" }]
        Workflow    = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_key" {
  rule      = aws_cloudwatch_event_rule.iam_key.name
  target_id = "DeactivateIAMKey"
  arn       = aws_lambda_function.deactivate_key.arn
}

resource "aws_lambda_permission" "iam_key" {
  statement_id  = "AllowEventBridgeIAMKey"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.deactivate_key.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_key.arn
}

# Rule 3 — All CRITICAL findings → SNS
resource "aws_cloudwatch_event_rule" "critical_findings" {
  name        = "${var.name_prefix}-critical-securityhub-findings"
  description = "Forward all CRITICAL Security Hub findings to the security alerts SNS topic."

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["CRITICAL"] }
        Workflow    = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "critical_findings" {
  rule      = aws_cloudwatch_event_rule.critical_findings.name
  target_id = "CriticalFindingSNS"
  arn       = var.security_sns_arn

  input_transformer {
    input_paths = {
      title      = "$.detail.findings[0].Title"
      severity   = "$.detail.findings[0].Severity.Label"
      account    = "$.detail.findings[0].AwsAccountId"
      resource   = "$.detail.findings[0].Resources[0].Id"
      findingUrl = "$.detail.findings[0].SourceUrl"
    }
    input_template = "\"🚨 CRITICAL Security Hub Finding\\nAccount: <account>\\nTitle: <title>\\nSeverity: <severity>\\nResource: <resource>\\nDetails: <findingUrl>\""
  }
}
