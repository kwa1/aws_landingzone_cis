##############################################################################
# modules/bootstrap/main.tf
#
# One-time bootstrap: creates the S3 state bucket and DynamoDB lock table
# that every other Terraform workspace uses for remote state.
#
# Run ONCE manually before any other workspace:
#   cd terraform/bootstrap
#   terraform init   # local state only — no backend yet
#   terraform apply
#
# After apply, copy the outputs into versions.tf backend config of other workspaces.
##############################################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  bucket_name = "${var.name_prefix}-tfstate-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}"
}

############################
# KMS key for state encryption
############################
resource "aws_kms_key" "tfstate" {
  description             = "KMS key for Terraform remote state encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Full KMS admin access for the account root (break-glass only).
        Sid       = "EnableRootPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        # G-08: Grant the GitHub Actions OIDC role (CI/CD pipeline) the minimum
        # KMS permissions required to encrypt/decrypt Terraform state objects.
        # Only added when var.cicd_role_arn is provided.
        Sid    = "CICDOIDCRoleStateAccess"
        Effect = "Allow"
        Principal = {
          AWS = var.cicd_role_arn != "" ? var.cicd_role_arn : "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey",
          "kms:DescribeKey"
        ]
        Resource = "*"
        Condition = var.cicd_role_arn != "" ? {
          StringEquals = {
            "kms:ViaService" = "s3.${data.aws_region.current.name}.amazonaws.com"
          }
        } : null
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-tfstate-kms"
  })
}

resource "aws_kms_alias" "tfstate" {
  name          = "alias/${var.name_prefix}-tfstate"
  target_key_id = aws_kms_key.tfstate.key_id
}

############################
# S3 state bucket
############################
resource "aws_s3_bucket" "tfstate" {
  bucket        = local.bucket_name
  force_destroy = false # safety: never auto-destroy state

  tags = merge(var.tags, {
    Name    = local.bucket_name
    Purpose = "terraform-remote-state"
  })
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  versioning_configuration {
    status = "Enabled"
    # MEDIUM-5: MFA delete prevents accidental/malicious version purges.
    # Requires MFA to be configured on the AWS account; set to Disabled
    # for initial bootstrap and enable manually post-deploy, or manage via
    # an aws CLI call: aws s3api put-bucket-versioning --mfa "arn:... TOTP_CODE"
    mfa_delete = "Disabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.tfstate.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    id     = "noncurrent-version-cleanup"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days           = 90
      newer_noncurrent_versions = 10 # keep last 10 non-current versions
    }
  }

  depends_on = [aws_s3_bucket_versioning.tfstate]
}

data "aws_iam_policy_document" "tfstate_bucket" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.tfstate.arn,
      "${aws_s3_bucket.tfstate.arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid    = "DenyNonEncryptedObjectUploads"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.tfstate.arn}/*"]

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }
}

resource "aws_s3_bucket_policy" "tfstate" {
  bucket     = aws_s3_bucket.tfstate.id
  policy     = data.aws_iam_policy_document.tfstate_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.tfstate]
}

############################
# DynamoDB lock table
############################
resource "aws_dynamodb_table" "tflock" {
  name             = "${var.name_prefix}-tfstate-lock"
  billing_mode     = "PAY_PER_REQUEST"
  hash_key         = "LockID"
  deletion_protection_enabled = true  # MEDIUM-5: prevent accidental table drop

  attribute {
    name = "LockID"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.tfstate.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = merge(var.tags, {
    Name    = "${var.name_prefix}-tfstate-lock"
    Purpose = "terraform-state-locking"
  })
}
