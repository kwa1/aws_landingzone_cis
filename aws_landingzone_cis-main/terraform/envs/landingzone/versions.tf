##############################################################################
# envs/landingzone/versions.tf
#
# Provider and backend configuration.
#
# Remote state backend (S3 + DynamoDB locking) is configured here using
# partial configuration — supply the remaining values on the CLI or via
# a backend.hcl file:
#
#   terraform init \
#     -backend-config="bucket=<your-tfstate-bucket>" \
#     -backend-config="key=landingzone/terraform.tfstate" \
#     -backend-config="region=eu-west-2" \
#     -backend-config="dynamodb_table=<your-lock-table>" \
#     -backend-config="kms_key_id=<your-kms-key-id>"
#
# Or uncomment and fill in the backend block below for a fully-committed
# static backend configuration (never store secrets inline).
##############################################################################

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40.0"
    }
  }

  # ── Remote state backend ──────────────────────────────────────────────────
  # Uncomment and populate, or pass values via -backend-config flags / backend.hcl
  # backend "s3" {
  #   bucket         = "REPLACE_WITH_YOUR_TFSTATE_BUCKET"
  #   key            = "landingzone/terraform.tfstate"
  #   region         = "eu-west-2"
  #   encrypt        = true
  #   kms_key_id     = "REPLACE_WITH_YOUR_KMS_KEY_ID"
  #   dynamodb_table = "REPLACE_WITH_YOUR_LOCK_TABLE"
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.default_tags
  }
}
