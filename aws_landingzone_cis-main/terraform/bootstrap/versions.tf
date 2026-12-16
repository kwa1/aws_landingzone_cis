##############################################################################
# terraform/bootstrap/versions.tf
#
# Local state only — do NOT add an S3 backend here.
# This workspace creates the S3 bucket used by other workspaces.
##############################################################################

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}
