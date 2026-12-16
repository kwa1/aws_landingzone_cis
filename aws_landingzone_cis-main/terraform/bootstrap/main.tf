##############################################################################
# terraform/bootstrap/main.tf
#
# Standalone workspace — run ONCE to create the S3 remote state bucket and
# DynamoDB lock table before initialising any other workspace.
#
# Usage:
#   cd terraform/bootstrap
#   terraform init
#   terraform plan -var="name_prefix=acme-lz" -var='tags={CostCenter="platform"}'
#   terraform apply
#
# After apply: use the `backend_config_snippet` output in versions.tf
##############################################################################

module "bootstrap" {
  source = "../modules/bootstrap"

  name_prefix = var.name_prefix
  tags        = var.tags
}
