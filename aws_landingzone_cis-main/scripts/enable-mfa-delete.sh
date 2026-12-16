#!/usr/bin/env bash
##############################################################################
# scripts/enable-mfa-delete.sh
#
# R-10: Enable MFA Delete on the Terraform state S3 bucket.
#
# MFA Delete requires the ROOT account credentials and an MFA device.
# This script automates the enablement step that cannot be done via Terraform.
#
# Prerequisites:
#   1. AWS CLI v2 installed and configured with ROOT account credentials
#      (or a temporary root session via STS AssumeRoot)
#   2. An MFA device registered to the root account
#   3. The state bucket name (from bootstrap output: tfstate_bucket_name)
#
# Usage:
#   chmod +x scripts/enable-mfa-delete.sh
#   BUCKET_NAME=acme-lz-tfstate-123456789012-eu-west-2 \
#   MFA_SERIAL=arn:aws:iam::123456789012:mfa/root-account-mfa-device \
#   MFA_TOKEN=123456 \
#   ./scripts/enable-mfa-delete.sh
##############################################################################

set -euo pipefail

BUCKET_NAME="${BUCKET_NAME:?Set BUCKET_NAME to the state bucket name}"
MFA_SERIAL="${MFA_SERIAL:?Set MFA_SERIAL to your root MFA device ARN (arn:aws:iam::ACCOUNT:mfa/...)}"
MFA_TOKEN="${MFA_TOKEN:?Set MFA_TOKEN to the current 6-digit TOTP code}"

echo "Enabling MFA Delete on bucket: ${BUCKET_NAME}"
echo "MFA Serial: ${MFA_SERIAL}"

aws s3api put-bucket-versioning \
  --bucket "${BUCKET_NAME}" \
  --versioning-configuration Status=Enabled,MFADelete=Enabled \
  --mfa "${MFA_SERIAL} ${MFA_TOKEN}"

echo "Done. Verifying..."

STATUS=$(aws s3api get-bucket-versioning --bucket "${BUCKET_NAME}" --query 'MFADelete' --output text)
echo "MFADelete status: ${STATUS}"

if [[ "${STATUS}" == "Enabled" ]]; then
  echo "✅ MFA Delete successfully enabled on ${BUCKET_NAME}"
else
  echo "❌ MFA Delete status is '${STATUS}' — expected 'Enabled'. Check permissions."
  exit 1
fi
