# aws_landingzone_cis
Created a security-first AWS landing zone baseline in Terraform (VPC + account/network security controls) under terraform/.
########################################################
#########################################################
# AWS Secure Landing Zone + VPC (Terraform)

This repository provides a security-first AWS baseline implemented in Terraform. It is designed to align with common controls from the **CIS AWS Foundations Benchmark** and AWS security best practices (defense-in-depth, least privilege, encryption by default, centralized logging, and secure networking).

> **Important:** “CIS compliant” depends on your organization’s full control set, evidence processes, and account structure. This code implements a strong technical baseline aligned to many CIS/AWS Foundational controls, but you should validate against your exact CIS version and audit requirements.

## What this includes

### 1) Network (VPC module)
- Dedicated VPC (no reliance on default VPC)
- 3-AZ layout with **public**, **private-app**, and **private-data (isolated)** subnets
- No automatic public IP assignment on private subnets
- Internet Gateway for public tier only
- NAT Gateways for controlled egress from private subnets (one per AZ by default)
- VPC Flow Logs to CloudWatch Logs and S3 (encrypted)
- DNS support + DNS hostnames enabled
- Default security group locked down (no inbound/outbound rules)
- Optional VPC endpoints for private access to AWS services (S3, DynamoDB, SSM, EC2 messages, Logs, KMS, STS)
- Network ACLs with explicit, restrictive rules per tier (configurable)

### 2) Security baseline (security-baseline module)
- AWS account-level S3 Block Public Access
- EBS encryption by default (with KMS key)
- IAM account password policy (CIS-aligned defaults)
- GuardDuty enabled (all data sources supported by provider)
- Security Hub enabled with standards:
  - CIS AWS Foundations Benchmark
  - AWS Foundational Security Best Practices
- AWS Config recorder, delivery channel, and configuration recorder status
- CloudTrail (multi-region, log file validation, KMS-encrypted, CloudWatch integration)
- KMS keys for logging/encryption with rotation enabled

### 3) Centralized logging (logging module)
- Secure S3 log bucket (versioned, encrypted, blocked public access, TLS-only)
- Lifecycle policies for cost control
- Bucket policy allowing CloudTrail/Config/VPC Flow Logs delivery as configured

## Structure

```text
terraform/
  README.md
  envs/
    landingzone/
      main.tf
      variables.tf
      outputs.tf
      terraform.tfvars.example
      versions.tf
  modules/
    vpc/
    security-baseline/
    logging/
```

## Prerequisites
- Terraform >= 1.6
- AWS credentials with permissions to create the resources (ideally run in a bootstrap/admin role)
- An AWS region selected (example: `eu-west-2`)

## Quick start

```bash
cd terraform/envs/landingzone
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars (project_name, region, tags, etc.)
terraform init
terraform plan
terraform apply
```

## Security-by-design decisions (high level)
- **Encryption by default:** KMS CMKs for logs/EBS/CloudTrail; S3 bucket server-side encryption.
- **Least privilege & reduced exposure:** private subnets for workloads; no public IPs by default; locked-down default SG; VPC endpoints for private service access.
- **Auditability:** multi-region CloudTrail, Config recording, Security Hub, GuardDuty, VPC Flow Logs.
- **Secure defaults:** S3 public access blocked at account and bucket level; TLS-only bucket policy; IAM password policy.
- **Defense in depth:** network segmentation (public/private/isolated), NACLs, SG controls, centralized logging.

## CIS AWS Foundations alignment (examples)
This baseline supports (among others) controls in these areas:
- **Identity & IAM:** strong account password policy (CIS IAM section)
- **Logging:** CloudTrail enabled multi-region with validation and encryption; VPC Flow Logs; Config enabled (CIS Logging/Monitoring sections)
- **Monitoring:** GuardDuty and Security Hub enabled (supports monitoring/detection posture)
- **Networking:** restricted default security group; segmented subnets; limited public exposure (CIS Networking section)
- **Data protection:** EBS default encryption; S3 public access blocking; KMS key rotation

Map exact control IDs to your adopted CIS version during compliance review.

## Production hardening / next steps (recommended)
- Use an **AWS Organizations** multi-account landing zone (management, log archive, security/audit, shared services, workloads) with AWS Control Tower for full enterprise landing zone governance.
- Centralize logs to a dedicated **Log Archive** account with restrictive access and SCPs.
- Add SCPs (deny disabling CloudTrail/Config/GuardDuty, restrict regions, require IMDSv2, etc.).
- Enable AWS IAM Identity Center (SSO), remove long-lived IAM user keys, enforce MFA.
- Add AWS Config rules / conformance packs mapped to your CIS version.
- Add WAF, Shield, Inspector, Macie as needed.
- Use customer-managed NAT/firewall inspection (AWS Network Firewall) for stricter egress control.
- Integrate alerts (SNS/Security Hub findings to ticketing/SIEM).
- Review NACL rules against your application ports and tighten further.

## Notes
- Some services (Security Hub/GuardDuty/Config) are regional; this module deploys them in the selected region. For multi-region coverage, deploy per region.
- CloudTrail can be configured as organization trail when used in an Organizations management account (`is_organization_trail = true`).
- Running this will incur AWS costs (NAT Gateways, Config, GuardDuty, Security Hub, log storage, endpoints).
