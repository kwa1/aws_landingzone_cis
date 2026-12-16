##############################################################################
# envs/landingzone/variables.tf
##############################################################################

variable "project_name" {
  description = "Short name used for resource naming (e.g. 'acme-lz')."
  type        = string
  default     = "lz"
}

variable "environment" {
  description = "Environment name (e.g. prod, dev, staging)."
  type        = string
  default     = "prod"
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "eu-west-2"
}

# ── Network ──────────────────────────────────────────────────────────────────

variable "vpc_cidr" {
  description = "CIDR block for the VPC (must be /16 for the NACL subnet calculations)."
  type        = string
  default     = "10.0.0.0/16"
}

variable "az_count" {
  description = "Number of Availability Zones to use (2 or 3 recommended)."
  type        = number
  default     = 3
}

variable "enable_nat_gateway" {
  description = "Whether to create NAT Gateways for private subnet egress."
  type        = bool
  default     = true
}

variable "single_nat_gateway" {
  description = "Use a single NAT Gateway (cost-saving but less resilient). Set false for production."
  type        = bool
  default     = false
}

variable "enable_vpc_endpoints" {
  description = "Enable gateway/interface VPC endpoints for private AWS service access (SSM, S3, KMS, etc.)."
  type        = bool
  default     = true
}

# ── Logging ───────────────────────────────────────────────────────────────────

variable "log_retention_days" {
  description = "CloudWatch log group retention in days for VPC Flow Logs."
  type        = number
  default     = 365
}

variable "log_expiration_days" {
  description = "Number of days after which log objects are expired from the S3 log bucket."
  type        = number
  default     = 3650 # 10 years; adjust per your data-retention policy
}

variable "cloudtrail_log_retention_days" {
  description = "CloudWatch log group retention in days for CloudTrail logs."
  type        = number
  default     = 365
}

# ── Security Hub ──────────────────────────────────────────────────────────────

variable "enable_security_hub_cis" {
  description = "Subscribe Security Hub to the CIS AWS Foundations Benchmark standard."
  type        = bool
  default     = true
}

variable "enable_security_hub_afsbp" {
  description = "Subscribe Security Hub to AWS Foundational Security Best Practices."
  type        = bool
  default     = true
}

variable "security_hub_cis_standard_arn" {
  description = "Override the CIS standard ARN for non-commercial partitions or specific CIS versions. Leave empty for CIS v1.4.0."
  type        = string
  default     = ""
}

# ── CloudTrail ────────────────────────────────────────────────────────────────

variable "is_organization_trail" {
  description = "Set true when deploying from an AWS Organizations management account (creates an org-level trail)."
  type        = bool
  default     = false
}

# ── Alerting ──────────────────────────────────────────────────────────────────

variable "alarm_email" {
  description = "Email address to subscribe to the security alerts SNS topic (CIS 4.x alarms). Leave empty to skip."
  type        = string
  default     = ""
}

# ── Detection frequencies ─────────────────────────────────────────────────────

variable "guardduty_finding_frequency" {
  description = "How often GuardDuty publishes findings: FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.guardduty_finding_frequency)
    error_message = "Must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "alarm_ok_notifications" {
  description = "Send SNS notification when a CIS alarm clears (OK state). Set false to reduce notification noise."
  type        = bool
  default     = false
}

# ── Enterprise scanning ───────────────────────────────────────────────────────

variable "enable_inspector" {
  description = "Enable AWS Inspector v2 for EC2, ECR, and Lambda vulnerability scanning."
  type        = bool
  default     = true
}

variable "enable_macie" {
  description = "Enable AWS Macie v2 for S3 sensitive data discovery."
  type        = bool
  default     = true
}

variable "macie_finding_frequency" {
  description = "How often Macie publishes findings: FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  type        = string
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.macie_finding_frequency)
    error_message = "Must be FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}

variable "enable_access_analyzer" {
  description = "Enable IAM Access Analyzer."
  type        = bool
  default     = true
}

variable "access_analyzer_type" {
  description = "IAM Access Analyzer scope: ACCOUNT or ORGANIZATION."
  type        = string
  default     = "ACCOUNT"

  validation {
    condition     = contains(["ACCOUNT", "ORGANIZATION"], var.access_analyzer_type)
    error_message = "access_analyzer_type must be ACCOUNT or ORGANIZATION."
  }
}


# ── R-08: CloudTrail Insights ──────────────────────────────────────────────────

variable "enable_cloudtrail_insights" {
  description = "Enable CloudTrail Insights to detect unusual API rates and error rates (R-08)."
  type        = bool
  default     = true
}

# ── G-06: S3 Server Access Logging ───────────────────────────────────────────

variable "log_access_log_target_bucket_id" {
  description = "ID of a separate S3 bucket to receive server access logs for the log bucket. Leave empty to use self-logging."
  type        = string
  default     = ""
}

# ── G-07: Cross-region S3 Replication ────────────────────────────────────────

variable "log_replication_destination_bucket_arn" {
  description = "ARN of the destination S3 bucket in a secondary region for log bucket cross-region replication. Leave empty to disable."
  type        = string
  default     = ""
}

variable "log_replication_destination_kms_key_arn" {
  description = "KMS key ARN in the destination region for encrypting replicated log objects. Leave empty to use the source key (only valid intra-region)."
  type        = string
  default     = ""
}

# ── R-09: S3 Object Lock (WORM) ───────────────────────────────────────────────

variable "enable_object_lock" {
  description = "Enable S3 Object Lock (WORM) COMPLIANCE mode on the log bucket. Must be set at bucket creation time (R-09)."
  type        = bool
  default     = false
}

variable "object_lock_days" {
  description = "COMPLIANCE mode retention in days for log bucket objects. Only applies when enable_object_lock = true."
  type        = number
  default     = 365
}

# ── R-01: Organizations ───────────────────────────────────────────────────────

variable "is_management_account" {
  description = "Set true when deploying from the AWS Organizations management account (enables SCPs + delegated admin)."
  type        = bool
  default     = false
}

variable "org_root_id" {
  description = "AWS Organizations root ID (r-xxxx). Required when is_management_account = true."
  type        = string
  default     = ""
}

variable "security_account_id" {
  description = "AWS account ID of the security/audit account for delegated admin. Leave empty to skip."
  type        = string
  default     = ""
}

variable "approved_regions" {
  description = "AWS regions where API calls are permitted. All others are denied by SCP."
  type        = list(string)
  default     = ["eu-west-2", "eu-west-1", "us-east-1"]
}

variable "required_tags" {
  description = "Tag keys that must be present on key resources. Empty list disables tagging SCP."
  type        = list(string)
  default     = ["Project", "Environment", "Owner", "CostCenter"]
}

# ── R-02: IAM Identity Center / SSO ──────────────────────────────────────────

variable "sso_instance_arn" {
  description = "ARN of the IAM Identity Center SSO instance. Leave empty to skip SSO permission set creation."
  type        = string
  default     = ""
}

variable "sso_account_assignments" {
  description = "List of permission set → group/user → account assignments for IAM Identity Center."
  type = list(object({
    account_id     = string
    permission_set = string
    principal_id   = string
    principal_type = string
  }))
  default = []
}

# ── R-04: Network Firewall ────────────────────────────────────────────────────

variable "enable_network_firewall" {
  description = "Deploy AWS Network Firewall with egress domain filtering in private-app subnets (R-04)."
  type        = bool
  default     = false
}

# firewall_subnet_ids is now an OUTPUT of the vpc module (G-02 fix) — no longer
# a root-level input variable. The entry below is kept as a comment for reference.
# variable "firewall_subnet_ids" { ... }  # removed — sourced from module.vpc.firewall_subnet_ids

variable "firewall_allowed_egress_domains" {
  description = "Domain allowlist for HTTPS/HTTP egress through the Network Firewall."
  type        = list(string)
  default     = [".amazonaws.com", ".github.com", ".docker.io", ".docker.com", ".pypi.org", ".npmjs.com", ".ubuntu.com"]
}

# ── R-07: WAF + Shield Advanced ───────────────────────────────────────────────

variable "waf_scope" {
  description = "WAF WebACL scope: REGIONAL (ALB/API GW in this region) or CLOUDFRONT (us-east-1 provider required)."
  type        = string
  default     = "REGIONAL"
}

variable "waf_rate_limit" {
  description = "Max requests per IP per 5 minutes before WAF blocks (rate-limiting rule)."
  type        = number
  default     = 2000
}

variable "enable_shield_advanced" {
  description = "Subscribe to AWS Shield Advanced (~USD 3000/month). Required for SRT access and advanced DDoS protection."
  type        = bool
  default     = false
}

variable "shield_protected_resources" {
  description = "Map of name → resource ARN to protect with Shield Advanced (ALBs, CloudFront, EIPs, Route53 zones)."
  type        = map(string)
  default     = {}
}


# ── Misc ──────────────────────────────────────────────────────────────────────

variable "tags" {
  description = "Additional tags to merge into all resource tags."
  type        = map(string)
  default     = {}
}
