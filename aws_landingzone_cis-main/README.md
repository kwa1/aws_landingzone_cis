# AWS Secure Landing Zone — CIS Foundations Benchmark Baseline

A **production-ready, enterprise-grade** AWS landing zone implemented in Terraform. Designed for security-first deployments aligned to the **CIS AWS Foundations Benchmark v1.4.0** and AWS security best practices: defense-in-depth, least privilege, encryption everywhere, centralised logging, and continuous compliance monitoring.

> **Important:** "CIS compliant" depends on your organisation's full control set, evidence processes, and account structure. This code implements a strong technical baseline aligned to CIS/AWS Foundational controls, but you should validate against your exact CIS version and audit requirements.

---

## What This Includes

### 1) KMS (`modules/kms`)
- Dedicated Customer Master Key (CMK) with annual key rotation and 30-day deletion window
- Key policy grants scoped to: root account, CloudTrail, CloudWatch Logs, AWS Config, VPC Flow Logs delivery service — each with an encryption-context condition
- Shared by all modules — created first to break the circular dependency between logging and security-baseline

### 2) Centralised Logging (`modules/logging`)
- Secure S3 log bucket: versioned, KMS-encrypted (CMK), all public access blocked, TLS-only bucket policy, `BucketOwnerEnforced` ownership
- Lifecycle: → `STANDARD_IA` after 90 days → `GLACIER` after 365 days → expire after 3650 days (10 yr)
- Optional S3 Object Lock in `COMPLIANCE` mode (WORM) for PCI-DSS / HIPAA / SOX (`enable_object_lock`)
- **S3 server access logging** — every request to the log bucket is recorded (`access_log_target_bucket_id`; defaults to self-logging under `s3-access-logs/`)
- **Cross-region replication (CRR)** — optional DR copy to a secondary bucket in a separate region (`replication_destination_bucket_arn` + `replication_destination_kms_key_arn`); uses a least-privilege IAM replication role
- Bucket policy permitting CloudTrail, Config, and VPC Flow Logs delivery with `aws:SourceAccount` conditions

### 3) Security Baseline (`modules/security-baseline`)
- AWS account-level S3 Block Public Access (CIS 2.1.3)
- EBS encryption by default with the shared CMK (CIS 2.2.1)
- IAM account password policy: 14 chars, complexity, 90-day expiry, 24-history (CIS 1.8–1.11)
- GuardDuty with 5 protection features: S3 Data Events, EKS Audit Logs, EBS Malware, RDS Login Events, Lambda Network Logs
- Security Hub subscribed to: CIS AWS Foundations Benchmark v1.4.0 and AWS Foundational Security Best Practices v1.0.0
- AWS Config: configuration recorder (all resources + global), delivery channel, recorder status enabled
- CloudTrail: multi-region, log file validation, KMS-encrypted, CloudWatch Logs integration, optional org trail
- CloudTrail Insights: `ApiCallRateInsight` + `ApiErrorRateInsight` (optional, `enable_cloudtrail_insights`)
- S3 data events recorded for all buckets (CIS 3.11)

### 4) CIS Alerting (`modules/alerting`)
- Encrypted SNS topic for security alerts (optional email subscription)
- 15 CloudWatch metric filters + alarms covering **every** CIS v1.4.0 Monitoring control (4.1–4.15):
  - Unauthorized API calls, root usage, MFA-less console sign-in, IAM policy changes, CloudTrail changes, console auth failures, CMK disable/delete, S3 policy changes, Config changes, SG changes, NACL changes, gateway changes, route table changes, VPC changes, Organizations changes

### 5) Auto-Remediation (`modules/auto-remediation`)
- EventBridge rules scoped to Security Hub finding types → Lambda triggers
- **Lambda 1 — revoke open SG:** auto-revokes 0.0.0.0/0 SSH/RDP ingress rules (EC2.19 / EC2.21 findings)
- **Lambda 2 — deactivate IAM key:** deactivates stale/exposed IAM access keys (IAM.3 / IAM.22 findings)
- **Rule 3:** all `CRITICAL` findings forwarded to SNS with structured message
- IAM role scoped to account+region ARNs: EC2 mutate → `security-group/*` + `instance/*`; IAM keys → `user/*`; SecurityHub → `hub/default`
- Lambda ZIPs built by `make build-lambdas` before any `terraform plan`

### 6) Enterprise Security Scanning (`modules/inspector-macie-analyzer`)
- **AWS Inspector v2** — EC2, ECR, and Lambda vulnerability scanning
- **AWS Macie v2** — S3 sensitive data discovery, findings filter
- **IAM Access Analyzer** — detects overly-permissive resource-based policies (ACCOUNT or ORGANIZATION scope)

### 7) AWS Organizations + SCPs (`modules/organizations`)
- 5 Service Control Policies:
  1. `deny-disable-security` — prevents disabling CloudTrail, Config, GuardDuty, Security Hub
  2. `restrict-regions` — allow-lists approved regions via SCP
  3. `require-imdsv2` — enforces IMDSv2 on all EC2 `RunInstances` calls
  4. `enforce-tagging` — requires `Project`, `Environment`, `Owner`, `CostCenter` tags on key resources
  5. `deny-root-actions` — `Deny + NotAction` on an allow-list of 8 root-only operations (MFA management, support), conditioned on `aws:PrincipalType = Root`
- AWS Config multi-account aggregator
- Delegated admin registration for GuardDuty, Security Hub, Config, Inspector

### 8) IAM Identity Center / SSO (`modules/sso-iam-identity-center`)
- 4 permission sets: `admin`, `power_user`, `read_only`, `security_audit`
- SCP denying IAM user console sign-in (enforces SSO-only access)
- Account assignments configurable via `sso_account_assignments` tfvar

### 9) WAF + Shield Advanced (`modules/waf-shield`)
- WAF v2 WebACL with 4 managed rule groups: AWS Core Rule Set, Known Bad Inputs, IP Reputation List, rate-limiting rule
- WAF access logs → Kinesis Firehose → S3 (KMS-encrypted)
- Optional Shield Advanced subscription + per-resource protection (`shield_protected_resources`)

### 10) Network (`modules/vpc`)
- Dedicated VPC — no reliance on the default VPC
- 3-AZ layout: **public**, **private-app**, and **private-data (isolated)** subnets
- **Dedicated `/28` Network Firewall subnets** per AZ (auto-provisioned when `enable_network_firewall = true`)
- Conditional egress routing: when Network Firewall is disabled → private-app routes directly to NAT gateway; when enabled → private-app routes through firewall endpoint, firewall subnet routes onward to NAT
- VPC Flow Logs to both CloudWatch Logs and S3 (KMS-encrypted)
- Default security group locked to zero rules (CIS 5.3); default NACL set to deny-all
- Optional VPC endpoints: S3, DynamoDB (gateway); SSM, EC2 messages, Logs, KMS, STS, EC2 (interface)
- Network ACLs: explicit, restrictive, per-tier

### 11) AWS Network Firewall (`modules/network-firewall`)
- `DEFAULT_DROP` stateless default action — no egress without an explicit rule
- Stateful domain allow-list via Suricata-compatible rules (HTTPS + HTTP)
- Alert + flow logs shipped to S3
- `delete_protection = true`; firewall subnet IDs sourced from `module.vpc.firewall_subnet_ids`

### 12) Multi-Region (`modules/multi-region`)
- Per-region GuardDuty detector, Security Hub (CIS + AFSBP), and Config recorder/delivery channel
- Security Hub all-regions aggregator (enabled in primary region via `is_aggregator_region = true`)
- Use with Terraform provider aliases — example in `envs/landingzone/main.tf`

### 13) Bootstrap (`modules/bootstrap` / `terraform/bootstrap/`)
- One-time workspace: S3 remote state bucket (versioned, KMS-encrypted, TLS-only) and DynamoDB lock table (KMS-encrypted, PITR, deletion protection)
- **CI/CD OIDC KMS grant** (`cicd_role_arn`): GitHub Actions role gets `kms:Decrypt / GenerateDataKey / DescribeKey` scoped to `kms:ViaService = s3.REGION.amazonaws.com`

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── terraform.yml          ← CI/CD: validate / plan / apply / drift / destroy
├── .gitignore
├── .terraform-version              ← Pins Terraform 1.7.5
├── .tfsec.yml                      ← tfsec config (MEDIUM+)
├── Makefile                        ← build-lambdas, test-plan, test-apply, fmt, validate
├── README.md
├── scripts/
│   └── enable-mfa-delete.sh        ← One-time: enable MFA delete on state + log buckets
├── test/
│   ├── go.mod                      ← Terratest module
│   └── landing_zone_test.go        ← Integration tests (plan-only + apply+destroy)
└── terraform/
    ├── bootstrap/                   ← Run ONCE before any other workspace
    │   ├── main.tf
    │   ├── variables.tf             ← includes cicd_role_arn (G-08)
    │   ├── outputs.tf
    │   └── versions.tf
    ├── envs/
    │   └── landingzone/             ← Primary deployment workspace
    │       ├── main.tf              ← 11 modules wired in dependency order
    │       ├── variables.tf
    │       ├── outputs.tf
    │       ├── versions.tf
    │       └── terraform.tfvars.example
    └── modules/
        ├── kms/                     ← Shared CMK (created first — no circular dep)
        ├── logging/                 ← Central S3 log bucket + server access logging + CRR
        ├── security-baseline/       ← CloudTrail, Config, GuardDuty, Security Hub, IAM, EBS, S3
        ├── alerting/                ← CIS 4.1-4.15 CloudWatch alarms → SNS
        ├── auto-remediation/        ← EventBridge + Lambda + IAM (least-privilege scoped ARNs)
        │   └── lambda/
        │       ├── revoke_sg/index.py
        │       └── deactivate_key/index.py
        ├── inspector-macie-analyzer/ ← Inspector v2, Macie, Access Analyzer
        ├── organizations/           ← 5 SCPs, delegated admin, Config aggregator
        ├── sso-iam-identity-center/ ← 4 permission sets, account assignments
        ├── waf-shield/              ← WAF v2 + Shield Advanced
        ├── vpc/                     ← 3-tier VPC, /28 firewall subnets, NACLs, Flow Logs
        ├── network-firewall/        ← AWS Network Firewall (DEFAULT_DROP + domain allowlist)
        ├── multi-region/            ← Per-region GuardDuty + Security Hub + Config
        └── bootstrap/               ← Bootstrap module (called by terraform/bootstrap/)
```

---

## Prerequisites

- Terraform >= 1.6 (1.7.5 pinned via `.terraform-version`)
- Go >= 1.21 (for Terratest integration tests)
- AWS credentials with admin permissions (bootstrap role / OIDC-federated role)
- AWS region selected (default: `eu-west-2`)
- GitHub OIDC IAM role configured for the CI/CD pipeline
- `make build-lambdas` run before any `terraform plan` (builds Lambda ZIPs)

---

## Quick Start

### Step 1: Bootstrap remote state (run once)

```bash
# Optional: grant the GitHub Actions OIDC role KMS access to state (G-08)
# Set cicd_role_arn to the ARN of your GitHub Actions OIDC IAM role.
cd terraform/bootstrap
terraform init
terraform apply \
  -var="name_prefix=acme-lz" \
  -var="cicd_role_arn=arn:aws:iam::123456789012:role/github-actions-terraform"
# Note outputs: tfstate_bucket_name, tfstate_kms_key_id, dynamodb_lock_table_name
```

### Step 2: Build Lambda ZIPs

```bash
make build-lambdas
```

### Step 3: Deploy the landing zone

```bash
cd terraform/envs/landingzone
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars — set project_name, region, alarm_email, tags, etc.

terraform init \
  -backend-config="bucket=<tfstate_bucket_name>" \
  -backend-config="key=landingzone/terraform.tfstate" \
  -backend-config="region=eu-west-2" \
  -backend-config="encrypt=true" \
  -backend-config="kms_key_id=<tfstate_kms_key_id>" \
  -backend-config="dynamodb_table=<dynamodb_lock_table_name>"

terraform plan
terraform apply
```

---

## CI/CD Pipeline (GitHub Actions)

The pipeline at [`.github/workflows/terraform.yml`](.github/workflows/terraform.yml) provides full automation:

| Job | Trigger | What it does |
|-----|---------|--------------|
| **validate** | All pushes / PRs | Build Lambda ZIPs (`make build-lambdas`), `terraform fmt -check`, `terraform validate`, tfsec (SARIF → Security tab), Checkov (CIS checks, SARIF → Security tab), PR summary comment |
| **plan** | PRs + manual | Full `terraform plan`, Infracost cost estimate, posts plan + cost as PR comment (upserted) |
| **apply** | Push to `main`/`master` | `terraform apply` with environment approval gate, Slack success/failure notification |
| **drift** | Daily 06:00 UTC | `terraform plan -refresh-only`, creates GitHub Issue + Slack alert on drift |
| **destroy** | Manual only | `terraform destroy` via `workflow_dispatch`, separate `production-destroy` environment |

### Required GitHub Secrets

| Secret | Description |
|--------|-------------|
| `AWS_ROLE_ARN` | OIDC IAM role ARN — no long-lived keys |
| `TF_STATE_BUCKET` | S3 state bucket name (from bootstrap) |
| `TF_STATE_LOCK_TABLE` | DynamoDB lock table name (from bootstrap) |
| `TF_STATE_KMS_KEY_ID` | KMS key ID for state encryption (from bootstrap) |
| `TF_STATE_REGION` | AWS region of the state bucket |
| `INFRACOST_API_KEY` | _(optional)_ Infracost cost estimation |
| `SLACK_WEBHOOK_URL` | _(optional)_ Slack incoming webhook for alerts |

---

## Integration Tests (Terratest)

Plan-only tests (no real AWS resources, safe to run locally):

```bash
make test-plan
# or directly:
cd test && go test -v -timeout 15m -run "TestLandingZonePlan|TestBootstrapPlan|TestKMSModulePlan|TestVPCModulePlan" ./...
```

Full apply + assert + destroy (real AWS account, opt-in):

```bash
export TEST_APPLY=true
export TF_STATE_BUCKET=my-terratest-state-bucket
export TF_STATE_LOCK_TABLE=my-terratest-lock-table
export TF_STATE_KMS_KEY_ID=alias/my-tfstate-key
export TF_STATE_REGION=eu-west-2
export TEST_AWS_REGION=eu-west-2
make test-apply
```

The test suite covers:
- `TestLandingZonePlan` — full landing zone `terraform plan -backend=false`
- `TestBootstrapPlan` — bootstrap workspace plan
- `TestKMSModulePlan` — KMS module in isolation
- `TestVPCModulePlan` — VPC module with and without Network Firewall (precondition guard verified)
- `TestAutoRemediationModulePlan` — auto-remediation module plan
- `TestLandingZoneApplyDestroy` _(apply mode only)_ — deploys and asserts: VPC CIDR, S3 versioning, SSE, public access block, KMS ARN, GuardDuty detector, private subnet no-public-IP, default SG zero rules

---

## Module Dependency Order

```
modules/kms
    └── modules/bootstrap            (state bucket KMS key, CI/CD OIDC grant)
    └── modules/logging              (central log bucket + server access logging + CRR)
    └── modules/security-baseline    (CloudTrail, Config, GuardDuty, Security Hub)
            └── modules/alerting     (CIS 4.1-4.15 alarms → SNS)
    └── modules/auto-remediation     (EventBridge + Lambda; needs SNS ARN from alerting)
    └── modules/vpc                  (VPC, subnets, /28 firewall subnets, NACLs)
            └── modules/network-firewall  (firewall_subnet_ids from vpc output)
modules/inspector-macie-analyzer     (independent)
modules/organizations                (independent; management account only)
modules/sso-iam-identity-center      (independent; management account only)
modules/waf-shield                   (independent; needs log bucket ARN)
modules/multi-region                 (per-region, provider alias)
```

---

## Security-by-Design Decisions

| Principle | Implementation |
|-----------|---------------|
| **Encryption everywhere** | CMK for S3 (logs, state), CloudWatch Logs, EBS default, DynamoDB, Kinesis Firehose, Lambda env vars |
| **Zero-trust networking** | Private subnets for all workloads; no public IPs by default; locked default SG (CIS 5.3); per-tier NACLs; VPC endpoints |
| **Egress control** | Optional Network Firewall with DEFAULT_DROP + domain allowlist; /28 firewall subnets auto-provisioned |
| **Log durability** | Versioning + WORM optional + server access logging + cross-region replication |
| **Auditability** | Multi-region CloudTrail + Insights, Config all-resources, Security Hub, GuardDuty (5 features), VPC Flow Logs (CW + S3) |
| **Continuous compliance** | CIS 4.1–4.15 alarms, daily drift detection, Inspector v2, Macie, Access Analyzer, Checkov + tfsec in CI |
| **Secure defaults** | S3 public access blocked account-wide and bucket-level; TLS-only bucket policies; IAM password policy |
| **Least privilege** | 3-tier network segmentation; all IAM roles service-scoped; remediation policy scoped to account/region ARNs |
| **No long-lived credentials** | GitHub Actions uses OIDC federation; no `AWS_ACCESS_KEY_ID` stored as secrets |

---

## CIS AWS Foundations Benchmark v1.4.0 — Control Coverage

| Section | Controls | Implementation |
|---------|----------|----------------|
| 1 (Identity & IAM) | 1.8–1.11 Password policy | `aws_iam_account_password_policy` |
| 2 (Storage) | 2.1.3 S3 public access, 2.2.1 EBS encryption | Account-level block + CMK default |
| 3 (Logging) | 3.1–3.7 CloudTrail | Multi-region, encrypted, validated, CW-integrated |
| 3 (Logging) | 3.8–3.9 Config | Recorder (all resources) + delivery channel |
| 3 (Logging) | 3.11 S3 data events | CloudTrail data events for all buckets |
| 3 (Logging) | VPC Flow Logs | CW + S3, KMS-encrypted |
| 4 (Monitoring) | 4.1–4.15 All alarms | CloudWatch metric filters + encrypted SNS |
| 5 (Networking) | 5.3 Default SG | Zero-rule default SG + deny-all default NACL |
| 5 (Networking) | Subnet segmentation | 3-tier VPC, per-tier NACLs, VPC endpoints |
| — | GuardDuty | Detector + 5 protection features |
| — | Security Hub | CIS v1.4.0 + AFSBP standards |
| — | Inspector v2 | EC2 / ECR / Lambda |
| — | Macie | S3 sensitive data discovery |
| — | Access Analyzer | IAM over-permissive policies |
| — | SCPs | 5 policies: deny-disable-security, restrict-regions, IMDSv2, tagging, deny-root |

---

## Key Variables Reference

### New variables added in latest hardening pass

| Variable | Module | Default | Purpose |
|----------|--------|---------|---------|
| `log_access_log_target_bucket_id` | logging | `""` (self-log) | S3 bucket ID to receive server access logs for the log bucket |
| `replication_destination_bucket_arn` | logging | `""` (disabled) | ARN of DR bucket in secondary region for CRR |
| `replication_destination_kms_key_arn` | logging | `""` (use source key) | KMS key in destination region for encrypting replicated objects |
| `enable_network_firewall` | vpc / root | `false` | Provision /28 firewall subnets and redirect private egress through Network Firewall |
| `firewall_endpoint_ids` | vpc | `{}` | Map of AZ → firewall VPC endpoint ID (fed from `module.network_firewall.firewall_endpoint_ids`) |
| `cicd_role_arn` | bootstrap | `""` | GitHub Actions OIDC role ARN; grants `kms:Decrypt/GenerateDataKey/DescribeKey` on state KMS key |

### Firewall subnet provisioning

When `enable_network_firewall = true` the VPC module automatically carves dedicated `/28` subnets from the VPC CIDR (offset blocks 12–14):

```
vpc_cidr = "10.0.0.0/16"
  → public        10.0.0.0/20,   10.0.16.0/20,  10.0.32.0/20   (AZ 1-3, offset 0-2)
  → private-app   10.0.64.0/20,  10.0.80.0/20,  10.0.96.0/20   (AZ 1-3, offset 4-6)
  → private-data  10.0.128.0/20, 10.0.144.0/20, 10.0.160.0/20  (AZ 1-3, offset 8-10)
  → firewall /28  10.0.192.0/28, 10.0.208.0/28, 10.0.224.0/28  (AZ 1-3, offset 12-14)
```

`firewall_subnet_ids` is now an **output** of the VPC module, not an input. The network-firewall module reads it directly from `module.vpc.firewall_subnet_ids`.

---

## Notes

- Some services (Security Hub, GuardDuty, Config, Inspector, Macie) are regional. For multi-region coverage, deploy the `multi-region` module with provider aliases per region.
- CloudTrail is set to `is_organization_trail = false` by default; set `true` in the management account for org-wide coverage.
- Running this will incur AWS costs: NAT Gateways, GuardDuty, Security Hub, Inspector, Macie, Config, VPC endpoints, WAF, log storage. Network Firewall adds ~$400+/month per AZ.
- `ec2:DescribeSecurityGroups` and `ec2:DescribeInstances` in the auto-remediation IAM policy remain at `Resource = "*"` — AWS does not support resource-level permissions for Describe actions. This is documented inline and is an AWS platform limitation.

---

## Production Hardening Checklist

Items marked ✅ are **already implemented** in this codebase. Items marked ☐ are operational steps that must be completed outside Terraform.

| Item | Status |
|------|--------|
| KMS CMK with annual rotation and scoped key policies | ✅ Implemented |
| S3 Object Lock (WORM) COMPLIANCE mode | ✅ Optional (`enable_object_lock`) |
| S3 server access logging on the log bucket | ✅ Implemented |
| Cross-region S3 replication for log bucket (DR) | ✅ Optional (`replication_destination_bucket_arn`) |
| Multi-region CloudTrail + Insights | ✅ Implemented |
| AWS Config all-resources recorder | ✅ Implemented |
| GuardDuty with 5 protection features | ✅ Implemented |
| Security Hub CIS v1.4.0 + AFSBP | ✅ Implemented |
| CIS 4.1–4.15 CloudWatch alarms | ✅ Implemented |
| Inspector v2, Macie, Access Analyzer | ✅ Implemented |
| Auto-remediation (revoke SG, deactivate IAM key) | ✅ Implemented |
| Organizations SCPs (5 policies) | ✅ Implemented |
| IAM Identity Center SSO (4 permission sets) | ✅ Implemented |
| WAF v2 + Shield Advanced | ✅ Implemented |
| Network Firewall DEFAULT_DROP + domain allowlist | ✅ Implemented (opt-in) |
| 3-tier VPC + /28 firewall subnets + NACLs | ✅ Implemented |
| OIDC-federated CI/CD (no long-lived keys) | ✅ Implemented |
| Daily drift detection | ✅ Implemented |
| Terratest integration tests | ✅ Implemented (`make test-plan`) |
| Enable MFA delete on state + log buckets | ☐ Run `scripts/enable-mfa-delete.sh` after first apply |
| AWS Config conformance packs (CIS Level 1 + 2) | ☐ Enable via AWS Console or CLI post-deploy |
| Security Hub findings → SIEM / PagerDuty / Jira | ☐ Wire EventBridge → SNS → SIEM endpoint |
| Log Archive account (write-only cross-account) | ☐ Requires AWS Organizations + multi-account design |
| AWS Control Tower integration | ☐ Requires management account; wrap this code into CT customisations |
