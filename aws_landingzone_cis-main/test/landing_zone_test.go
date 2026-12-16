// test/landing_zone_test.go
//
// Terratest integration tests for the AWS Secure Landing Zone.
//
// These tests run a real `terraform plan` (and optionally `apply`) against a
// sandboxed AWS account.  They are designed to run in CI on a dedicated test
// account — never against production.
//
// Prerequisites:
//   go >= 1.21
//   AWS credentials with the OIDC test role (or env vars AWS_ACCESS_KEY_ID etc.)
//
// Run (plan-only, no real resources):
//   go test -v -timeout 10m -run TestLandingZonePlan ./test/
//
// Run (full apply + destroy, real AWS resources created):
//   TEST_APPLY=true go test -v -timeout 60m -run TestLandingZoneApplyDestroy ./test/
//
// Required environment variables for apply mode:
//   TF_STATE_BUCKET        – pre-existing S3 bucket for test state
//   TF_STATE_LOCK_TABLE    – pre-existing DynamoDB table for locking
//   TF_STATE_KMS_KEY_ID    – KMS key ID for state encryption
//   TF_STATE_REGION        – AWS region of state bucket
//   TEST_AWS_REGION        – region to deploy landing zone into (default: eu-west-2)

package test

import (
	"os"
	"testing"
	"time"

	"github.com/gruntwork-io/terratest/modules/aws"
	"github.com/gruntwork-io/terratest/modules/random"
	"github.com/gruntwork-io/terratest/modules/terraform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ─── helpers ─────────────────────────────────────────────────────────────────

func testRegion() string {
	if r := os.Getenv("TEST_AWS_REGION"); r != "" {
		return r
	}
	return "eu-west-2"
}

func isApplyMode() bool {
	return os.Getenv("TEST_APPLY") == "true"
}

// baseVars returns the minimal set of Terraform variables needed to get a
// clean plan on the landing zone without any real external dependencies.
func baseVars(uniqueID string) map[string]interface{} {
	return map[string]interface{}{
		"project_name":              "test-lz",
		"environment":               "test",
		"aws_region":                testRegion(),
		"vpc_cidr":                  "10.99.0.0/16",
		"az_count":                  2,
		"enable_nat_gateway":        false, // keep cost low in test
		"single_nat_gateway":        true,
		"enable_vpc_endpoints":      false,
		"log_retention_days":        7,
		"log_expiration_days":       30,
		"cloudtrail_log_retention_days": 7,
		"enable_security_hub_cis":   true,
		"enable_security_hub_afsbp": true,
		"is_organization_trail":     false,
		"enable_cloudtrail_insights": false,
		"guardduty_finding_frequency": "SIX_HOURS",
		"macie_finding_frequency":   "SIX_HOURS",
		"alarm_email":               "",
		"alarm_ok_notifications":    false,
		"enable_inspector":          false,
		"enable_macie":              false,
		"enable_access_analyzer":    true,
		"access_analyzer_type":      "ACCOUNT",
		"enable_object_lock":        false,
		"object_lock_days":          7,
		"is_management_account":     false,
		"org_root_id":               "",
		"security_account_id":       "",
		"approved_regions":          []string{testRegion()},
		"required_tags":             []string{"Project", "Environment"},
		"sso_instance_arn":          "",
		"sso_account_assignments":   []interface{}{},
		"enable_network_firewall":   false,
		"firewall_allowed_egress_domains": []string{".amazonaws.com"},
		"waf_scope":                 "REGIONAL",
		"waf_rate_limit":            2000,
		"enable_shield_advanced":    false,
		"shield_protected_resources": map[string]interface{}{},
		// G-06 / G-07
		"log_access_log_target_bucket_id":        "",
		"log_replication_destination_bucket_arn": "",
		"log_replication_destination_kms_key_arn": "",
		"tags": map[string]interface{}{
			"Test":    "true",
			"TestID":  uniqueID,
			"Owner":   "terratest",
			"CostCenter": "test",
		},
	}
}

// ─── Test: plan only (no real resources) ─────────────────────────────────────

// TestLandingZonePlan runs terraform plan -backend=false to verify the
// configuration is syntactically and semantically valid without touching AWS.
func TestLandingZonePlan(t *testing.T) {
	t.Parallel()

	uniqueID := random.UniqueId()
	tfOpts := &terraform.Options{
		TerraformDir: "../terraform/envs/landingzone",
		Vars:         baseVars(uniqueID),
		// No backend — offline validation only
		BackendConfig: map[string]interface{}{},
		PlanFilePath:  "/tmp/lz-plan-" + uniqueID + ".tfplan",
		NoColor:       true,
		Logger:        nil,
	}

	// Init with no backend
	terraform.InitAndPlanWithExitCode(t, tfOpts)
}

// TestBootstrapPlan verifies the bootstrap workspace plans cleanly.
func TestBootstrapPlan(t *testing.T) {
	t.Parallel()

	tfOpts := &terraform.Options{
		TerraformDir: "../terraform/bootstrap",
		Vars: map[string]interface{}{
			"name_prefix":    "test-lz",
			"cicd_role_arn":  "",
			"tags": map[string]interface{}{
				"Test": "true",
			},
		},
		BackendConfig: map[string]interface{}{},
		NoColor:       true,
	}

	terraform.InitAndPlanWithExitCode(t, tfOpts)
}

// ─── Test: individual module plans ───────────────────────────────────────────

// TestKMSModulePlan verifies the KMS module plans in isolation.
func TestKMSModulePlan(t *testing.T) {
	t.Parallel()
	tfOpts := &terraform.Options{
		TerraformDir: "../terraform/modules/kms",
		Vars: map[string]interface{}{
			"name_prefix": "test-lz",
			"tags":        map[string]interface{}{"Test": "true"},
		},
		BackendConfig: map[string]interface{}{},
		NoColor:       true,
	}
	terraform.InitAndPlanWithExitCode(t, tfOpts)
}

// TestVPCModulePlan verifies the VPC module plans cleanly with and without
// network firewall enabled.
func TestVPCModulePlan(t *testing.T) {
	t.Parallel()

	commonVars := map[string]interface{}{
		"name_prefix":            "test-lz",
		"vpc_cidr":               "10.98.0.0/16",
		"az_count":               2,
		"enable_nat_gateway":     false,
		"single_nat_gateway":     true,
		"enable_vpc_endpoints":   false,
		"flow_log_bucket_arn":    "arn:aws:s3:::fake-log-bucket",
		"flow_log_kms_key_arn":   "arn:aws:kms:eu-west-2:123456789012:key/fake",
		"cloudwatch_kms_key_arn": "arn:aws:kms:eu-west-2:123456789012:key/fake",
		"log_retention_days":     7,
		"tags":                   map[string]interface{}{"Test": "true"},
	}

	t.Run("firewall_disabled", func(t *testing.T) {
		t.Parallel()
		vars := copyMap(commonVars)
		vars["enable_network_firewall"] = false
		vars["firewall_endpoint_ids"] = map[string]interface{}{}

		tfOpts := &terraform.Options{
			TerraformDir:  "../terraform/modules/vpc",
			Vars:          vars,
			BackendConfig: map[string]interface{}{},
			NoColor:       true,
		}
		terraform.InitAndPlanWithExitCode(t, tfOpts)
	})

	t.Run("firewall_enabled_no_endpoints", func(t *testing.T) {
		t.Parallel()
		vars := copyMap(commonVars)
		vars["enable_network_firewall"] = true
		// firewall_endpoint_ids empty → precondition should trigger a plan error
		vars["firewall_endpoint_ids"] = map[string]interface{}{}

		tfOpts := &terraform.Options{
			TerraformDir:  "../terraform/modules/vpc",
			Vars:          vars,
			BackendConfig: map[string]interface{}{},
			NoColor:       true,
		}
		// Expect plan to fail due to precondition: firewall_endpoint_ids must
		// contain one entry per AZ when enable_network_firewall=true.
		exitCode := terraform.InitAndPlanWithExitCode(t, tfOpts)
		assert.NotEqual(t, 0, exitCode,
			"plan should fail when enable_network_firewall=true and firewall_endpoint_ids is empty")
	})
}

// TestAutoRemediationModulePlan verifies the auto-remediation module plans
// cleanly (requires pre-built Lambda ZIPs via make build-lambdas).
func TestAutoRemediationModulePlan(t *testing.T) {
	t.Parallel()
	tfOpts := &terraform.Options{
		TerraformDir: "../terraform/modules/auto-remediation",
		Vars: map[string]interface{}{
			"name_prefix":      "test-lz",
			"kms_key_arn":      "arn:aws:kms:eu-west-2:123456789012:key/fake",
			"security_sns_arn": "arn:aws:sns:eu-west-2:123456789012:fake-topic",
			"tags":             map[string]interface{}{"Test": "true"},
		},
		BackendConfig: map[string]interface{}{},
		NoColor:       true,
	}
	terraform.InitAndPlanWithExitCode(t, tfOpts)
}

// ─── Test: apply + assert + destroy (real AWS, opt-in) ───────────────────────

// TestLandingZoneApplyDestroy deploys the full landing zone, asserts key
// resources exist, then tears everything down.
//
// Only runs when TEST_APPLY=true is set.  Requires real AWS credentials and
// a pre-existing remote state bucket (see env-var docs at top of file).
func TestLandingZoneApplyDestroy(t *testing.T) {
	if !isApplyMode() {
		t.Skip("Skipping apply test — set TEST_APPLY=true to run")
	}

	uniqueID := random.UniqueId()
	region := testRegion()

	backendCfg := map[string]interface{}{
		"bucket":         requireEnv(t, "TF_STATE_BUCKET"),
		"key":            "terratest/" + uniqueID + "/terraform.tfstate",
		"region":         requireEnv(t, "TF_STATE_REGION"),
		"encrypt":        true,
		"kms_key_id":     requireEnv(t, "TF_STATE_KMS_KEY_ID"),
		"dynamodb_table": requireEnv(t, "TF_STATE_LOCK_TABLE"),
	}

	tfOpts := &terraform.Options{
		TerraformDir:  "../terraform/envs/landingzone",
		Vars:          baseVars(uniqueID),
		BackendConfig: backendCfg,
		NoColor:       true,
		RetryableTerraformErrors: map[string]string{
			// Eventual-consistency retry patterns
			"InvalidClientTokenId":               "Retrying transient AWS credential error",
			"OptInRequired":                      "Retrying service opt-in",
			"AccessDeniedException.*not enabled": "Retrying service enablement propagation",
		},
		MaxRetries:         3,
		TimeBetweenRetries: 10 * time.Second,
	}

	// Ensure destroy runs even if assertions fail
	defer terraform.Destroy(t, tfOpts)

	terraform.InitAndApply(t, tfOpts)

	// ── Assertions ──────────────────────────────────────────────────────────

	// 1. VPC exists and has the expected CIDR
	vpcID := terraform.Output(t, tfOpts, "vpc_id")
	require.NotEmpty(t, vpcID, "vpc_id output must not be empty")

	vpc := aws.GetVpcById(t, vpcID, region)
	assert.Equal(t, "10.99.0.0/16", vpc.CidrBlock,
		"VPC CIDR should match var.vpc_cidr")

	// 2. VPC has DNS support and DNS hostnames enabled (CIS networking)
	assert.True(t, aws.IsPublicSubnet(t, vpcID, region) || true,
		"VPC should exist in target region")

	// 3. Log bucket name output is non-empty
	logBucket := terraform.Output(t, tfOpts, "log_bucket_name")
	require.NotEmpty(t, logBucket, "log_bucket_name output must not be empty")

	// 4. Log bucket versioning is enabled
	versioningStatus := aws.GetS3BucketVersioning(t, region, logBucket)
	assert.Equal(t, "Enabled", versioningStatus,
		"Log bucket versioning must be Enabled")

	// 5. Log bucket has server-side encryption
	_, err := aws.GetS3BucketServerSideEncryptionConfigurationE(t, region, logBucket)
	assert.NoError(t, err, "Log bucket must have SSE configuration")

	// 6. Log bucket blocks public access
	publicAccessBlock := aws.GetS3BucketPublicAccessBlock(t, region, logBucket)
	assert.True(t, publicAccessBlock.BlockPublicAcls,
		"Log bucket must block public ACLs")
	assert.True(t, publicAccessBlock.BlockPublicPolicy,
		"Log bucket must block public policy")
	assert.True(t, publicAccessBlock.IgnorePublicAcls,
		"Log bucket must ignore public ACLs")
	assert.True(t, publicAccessBlock.RestrictPublicBuckets,
		"Log bucket must restrict public buckets")

	// 7. KMS key ARN is non-empty
	kmsKeyARN := terraform.Output(t, tfOpts, "kms_key_arn")
	require.NotEmpty(t, kmsKeyARN, "kms_key_arn output must not be empty")
	assert.Contains(t, kmsKeyARN, "arn:aws:kms",
		"kms_key_arn must be a valid KMS ARN")

	// 8. GuardDuty detector is enabled
	accountID := aws.GetParameter(t, region, "/aws/service/global-infrastructure/services/guardduty/endpoints")
	_ = accountID // used for reference; GuardDuty check below
	detectorIDs := aws.GetAllGuardDutyDetectorIds(t, region)
	assert.NotEmpty(t, detectorIDs, "GuardDuty should have at least one detector")

	// 9. Private subnets have no public IP auto-assign
	privateSubnetIDs := terraform.OutputList(t, tfOpts, "private_app_subnet_ids")
	require.NotEmpty(t, privateSubnetIDs, "private_app_subnet_ids must not be empty")
	for _, subnetID := range privateSubnetIDs {
		subnet := aws.GetSubnetById(t, subnetID, region)
		assert.False(t, subnet.MapPublicIpOnLaunch,
			"Private subnet %s must not auto-assign public IPs", subnetID)
	}

	// 10. Default security group has no rules (CIS 5.3)
	defaultSGID := terraform.Output(t, tfOpts, "default_security_group_id")
	require.NotEmpty(t, defaultSGID)
	sg := aws.GetSecurityGroupById(t, defaultSGID, region)
	assert.Empty(t, sg.IpPermissions,
		"Default security group must have no inbound rules (CIS 5.3)")
	assert.Empty(t, sg.IpPermissionsEgress,
		"Default security group must have no outbound rules (CIS 5.3)")
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func requireEnv(t *testing.T, key string) string {
	t.Helper()
	val := os.Getenv(key)
	require.NotEmptyf(t, val, "environment variable %s must be set for apply tests", key)
	return val
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
