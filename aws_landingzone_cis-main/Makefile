##############################################################################
# Makefile — build Lambda ZIPs, run Terratest, and Terraform dev helpers
##############################################################################

LAMBDA_DIR := terraform/modules/auto-remediation/lambda
TEST_DIR   := test

.PHONY: build-lambdas clean-lambdas test test-plan test-apply

build-lambdas: $(LAMBDA_DIR)/revoke_sg.zip $(LAMBDA_DIR)/deactivate_key.zip

$(LAMBDA_DIR)/revoke_sg.zip: $(LAMBDA_DIR)/revoke_sg/index.py
	cd $(LAMBDA_DIR)/revoke_sg && zip -r ../revoke_sg.zip index.py

$(LAMBDA_DIR)/deactivate_key.zip: $(LAMBDA_DIR)/deactivate_key/index.py
	cd $(LAMBDA_DIR)/deactivate_key && zip -r ../deactivate_key.zip index.py

clean-lambdas:
	rm -f $(LAMBDA_DIR)/revoke_sg.zip $(LAMBDA_DIR)/deactivate_key.zip

# ── Terratest ────────────────────────────────────────────────────────────────

# Run plan-only tests (no real AWS resources, no backend required).
# Safe to run locally without AWS credentials pointing at production.
test-plan: build-lambdas
	cd $(TEST_DIR) && go test -v -timeout 15m -run "TestLandingZonePlan|TestBootstrapPlan|TestKMSModulePlan|TestVPCModulePlan|TestAutoRemediationModulePlan" ./...

# Run full apply+destroy tests against a real AWS test account.
# Requires: TEST_APPLY=true and all TF_STATE_* env vars set.
# WARNING: creates and destroys real AWS resources — use a sandboxed account.
test-apply: build-lambdas
	cd $(TEST_DIR) && TEST_APPLY=true go test -v -timeout 90m -run "TestLandingZoneApplyDestroy" ./...

# Alias: run all plan-only tests (default test target)
test: test-plan

# ── Terraform helpers ─────────────────────────────────────────────────────────

# Format all Terraform files
fmt:
	terraform -chdir=terraform/envs/landingzone fmt -recursive

# Validate (no backend)
validate: build-lambdas
	terraform -chdir=terraform/envs/landingzone init -backend=false
	terraform -chdir=terraform/envs/landingzone validate
