package store

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestIssue171_GovernanceTriggersAndPredicatesSSOT is the Real Red->Green test for #171.
// Compiles cleanly on base commit 5d985d58 and fails with ISSUE_171_GOVERNANCE_SSOT_MISSING.
func TestIssue171_GovernanceTriggersAndPredicatesSSOT(t *testing.T) {
	schemaBytes, err := os.ReadFile("../../db/schema.sql")
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}
	schema := string(schemaBytes)
	bIdx := strings.Index(schema, "-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	eIdx := strings.Index(schema, "-- END LEAN-GENERATED SSOT TRIGGERS")
	if bIdx < 0 || eIdx <= bIdx {
		t.Fatalf("ISSUE_171_GOVERNANCE_SSOT_MISSING: SSOT trigger markers missing")
	}
	ssot := schema[bIdx:eIdx]
	for _, trg := range []string{
		"CREATE TRIGGER paired_device_guard_ins",
		"CREATE TRIGGER paired_device_guard_upd",
		"CREATE TRIGGER owner_playbook_guard_ins",
		"CREATE TRIGGER owner_playbook_guard_upd",
		"CREATE TRIGGER merge_policy_owner_only_ins",
		"CREATE TRIGGER merge_policy_owner_only_upd",
		"CREATE TRIGGER owner_change_revokes_merge_policies",
	} {
		if !strings.Contains(ssot, trg) {
			t.Fatalf("ISSUE_171_GOVERNANCE_SSOT_MISSING: %s not emitted in Lean SSOT trigger block", trg)
		}
	}
	genBytes, err := os.ReadFile("../../internal/policy/machines_gen.go")
	if err != nil {
		t.Fatalf("read machines_gen.go: %v", err)
	}
	gen := string(genBytes)
	for _, fn := range []string{"func CanPairDevice(", "func CanConfigureOwnerPlaybook(", "func CanConfigureMergePolicy("} {
		if !strings.Contains(gen, fn) {
			t.Fatalf("ISSUE_171_GOVERNANCE_SSOT_MISSING: %s missing from internal/policy/machines_gen.go", fn)
		}
	}
}

// TestIssue172_VerifiedGeneratedAuditExclusion is the Real Red->Green test for #172.
// Compiles cleanly on base commit 5d985d58 and fails with ISSUE_172_AUDIT_EXCLUSION_MISSING.
func TestIssue172_VerifiedGeneratedAuditExclusion(t *testing.T) {
	auditBytes, err := os.ReadFile("../../ci/check_audit.py")
	if err != nil {
		t.Fatalf("read ci/check_audit.py: %v", err)
	}
	auditSrc := string(auditBytes)
	if !strings.Contains(auditSrc, "count_human_sql_lines") || !strings.Contains(auditSrc, "--check-sql-triggers") {
		t.Fatalf("ISSUE_172_AUDIT_EXCLUSION_MISSING: ci/check_audit.py does not exclude verified SQL SSOT triggers")
	}
	gateBytes, err := os.ReadFile("../../scripts/check_go_gates.sh")
	if err != nil {
		t.Fatalf("read scripts/check_go_gates.sh: %v", err)
	}
	if !strings.Contains(string(gateBytes), "verify_generated_go_files") {
		t.Fatalf("ISSUE_172_AUDIT_EXCLUSION_MISSING: scripts/check_go_gates.sh does not exempt verified generated Go files from 500L human cap")
	}
	out, err := exec.Command("python3", "../../ci/test_audit.py").CombinedOutput()
	if err != nil {
		t.Fatalf("ISSUE_172_AUDIT_EXCLUSION_MISSING: ci/test_audit.py failed: %v\n%s", err, string(out))
	}
}
