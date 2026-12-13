package store

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestIssue167_ApprovalSSOTGuardTriggersAndRoleMatrix is the Real Red->Green
// regression test for #167. It compiles cleanly on base commit a2acdd40 and
// fails there with ISSUE_167_APPROVAL_SSOT_MISSING before the approvals triggers
// and CanDecideApprovalRole are lifted into Lean 4 SSOT IR.
func TestIssue167_ApprovalSSOTGuardTriggersAndRoleMatrix(t *testing.T) {
	schemaBytes, err := os.ReadFile("../../db/schema.sql")
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}
	schema := string(schemaBytes)
	beginIdx := strings.Index(schema, "-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	endIdx := strings.Index(schema, "-- END LEAN-GENERATED SSOT TRIGGERS")
	if beginIdx < 0 || endIdx <= beginIdx {
		t.Fatalf("ISSUE_167_APPROVAL_SSOT_MISSING: SSOT trigger markers not found in db/schema.sql")
	}
	ssotBlock := schema[beginIdx:endIdx]
	for _, trg := range []string{"CREATE TRIGGER approvals_human_role_guard_ins", "CREATE TRIGGER approvals_human_role_guard_upd"} {
		if !strings.Contains(ssotBlock, trg) {
			t.Fatalf("ISSUE_167_APPROVAL_SSOT_MISSING: %s is not emitted inside Lean SSOT trigger block", trg)
		}
	}

	idBytes, err := os.ReadFile("../../internal/policy/identity.go")
	if err != nil {
		t.Fatalf("read identity.go: %v", err)
	}
	if strings.Contains(string(idBytes), "func CanDecideApprovalRole(") {
		t.Fatalf("ISSUE_167_APPROVAL_SSOT_MISSING: CanDecideApprovalRole is still handwritten in internal/policy/identity.go")
	}

	genBytes, err := os.ReadFile("../../internal/policy/machines_gen.go")
	if err != nil {
		t.Fatalf("read machines_gen.go: %v", err)
	}
	if !strings.Contains(string(genBytes), "func CanDecideApprovalRole(") {
		t.Fatalf("ISSUE_167_APPROVAL_SSOT_MISSING: CanDecideApprovalRole missing from internal/policy/machines_gen.go")
	}

	// Behavioral parity bug fixed by unifying _ins/_upd from Lean SSOT IR:
	// approvals_human_role_guard_ins must reject an already-consumed challenge_id on INSERT.
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p167", RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	db := st.DB()
	for _, q := range []string{
		`INSERT INTO paired_devices VALUES ('dev167','human:owner','smartphone_pwa','Phone','pem',1,1,0,'active',1,NULL)`,
		`INSERT INTO approval_challenges VALUES ('ch167','ap167','p167','dev167','scm_merge','pr:167','h167','s167',1,9999999999,'ap-already-used')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %s: %v", q, err)
		}
	}
	_, insErr := db.Exec(`INSERT INTO approvals(
		approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
		decision_mode,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
		summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status,approved_via_device_id,
		challenge_id,assurance_proof_sha256,auth_assurance,decided_by_principal,decided_at)
	VALUES ('ap167','p167',NULL,'r167','human:owner','owner','scm_merge','interactive','merge',
		'write_external','pr:167','h167','merge','s167',8000,9999999998,9999999999,'approved',
		'dev167','ch167','0123456789abcdef','hardware_biometric','human:owner',10)`)
	if insErr == nil {
		t.Fatalf("ISSUE_167_APPROVAL_SSOT_MISSING: approvals_human_role_guard_ins allowed replay of consumed approval_challenge")
	}
}
