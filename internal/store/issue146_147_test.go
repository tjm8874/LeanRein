package store

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestIssue146_FaithfulnessArithmeticEqAndMetaM verifies #146:
// 1. `(a : Nat) (h : a + 1 = 2)` PASSES (no substring false positive `1 = 2`).
// 2. `(h : 1 = 2)` FAILS as a true contradictory literal equality.
// 3. `ci/check_lean_spec_faithfulness.py` includes `--spec-mutation` and `lint_proof_modularity`.
func TestIssue146_FaithfulnessArithmeticEqAndMetaM(t *testing.T) {
	script := filepath.Join("..", "..", "ci", "check_lean_spec_faithfulness.py")
	srcBytes, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read check_lean_spec_faithfulness.py: %v", err)
	}
	if !strings.Contains(string(srcBytes), "run_spec_premise_mutation") || !strings.Contains(string(srcBytes), "lint_proof_modularity") {
		t.Fatalf("#146 ci/check_lean_spec_faithfulness.py missing v0.10.0 run_spec_premise_mutation / lint_proof_modularity")
	}

	fixtures := []struct {
		name     string
		src      string
		wantPass bool
	}{
		{"arith_eq_substring_safe", "theorem t_arith (a : Nat) (h : a + 1 = 2) : a = 1 := by omega\n", true},
		{"true_literal_contradiction", "theorem t_bad_lit (h : 1 = 2) : False := by omega\n", false},
	}
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Test.lean"), []byte(fx.src), 0o600); err != nil {
				t.Fatal(err)
			}
			out, runErr := exec.Command("python3", script, dir).CombinedOutput()
			passed := runErr == nil
			if passed != fx.wantPass {
				t.Fatalf("#146 fixture %s: got pass=%v, want %v\n%s", fx.name, passed, fx.wantPass, string(out))
			}
		})
	}
}

// TestIssue147_ReleaseMergeChainFSMGuardsAndTriggers verifies #147:
// Lean-generated SQLite FSM triggers block illegal terminal escapes on:
//   - release_ledgers.release_stage (`yanked -> published`)
//   - merge_queue.status (`merged -> queued`)
//   - collab_chains.stage (`completed -> drafting`)
func TestIssue147_ReleaseMergeChainFSMGuardsAndTriggers(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "p147", ProjectName: "P147", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}

	// 1. collab_chains.stage: completed -> drafting MUST abort!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-147', 'sess-p147', 'p147', 'completed', NULL, 'human', 5, 1000, 0, 0, 1, 1)`,
	); err != nil {
		t.Fatalf("seed collab_chains: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE collab_chains SET stage = 'drafting' WHERE chain_id = 'ch-147'"); err == nil {
		t.Fatalf("#147 expected collab_chains_stage_fsm_guard to block completed -> drafting")
	}

	// 2. merge_queue.status: merged -> queued MUST abort!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO paired_devices VALUES ('dev_charm','human:owner','biometric_wearable','Finger Charm','pem_charm',1,0,0,'active',1,NULL)`,
	); err != nil {
		t.Fatalf("seed paired_devices: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO approval_challenges VALUES ('ch-mq-147','ap-mq-147','p147','dev_charm','scm_merge','pr:147','main@sha147','s147',1,9999999999,NULL)`,
	); err != nil {
		t.Fatalf("seed scm_merge challenge: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, approved_via_device_id, challenge_id, assurance_proof_sha256, auth_assurance, decided_by_principal, decided_at)
		 VALUES ('ap-mq-147', 'p147', NULL, 'r147', 'human:owner', 'owner', 'scm_merge', 'interactive', 'merge', 'write_external', 'pr:147', 'main@sha147', 'merge', 's147', 8000, 9999999998, 9999999999, 'pending', NULL,NULL,NULL,NULL,NULL,NULL);
         UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch-mq-147',assurance_proof_sha256='biometric_sig_merge_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id='ap-mq-147'`,
	); err != nil {
		t.Fatalf("seed scm_merge approval: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO merge_queue(project_id, target_ref, position, pr_ref, head_sha, status, enqueued_at)
		 VALUES ('p147', 'main', 1, 'pr:147', 'sha147', 'merged', 1)`,
	); err != nil {
		t.Fatalf("seed merge_queue: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE merge_queue SET status = 'queued' WHERE project_id = 'p147' AND target_ref = 'main' AND position = 1"); err == nil {
		t.Fatalf("#147 expected merge_queue_status_fsm_guard to block merged -> queued")
	}

	// 3. release_ledgers.release_stage: yanked -> published MUST abort!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO approval_challenges VALUES ('ch-rel-147','ap-rel-147','p147','dev_charm','scm_release','tag:v1.14.0','h147','s147',1,9999999999,NULL)`,
	); err != nil {
		t.Fatalf("seed scm_release challenge: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, approved_via_device_id, challenge_id, assurance_proof_sha256, auth_assurance, decided_by_principal, decided_at)
		 VALUES ('ap-rel-147', 'p147', NULL, 'r147', 'human:owner', 'owner', 'scm_release', 'interactive', 'release', 'write_external', 'tag:v1.14.0', 'h147', 'rel', 's147', 8000, 9999999998, 9999999999, 'pending', NULL,NULL,NULL,NULL,NULL,NULL);
         UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch-rel-147',assurance_proof_sha256='biometric_sig_release_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id='ap-rel-147'`,
	); err != nil {
		t.Fatalf("seed scm_release approval: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO release_ledgers(release_id, project_id, semver_tag, issue_ref, task_spec_sha256, gates_manifest_version, gate_receipts_json, pr_verified_commit_sha, merge_commit_sha, tag_target_commit_sha, tree_sha256, factory_tool_versions_json, assets_sha256_json, approval_id, release_stage, post_release_smoke_status)
		 VALUES ('rel-147', 'p147', 'v1.14.0', '#147', 'sp', '1.0', '{"g0":"passed","g1":"passed"}', 'sha1', 'sha1', 'sha1', 't1', '{"go":"1.27"}', '{}', 'ap-rel-147', 'yanked', 'yanked')`,
	); err != nil {
		t.Fatalf("seed release_ledgers: %v", err)
	}
	for _, plat := range []string{"darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"} {
		_, _ = st.DB().ExecContext(ctx,
			`INSERT INTO release_asset_receipts VALUES ('rel-147', ?, 'sha', 1024, 'smoke_verified', 100)`, plat)
	}
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE release_ledgers SET release_stage = 'published', post_release_smoke_status = 'passed', published_at = 200 WHERE release_id = 'rel-147'",
	); err == nil {
		t.Fatalf("#147 expected release_ledgers_stage_fsm_guard to block yanked -> published")
	}
}
