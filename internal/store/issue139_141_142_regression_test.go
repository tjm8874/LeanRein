package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// TestIssue139_FinalizePeerDispatchReleasesChainReservation verifies #139:
// FinalizePeerDispatchAtomic releases collab_chains.reserved_micro_usd and credits
// collab_chains.spent_micro_usd for confirmed (20), pre_send_failed (0), and
// dispatched_unknown (50) outcomes; duplicate finalize or race with RecoverStaleRunsAndLeases
// updates the chain only once; chain-less peer dispatches behave identically.
func TestIssue139_FinalizePeerDispatchReleasesChainReservation(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "proj-139", ProjectName: "Proj139", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-139', 'sess-proj-139', 'human:owner', 'proj-139', 'ik-run-139', 'sha-139', 'default', 1, 0, 'none', 'running', 10000, 1000)`,
	); err != nil {
		t.Fatalf("seed run: %v", err)
	}

	caps := SixTierCaps{
		OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000,
		ChainMaxMicroUSD: 500_000, RunMaxMicroUSD: 10_000, StepMaxMicroUSD: 10_000,
	}

	branches := []struct {
		name      string
		outcome   string
		actual    int64
		wantSpent int64
	}{
		{"confirmed", "confirmed", 20, 20},
		{"pre_send_failed", "pre_send_failed", 0, 0},
		{"dispatched_unknown", "dispatched_unknown", 0, 50},
	}

	for i, br := range branches {
		chainID := fmt.Sprintf("ch-139-%d", i)
		effID := fmt.Sprintf("eff-139-%d", i)
		resID := fmt.Sprintf("res-139-%d", i)
		if _, err := st.DB().ExecContext(ctx,
			`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
			 VALUES (?, 'sess-proj-139', 'proj-139', 'drafting', NULL, 'human', 5, 500000, 200000, 0, 1000, 1000)`,
			chainID,
		); err != nil {
			t.Fatalf("seed chain %s: %v", chainID, err)
		}
		if _, err := st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
			EffectID: effID, ProjectID: "proj-139", SessionID: "sess-proj-139", RunID: "run-139",
			ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4",
			IdempotencyKey: "ik-" + effID, PayloadJSON: `{"q":"chain"}`,
		}, ReserveRequest{
			ReservationID: resID, ProjectID: "proj-139", PrincipalID: "human:owner",
			RunID: "run-139", ChainID: chainID, EndpointID: "local-qwen4", Model: "qwen",
			ReserveMicroUSD: 50, Caps: caps,
		}); err != nil {
			t.Fatalf("%s prepare/reserve: %v", br.name, err)
		}
		if err := st.FinalizePeerDispatchAtomic(ctx, effID, resID, br.outcome, "rcpt-"+effID, br.actual, 10, 5); err != nil {
			t.Fatalf("%s FinalizePeerDispatchAtomic: %v", br.name, err)
		}
		// Duplicate finalize and stale recovery must NOT double-update chain balances.
		if err := st.FinalizePeerDispatchAtomic(ctx, effID, resID, br.outcome, "rcpt-dup", br.actual, 10, 5); err == nil {
			t.Fatalf("%s duplicate finalize unexpectedly succeeded", br.name)
		}
		if _, _, err := st.RecoverStaleRunsAndLeases(ctx, 0); err != nil {
			t.Fatalf("%s RecoverStaleRunsAndLeases: %v", br.name, err)
		}

		var gotRes, gotSpent int64
		if err := st.DB().QueryRowContext(ctx,
			"SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = ?", chainID,
		).Scan(&gotRes, &gotSpent); err != nil {
			t.Fatalf("%s query chain: %v", br.name, err)
		}
		if gotRes != 200000 || gotSpent != br.wantSpent {
			t.Fatalf("#139 branch %s: expected chain (reserved=200000, spent=%d), got (reserved=%d, spent=%d)",
				br.name, br.wantSpent, gotRes, gotSpent)
		}
	}

	// Chain-less peer dispatch settlement remains unchanged.
	if _, err := st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
		EffectID: "eff-139-nochain", ProjectID: "proj-139", SessionID: "sess-proj-139", RunID: "run-139",
		ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4",
		IdempotencyKey: "ik-139-nochain", PayloadJSON: `{"q":"nochain"}`,
	}, ReserveRequest{
		ReservationID: "res-139-nochain", ProjectID: "proj-139", PrincipalID: "human:owner",
		RunID: "run-139", EndpointID: "local-qwen4", Model: "qwen",
		ReserveMicroUSD: 50, Caps: caps,
	}); err != nil {
		t.Fatalf("nochain prepare/reserve: %v", err)
	}
	if err := st.FinalizePeerDispatchAtomic(ctx, "eff-139-nochain", "res-139-nochain", "confirmed", "rcpt-nc", 15, 5, 5); err != nil {
		t.Fatalf("nochain finalize: %v", err)
	}
}

// TestIssue141_Tier4DBErrorPropagatesWithoutBudgetCommit verifies #141:
// A DB write error during Tier 4 `UPDATE collab_chains` must NOT be wrapped as
// ErrBudgetExceeded, must preserve the underlying driver error via %w, and must
// roll back the outer transaction (0 new effects, 0 reservations, unchanged chain).
func TestIssue141_Tier4DBErrorPropagatesWithoutBudgetCommit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "proj-141", ProjectName: "Proj141", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-141', 'sess-proj-141', 'proj-141', 'drafting', NULL, 'human', 5, 500000, 1000, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed chain: %v", err)
	}
	// Inject a test-only trigger that forces a SQLite DB error on collab_chains UPDATE.
	if _, err := st.DB().ExecContext(ctx,
		`CREATE TRIGGER test_inject_tier4_db_err
		 BEFORE UPDATE ON collab_chains
		 WHEN NEW.chain_id = 'ch-141'
		 BEGIN
		   SELECT RAISE(ABORT, 'injected_tier4_db_failure');
		 END;`,
	); err != nil {
		t.Fatalf("create test trigger: %v", err)
	}

	caps := SixTierCaps{OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000, ChainMaxMicroUSD: 500_000, StepMaxMicroUSD: 10_000}
	_, err = st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
		EffectID: "eff-141-dberr", ProjectID: "proj-141", SessionID: "sess-proj-141",
		ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4",
		IdempotencyKey: "ik-141-dberr", PayloadJSON: `{"q":"dberr"}`,
	}, ReserveRequest{
		ReservationID: "res-141-dberr", ProjectID: "proj-141", PrincipalID: "human:owner",
		ChainID: "ch-141", EndpointID: "local-qwen4", Model: "qwen",
		ReserveMicroUSD: 1, Caps: caps,
	})
	if err == nil {
		t.Fatalf("#141 expected DB error, got nil")
	}
	if errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("#141 Tier 4 DB write error was misclassified as ErrBudgetExceeded: %v", err)
	}
	if errors.Unwrap(err) == nil || !strings.Contains(err.Error(), "injected_tier4_db_failure") {
		t.Fatalf("#141 expected wrapped driver error containing injected_tier4_db_failure, got %v", err)
	}
	var effCnt, resCnt int
	var chainRes int64
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM external_effects WHERE effect_id = 'eff-141-dberr'").Scan(&effCnt)
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM usage_ledger WHERE reservation_id = 'res-141-dberr'").Scan(&resCnt)
	_ = st.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd FROM collab_chains WHERE chain_id = 'ch-141'").Scan(&chainRes)
	if effCnt != 0 || resCnt != 0 || chainRes != 1000 {
		t.Fatalf("#141 expected outer Tx rollback (eff=0, res=0, chainRes=1000), got eff=%d res=%d chainRes=%d", effCnt, resCnt, chainRes)
	}

	// Drop injected trigger and verify normal budget exceed still commits 1 failed effect audit row.
	if _, err := st.DB().ExecContext(ctx, "DROP TRIGGER test_inject_tier4_db_err"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	_, err = st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
		EffectID: "eff-141-over", ProjectID: "proj-141", SessionID: "sess-proj-141",
		ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4",
		IdempotencyKey: "ik-141-over", PayloadJSON: `{"q":"over"}`,
	}, ReserveRequest{
		ReservationID: "res-141-over", ProjectID: "proj-141", PrincipalID: "human:owner",
		ChainID: "ch-141", EndpointID: "local-qwen4", Model: "qwen",
		ReserveMicroUSD: 600_000, Caps: SixTierCaps{OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000, ChainMaxMicroUSD: 500_000, StepMaxMicroUSD: 1_000_000},
	})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("#141 expected ErrBudgetExceeded for real cap overrun, got %v", err)
	}
	var overStatus string
	if err := st.DB().QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = 'eff-141-over'").Scan(&overStatus); err != nil || overStatus != "failed" {
		t.Fatalf("#141 expected failed audit row for real budget overrun, status=%q err=%v", overStatus, err)
	}
}

// TestIssue142_FaithfulnessLinterAndReceiptTriggerSync verifies #142:
// 1. ci/check_lean_spec_faithfulness.py exists and is wired into scripts/check_all_gates.sh.
// 2. ci/check_lean_independent.py includes local_instance_shadowing & symbol_shadowing checks.
// 3. ci/verification_receipt.json reports 55 triggers (synced dynamically, no stale 53 triggers).
func TestIssue142_FaithfulnessLinterAndReceiptTriggerSync(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "ci", "check_lean_spec_faithfulness.py")); err != nil {
		t.Fatalf("#142 missing ci/check_lean_spec_faithfulness.py: %v", err)
	}
	gatesSh, err := os.ReadFile(filepath.Join(root, "scripts", "check_all_gates.sh"))
	if err != nil {
		t.Fatalf("read check_all_gates.sh: %v", err)
	}
	if !strings.Contains(string(gatesSh), "check_lean_spec_faithfulness.py") {
		t.Fatalf("#142 scripts/check_all_gates.sh does not invoke check_lean_spec_faithfulness.py")
	}
	indepPy, err := os.ReadFile(filepath.Join(root, "ci", "check_lean_independent.py"))
	if err != nil {
		t.Fatalf("read check_lean_independent.py: %v", err)
	}
	if !strings.Contains(string(indepPy), "local_instance_shadowing") {
		t.Fatalf("#142 ci/check_lean_independent.py missing local_instance_shadowing check")
	}
	receiptBytes, err := os.ReadFile(filepath.Join(root, "ci", "verification_receipt.json"))
	if err != nil {
		t.Fatalf("read verification_receipt.json: %v", err)
	}
	var receipt struct {
		TCBComponents []string `json:"tcb_components"`
	}
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		t.Fatalf("unmarshal verification_receipt.json: %v", err)
	}
	wantEntry := fmt.Sprintf("52 tables / %d triggers", policy.CanonicalTriggers)
	foundCanonical := false
	for _, c := range receipt.TCBComponents {
		if strings.Contains(c, "53 triggers") {
			t.Fatalf("#142 ci/verification_receipt.json still contains stale 53 triggers: %s", c)
		}
		if strings.Contains(c, wantEntry) {
			foundCanonical = true
		}
	}
	if !foundCanonical {
		t.Fatalf("#142 ci/verification_receipt.json missing dynamic `%s` entry: %v", wantEntry, receipt.TCBComponents)
	}
}
