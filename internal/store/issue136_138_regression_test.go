package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// TestIssue136_PeerBudgetRejectRollsBackChainReservation verifies #136:
// When Tier 4 increments collab_chains.reserved_micro_usd and Tier 5 (run_max) rejects,
// the savepoint rollback reverts collab_chains.reserved_micro_usd before committing
// external_effects.status = 'failed'. Repeating the rejection twice keeps chain balance
// invariant with 0 usage_ledger rows and 0 dispatches; exact-limit success adds once.
func TestIssue136_PeerBudgetRejectRollsBackChainReservation(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID:            "proj-136",
		ProjectName:          "Proj136",
		RootPath:             t.TempDir(),
		OwnerID:              "human:owner",
		InferenceEgress:      "cloud_allowed",
		ChannelEgress:        "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}

	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-136', 'sess-proj-136', 'proj-136', 'drafting', NULL, 'human', 5, 500000, 200000, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed collab_chains: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-136', 'sess-proj-136', 'human:owner', 'proj-136', 'ik-run-136', 'sha-136', 'default', 1, 0, 'none', 'queued', 50, 1000)`,
	); err != nil {
		t.Fatalf("seed run-136: %v", err)
	}

	caps := SixTierCaps{
		OwnerDailyMicroUSD:   1_000_000,
		ProjectDailyMicroUSD: 1_000_000,
		ChainMaxMicroUSD:     500_000,
		RunMaxMicroUSD:       50,
		StepMaxMicroUSD:      10_000,
	}

	// Repeat the Tier-5 run_max rejection (100 > 50) twice: chain balance must remain 200,000!
	for i := 1; i <= 2; i++ {
		_, err := st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
			EffectID:       fmt.Sprintf("eff-136-rej-%d", i),
			ProjectID:      "proj-136",
			SessionID:      "sess-proj-136",
			RunID:          "run-136",
			ConnectorID:    "local-qwen4",
			TargetPeerID:   "agent:local-qwen4",
			IdempotencyKey: fmt.Sprintf("ik-136-rej-%d", i),
			PayloadJSON:    `{"q":"over-run-cap"}`,
		}, ReserveRequest{
			ReservationID:   fmt.Sprintf("res-136-rej-%d", i),
			ProjectID:       "proj-136",
			PrincipalID:     "human:owner",
			RunID:           "run-136",
			ChainID:         "ch-136",
			EndpointID:      "local-qwen4",
			Model:           "qwen",
			ReserveMicroUSD: 100,
			Caps:            caps,
		})
		if !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("attempt %d: expected ErrBudgetExceeded, got %v", i, err)
		}
	}

	var chainRes int64
	if err := st.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd FROM collab_chains WHERE chain_id = 'ch-136'").Scan(&chainRes); err != nil {
		t.Fatalf("query chain reserved: %v", err)
	}
	if chainRes != 200000 {
		t.Fatalf("#136 chain reserved_micro_usd leaked after budget rejections: got %d, want 200000", chainRes)
	}
	var ledgerCnt, dispatchedCnt, failedCnt int
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM usage_ledger WHERE run_id_audit = 'run-136'").Scan(&ledgerCnt)
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM external_effects WHERE run_id_audit = 'run-136' AND status = 'dispatched_unknown'").Scan(&dispatchedCnt)
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM external_effects WHERE run_id_audit = 'run-136' AND status = 'failed'").Scan(&failedCnt)
	if ledgerCnt != 0 || dispatchedCnt != 0 || failedCnt != 2 {
		t.Fatalf("#136 expected ledger=0 dispatched=0 failed=2, got ledger=%d dispatched=%d failed=%d", ledgerCnt, dispatchedCnt, failedCnt)
	}

	// Exact-limit success (50 <= 50) must add 50 to chain reserved_micro_usd exactly once.
	if _, err := st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
		EffectID:       "eff-136-ok",
		ProjectID:      "proj-136",
		SessionID:      "sess-proj-136",
		RunID:          "run-136",
		ConnectorID:    "local-qwen4",
		TargetPeerID:   "agent:local-qwen4",
		IdempotencyKey: "ik-136-ok",
		PayloadJSON:    `{"q":"exact-cap"}`,
	}, ReserveRequest{
		ReservationID:   "res-136-ok",
		ProjectID:       "proj-136",
		PrincipalID:     "human:owner",
		RunID:           "run-136",
		ChainID:         "ch-136",
		EndpointID:      "local-qwen4",
		Model:           "qwen",
		ReserveMicroUSD: 50,
		Caps:            caps,
	}); err != nil {
		t.Fatalf("exact-limit PrepareReserveAndDispatchPeerAtomic failed: %v", err)
	}
	if err := st.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd FROM collab_chains WHERE chain_id = 'ch-136'").Scan(&chainRes); err != nil {
		t.Fatalf("query chain reserved after ok: %v", err)
	}
	if chainRes != 200050 {
		t.Fatalf("#136 exact-limit success expected chain reserved=200050, got %d", chainRes)
	}
}

// TestIssue138_RefundTriggerUsesPartialIndexAndBlocksAllThreeReceiptFormats verifies #138:
// 1. EXPLAIN QUERY PLAN for usage_ledger_joint_invariant_guard's EXISTS query uses
//    partial index `idx_external_effects_receipt_joint_guard` (no `SCAN e`).
// 2. All 3 receipt ID formats (`res:<id>`, `settled_unknown:<id>`, `reconciled:<id>`)
//    block refund when status IN ('confirmed', 'reconcile_required'), while unrelated
//    reservations refund cleanly even with 2,000 historical external_effects rows.
// 3. Migrating an existing v1.12.0 DB lacking the partial index installs it atomically.
func TestIssue138_RefundTriggerUsesPartialIndexAndBlocksAllThreeReceiptFormats(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "issue138.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID:            "proj-138",
		ProjectName:          "Proj138",
		RootPath:             t.TempDir(),
		OwnerID:              "human:owner",
		InferenceEgress:      "cloud_allowed",
		ChannelEgress:        "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}

	// 1. Verify EXPLAIN QUERY PLAN uses the partial index (no full table scan `SCAN e`).
	rows, err := st.DB().QueryContext(ctx,
		`EXPLAIN QUERY PLAN
		 SELECT 1 FROM external_effects e
		  WHERE e.external_receipt_id IN ('res:r1', 'settled_unknown:r1', 'reconciled:r1')
		    AND e.status IN ('confirmed', 'reconcile_required')`,
	)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	var planLines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			rows.Close()
			t.Fatalf("scan plan: %v", err)
		}
		planLines = append(planLines, detail)
	}
	rows.Close()
	plan := strings.Join(planLines, " | ")
	if !strings.Contains(plan, "SEARCH e USING INDEX idx_external_effects_receipt_joint_guard") || strings.Contains(plan, "SCAN e") {
		t.Fatalf("#138 expected partial index SEARCH idx_external_effects_receipt_joint_guard (no SCAN e), got plan: %s", plan)
	}

	// 2. Seed 2,000 historical external_effects rows + verify all 3 receipt formats block refund.
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000; i++ {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, external_receipt_id, status, updated_at)
			 VALUES (?, 'proj-138', NULL, 'r-hist', 'sess-proj-138', 'scm_merge', 'main', ?, 'sha-h', ?, 'prepared', 1000)`,
			fmt.Sprintf("hist-%d", i), fmt.Sprintf("ik-hist-%d", i), fmt.Sprintf("res:hist-%d", i),
		); err != nil {
			_ = tx.Rollback()
			t.Fatalf("seed hist %d: %v", i, err)
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE external_effects SET status='confirmed' WHERE effect_id LIKE 'hist-%'"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	caps := SixTierCaps{OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000, StepMaxMicroUSD: 10_000}
	for idx, tc := range []struct {
		prefix string
		status string
	}{
		{"res:", "confirmed"},
		{"settled_unknown:", "confirmed"},
		{"reconciled:", "reconcile_required"},
	} {
		resID := fmt.Sprintf("res-138-%d", idx)
		if err := st.Reserve6Tier(ctx, ReserveRequest{
			ReservationID: resID, ProjectID: "proj-138", PrincipalID: "human:owner",
			EndpointID: "local", Model: "qwen", ReserveMicroUSD: 100, Caps: caps,
		}); err != nil {
			t.Fatalf("Reserve6Tier %s: %v", resID, err)
		}
		if _, err := st.DB().ExecContext(ctx,
			`INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, external_receipt_id, status, updated_at)
			 VALUES (?, 'proj-138', NULL, 'r-138', 'sess-proj-138', 'scm_merge', 'main', ?, 'sha-138', ?, ?, 1000)`,
			fmt.Sprintf("ef-138-%d", idx), fmt.Sprintf("ik-138-%d", idx), tc.prefix+resID, "prepared",
		); err != nil {
			t.Fatalf("insert effect %d: %v", idx, err)
		}
		if _, err := st.DB().Exec("UPDATE external_effects SET status=? WHERE effect_id=?", tc.status, fmt.Sprintf("ef-138-%d", idx)); err != nil {
			t.Fatal(err)
		}
		if err := st.SettleReservation(ctx, resID, 0, 0, 0, 0, true); err == nil {
			t.Fatalf("#138 expected refund blocked for prefix=%q status=%q", tc.prefix, tc.status)
		}
	}

	// Unrelated reservation with no linked confirmed/reconcile effect refunds cleanly.
	if err := st.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-138-free", ProjectID: "proj-138", PrincipalID: "human:owner",
		EndpointID: "local", Model: "qwen", ReserveMicroUSD: 100, Caps: caps,
	}); err != nil {
		t.Fatalf("Reserve6Tier free: %v", err)
	}
	if err := st.SettleReservation(ctx, "res-138-free", 0, 0, 0, 0, true); err != nil {
		t.Fatalf("#138 expected unrelated reservation to refund cleanly, got %v", err)
	}

	// 3. Simulate existing v1.12.0 DB lacking the partial index and verify Open() migrates it cleanly.
	if _, err := st.DB().ExecContext(ctx, "DROP INDEX idx_external_effects_receipt_joint_guard"); err != nil {
		t.Fatalf("drop index for migration test: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("#138 v1.12.0 migration failed when partial index missing: %v", err)
	}
	defer st2.Close()
	var idxCnt int
	if err := st2.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_external_effects_receipt_joint_guard'",
	).Scan(&idxCnt); err != nil || idxCnt != 1 {
		t.Fatalf("#138 expected migrated DB to contain idx_external_effects_receipt_joint_guard, cnt=%d err=%v", idxCnt, err)
	}
}
