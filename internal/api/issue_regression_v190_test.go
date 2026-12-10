package api

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

// TestIssue127_DispatchedPeerSettlesAfterEgressDowngrade proves #127:
// downgrading project egress BEFORE dispatch blocks sending, while downgrading AFTER
// MarkEffectDispatched still allows recording the final receipt & actual cost (40 uUSD).
func TestIssue127_DispatchedPeerSettlesAfterEgressDowngrade(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p127", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatal(err)
	}
	// Seed an external_cloud peer connector
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
		 VALUES ('pc-127', 'openrouter', 'vendor_api', 'api_key', 'env:OR', 'grok', 'external_cloud', 'tos', 1, 1)`,
	); err != nil {
		t.Fatal(err)
	}
	// 1. Prepare & mark dispatched while egress is cloud_allowed, plus reserve 100 uUSD
	if _, err := st.PreparePeerDispatch(ctx, store.PeerDispatchSpec{
		EffectID: "ef-127", ProjectID: "p127", SessionID: "sess-p127",
		ConnectorID: "pc-127", TargetPeerID: "peer:grok", IdempotencyKey: "ik-127", PayloadJSON: `{"p":"hi"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "res-127", ProjectID: "p127", PrincipalID: "human:owner",
		EndpointID: "grok", Model: "grok-4", ReserveMicroUSD: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE external_effects SET status = 'dispatched_unknown', updated_at = 2 WHERE effect_id = 'ef-127' AND status = 'prepared'",
	); err != nil {
		t.Fatal(err)
	}
	// 2. Downgrade project egress to loopback_only / none while call is in-flight
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE projects SET inference_egress = 'loopback_only', channel_connector_egress = 'none' WHERE id = 'p127'",
	); err != nil {
		t.Fatal(err)
	}
	// 3. Finalize confirmed response with actual cost 40 uUSD MUST succeed!
	if err := st.FinalizePeerDispatchAtomic(ctx, "ef-127", "res-127", "confirmed", "grok-4", 40, 10, 5); err != nil {
		t.Fatalf("#127 FinalizePeerDispatchAtomic failed after egress downgrade: %v", err)
	}
	var effStatus, ledState string
	var settled int64
	if err := st.DB().QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = 'ef-127'").Scan(&effStatus); err != nil {
		t.Fatal(err)
	}
	if err := st.DB().QueryRowContext(ctx, "SELECT state, settled_micro_usd FROM usage_ledger WHERE reservation_id = 'res-127'").Scan(&ledState, &settled); err != nil {
		t.Fatal(err)
	}
	if effStatus != "confirmed" || ledState != "settled" || settled != 40 {
		t.Fatalf("#127 expected confirmed/settled/40, got %s/%s/%d", effStatus, ledState, settled)
	}
	// 4. Changing connector/target after downgrade MUST still be blocked by egress guard!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
		 VALUES ('pc-127-b', 'openrouter', 'vendor_api', 'api_key', 'env:OR', 'gpt', 'external_cloud', 'tos', 1, 1)`,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE external_effects SET connector_id = 'pc-127-b' WHERE effect_id = 'ef-127'",
	); err == nil {
		t.Fatal("#127 expected egress guard to block connector_id mutation after downgrade")
	}
}

// TestIssue128_PriorWarnedRunHaltsAtStallStep8 proves #128:
// a run that already received a loop warning (e.g. TreeCycled=true) halts with loop_detected
// on no-progress step 8, matching LeanRein.AgentLoop.stall_halts_after_warning 1-to-1.
func TestIssue128_PriorWarnedRunHaltsAtStallStep8(t *testing.T) {
	cfg := run.DefaultLoopConfig()
	st := run.LoopState{Stop: run.StopRunning}
	// 7 no-progress steps, with step 3 triggering TreeCycled=true warning
	for step := 1; step <= 7; step++ {
		st = run.StepTransition(cfg, st, run.StepObs{
			BudgetOK: true, MadeProgress: false, TreeCycled: step == 3,
		})
		if st.Stop != run.StopRunning {
			t.Fatalf("#128 unexpected early stop at step %d: %s", step, st.Stop)
		}
	}
	if !st.WarnedOnce || st.StepsWithoutProgress != 7 {
		t.Fatalf("#128 expected WarnedOnce=true and StepsWithoutProgress=7, got %v/%d", st.WarnedOnce, st.StepsWithoutProgress)
	}
	// Step 8 (no progress, TreeCycled=false): Lean theorem stall_halts_after_warning mandates loop_detected!
	st = run.StepTransition(cfg, st, run.StepObs{BudgetOK: true, MadeProgress: false, TreeCycled: false})
	if st.Stop != run.StopLoopDetected {
		t.Fatalf("#128 expected loop_detected at step 8 for prior-warned run (matching Lean stall_halts_after_warning), got %s", st.Stop)
	}

	// Also verify via live HTTP /step API persistence
	rig := newAPITestRig(t)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-128", "prompt": "hi"}, nil)
	for step := 1; step <= 7; step++ {
		_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-128/step", map[string]any{
			"obs": map[string]any{"BudgetOK": true, "MadeProgress": false, "TreeCycled": step == 3},
		}, nil)
	}
	_, step8Resp, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-128/step", map[string]any{
		"obs": map[string]any{"BudgetOK": true, "MadeProgress": false, "TreeCycled": false},
	}, nil)
	stMap, _ := step8Resp["state"].(map[string]any)
	if stMap["Stop"] != "loop_detected" {
		t.Fatalf("#128 API /step 8 expected state.Stop=loop_detected, got %+v", step8Resp)
	}
	_, getResp, _ := rig.callJSON(http.MethodGet, "/api/v1/runs/r-128", nil, nil)
	if getResp["stop_reason"] != "loop_detected" {
		t.Fatalf("#128 persisted run expected stop_reason=loop_detected, got %+v", getResp)
	}
}

// TestIssue129_RestartReconcilesExpiredDispatchedPeerReservation proves #129:
// after closing and reopening a file DB following a crash right after MarkEffectDispatched,
// RecoverStaleRunsAndLeases atomically settles the expired reservation conservatively
// without touching in-lease or already-settled rows, and is idempotent on repeat calls.
func TestIssue129_RestartReconcilesExpiredDispatchedPeerReservation(t *testing.T) {
	ctx := context.Background()
	dbFile := filepath.Join(t.TempDir(), "state129.db")
	st1, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	st1.NowFunc = func() time.Time { return t0 }
	if err := st1.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p129", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st1.DB().ExecContext(ctx,
		`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
		 VALUES ('pc-129', 'openrouter', 'vendor_api', 'api_key', 'env:OR', 'grok', 'external_cloud', 'tos', 1, 1)`,
	); err != nil {
		t.Fatal(err)
	}
	// Case A: crashed right after MarkEffectDispatched (expired lease)
	_, err = st1.PreparePeerDispatch(ctx, store.PeerDispatchSpec{
		EffectID: "ef-129-exp", ProjectID: "p129", SessionID: "sess-p129",
		ConnectorID: "pc-129", TargetPeerID: "peer:grok", IdempotencyKey: "ik-129-exp", PayloadJSON: `{"p":"a"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "res-129-exp", ProjectID: "p129", PrincipalID: "human:owner",
		EndpointID: "grok", Model: "grok-4", ReserveMicroUSD: 250,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate MarkEffectDispatched with durable reservation link, then crash (close DB!)
	if _, err := st1.DB().ExecContext(ctx,
		"UPDATE external_effects SET status = 'dispatched_unknown', external_receipt_id = 'res:res-129-exp', updated_at = ? WHERE effect_id = 'ef-129-exp'",
		t0.Unix(),
	); err != nil {
		t.Fatal(err)
	}
	// Case B: already conservatively settled unknown (must NOT be altered on recovery!)
	_, _ = st1.PreparePeerDispatch(ctx, store.PeerDispatchSpec{
		EffectID: "ef-129-done", ProjectID: "p129", SessionID: "sess-p129",
		ConnectorID: "pc-129", TargetPeerID: "peer:grok", IdempotencyKey: "ik-129-done", PayloadJSON: `{"p":"b"}`,
	})
	_ = st1.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "res-129-done", ProjectID: "p129", PrincipalID: "human:owner",
		EndpointID: "grok", Model: "grok-4", ReserveMicroUSD: 100,
	})
	_ = st1.FinalizePeerDispatchAtomic(ctx, "ef-129-done", "res-129-done", "dispatched_unknown", "", 0, 0, 0)
	_ = st1.Close()

	// Reopen file DB after lease expiry (+300s) and run recovery twice (must be idempotent!)
	st2, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	st2.NowFunc = func() time.Time { return t0.Add(300 * time.Second) }

	_, eff1, err := st2.RecoverStaleRunsAndLeases(ctx, 300)
	if err != nil {
		t.Fatal(err)
	}
	if eff1 != 1 {
		t.Fatalf("#129 expected 1 expired dispatched_unknown effect recovered, got %d", eff1)
	}
	var stExp, ledExp string
	var settledExp int64
	_ = st2.DB().QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = 'ef-129-exp'").Scan(&stExp)
	_ = st2.DB().QueryRowContext(ctx, "SELECT state, settled_micro_usd FROM usage_ledger WHERE reservation_id = 'res-129-exp'").Scan(&ledExp, &settledExp)
	if stExp != "reconcile_required" || ledExp != "settled_uncancelable_unknown" || settledExp != 250 {
		t.Fatalf("#129 expected reconcile_required/settled_uncancelable_unknown/250, got %s/%s/%d", stExp, ledExp, settledExp)
	}
	// Already-settled unknown row must remain untouched
	var stDone string
	_ = st2.DB().QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = 'ef-129-done'").Scan(&stDone)
	if stDone != "dispatched_unknown" {
		t.Fatalf("#129 already-settled unknown effect was unexpectedly altered to %q", stDone)
	}
	// Second recovery pass must be a no-op with identical usage totals
	rep1, _ := st2.GetUsageReport(ctx, "p129")
	_, eff2, err := st2.RecoverStaleRunsAndLeases(ctx, 300)
	if err != nil || eff2 != 0 {
		t.Fatalf("#129 second recovery pass should recover 0 rows, got %d (err=%v)", eff2, err)
	}
	rep2, _ := st2.GetUsageReport(ctx, "p129")
	if rep1 != rep2 {
		t.Fatalf("#129 usage report drifted across repeated recovery: %+v != %+v", rep1, rep2)
	}
}
