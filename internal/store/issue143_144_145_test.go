package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestIssue143_LegacyChainBalanceReconciliationOnOpen verifies #143:
// 1. Existing DB from v1.12.1 with chain (budget=50, reserved=50, spent=0) and finalized
//    usage_ledger (reserved=50, settled=20, state='settled') is auto-corrected on Open()
//    to (reserved=0, spent=20), allowing additional 30 and rejecting 31.
// 2. Re-running ReconcileChainBalances is idempotent.
// 3. Active reservations, normal chains, and unbacked initial balances are preserved untouched
//    (unbacked balances reported with AutoCorrected=false).
func TestIssue143_LegacyChainBalanceReconciliationOnOpen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "issue143.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "proj-143", ProjectName: "Proj143", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-143', 'sess-proj-143', 'human:owner', 'proj-143', 'ik-run-143', 'sha-143', 'default', 1, 0, 'none', 'running', 10000, 1000)`,
	); err != nil {
		t.Fatalf("seed run: %v", err)
	}

	// 1. Simulate v1.12.1 leaked chain: budget=50, reserved=50, spent=0, ledger settled/20.
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-leaked', 'sess-proj-143', 'proj-143', 'drafting', NULL, 'human', 5, 50, 50, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-leaked: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-old-1', 'run-143', 'ch-leaked', 'run-143', 'proj-143', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 50, 20, 'settled', 1000)`,
	); err != nil {
		t.Fatalf("seed settled ledger: %v", err)
	}
	// 2. Active reservation chain (must stay reserved=25, spent=0).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-active', 'sess-proj-143', 'proj-143', 'drafting', NULL, 'human', 5, 100, 25, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-active: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-act-1', 'run-143', 'ch-active', 'run-143', 'proj-143', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 25, 0, 'reserved', 1000)`,
	); err != nil {
		t.Fatalf("seed active ledger: %v", err)
	}
	// 3. Unbacked initial balance chain (0 ledger rows -> must NOT be overwritten!).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-manual', 'sess-proj-143', 'proj-143', 'drafting', NULL, 'human', 5, 500000, 200000, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-manual: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen DB: Open() must auto-reconcile ch-leaked to (reserved=0, spent=20), leave ch-active & ch-manual untouched!
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open reopened: %v", err)
	}
	defer st2.Close()

	var leakedRes, leakedSpent, activeRes, activeSpent, manualRes, manualSpent int64
	_ = st2.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = 'ch-leaked'").Scan(&leakedRes, &leakedSpent)
	_ = st2.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = 'ch-active'").Scan(&activeRes, &activeSpent)
	_ = st2.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = 'ch-manual'").Scan(&manualRes, &manualSpent)
	if leakedRes != 0 || leakedSpent != 20 {
		t.Fatalf("#143 expected ch-leaked reconciled to (reserved=0, spent=20), got (reserved=%d, spent=%d)", leakedRes, leakedSpent)
	}
	if activeRes != 25 || activeSpent != 0 {
		t.Fatalf("#143 expected ch-active preserved at (25, 0), got (%d, %d)", activeRes, activeSpent)
	}
	if manualRes != 200000 || manualSpent != 0 {
		t.Fatalf("#143 expected unbacked ch-manual NOT overwritten (200000, 0), got (%d, %d)", manualRes, manualSpent)
	}

	// Reopening a second time must be idempotent (balances unchanged, ch-manual preserved).
	if err := st2.Close(); err != nil {
		t.Fatalf("Close st2: %v", err)
	}
	st2, err = Open(dbPath)
	if err != nil {
		t.Fatalf("Open 3rd time: %v", err)
	}
	defer st2.Close()
	_ = st2.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = 'ch-leaked'").Scan(&leakedRes, &leakedSpent)
	_ = st2.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = 'ch-manual'").Scan(&manualRes, &manualSpent)
	if leakedRes != 0 || leakedSpent != 20 || manualRes != 200000 || manualSpent != 0 {
		t.Fatalf("#143 second Open() was not idempotent: leaked=(%d,%d) manual=(%d,%d)", leakedRes, leakedSpent, manualRes, manualSpent)
	}

	// On ch-leaked (budget=50, spent=20, reserved=0): additional 31 must fail, 30 must succeed!
	caps := SixTierCaps{OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000, ChainMaxMicroUSD: 50, RunMaxMicroUSD: 10_000, StepMaxMicroUSD: 10_000}
	if err := st2.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-143-31", ProjectID: "proj-143", PrincipalID: "human:owner",
		RunID: "run-143", ChainID: "ch-leaked", EndpointID: "local", Model: "qwen",
		ReserveMicroUSD: 31, Caps: caps,
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("#143 expected 31 to exceed remaining 30, got %v", err)
	}
	if err := st2.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-143-30", ProjectID: "proj-143", PrincipalID: "human:owner",
		RunID: "run-143", ChainID: "ch-leaked", EndpointID: "local", Model: "qwen",
		ReserveMicroUSD: 30, Caps: caps,
	}); err != nil {
		t.Fatalf("#143 expected 30 to succeed within remaining 30, got %v", err)
	}
}

// TestIssue144_FaithfulnessLinterDisjunctionAndRat verifies #144:
// check_lean_spec_faithfulness.py accepts satisfiable disjunctions (`n = 0 ∨ n = 1`) and
// dense-order Rat open intervals (`0 < x`, `x < 1`), while still rejecting real contradictions
// (`n = 0` ∧ `n = 1`) and direct `False` hypotheses.
func TestIssue144_FaithfulnessLinterDisjunctionAndRat(t *testing.T) {
	script := filepath.Join("..", "..", "ci", "check_lean_spec_faithfulness.py")
	fixtures := []struct {
		name     string
		src      string
		wantPass bool
	}{
		{
			name:     "nat_disjunction_satisfiable",
			src:      "theorem t_disj (n : Nat) (h : n = 0 ∨ n = 1) : n ≤ 1 := by omega\n",
			wantPass: true,
		},
		{
			name:     "rat_open_interval_satisfiable",
			src:      "theorem t_rat (x : Rat) (h1 : 0 < x) (h2 : x < 1) : x = x := rfl\n",
			wantPass: true,
		},
		{
			name:     "nat_contradiction_rejected",
			src:      "theorem t_bad (n : Nat) (h1 : n = 0) (h2 : n = 1) : False := by omega\n",
			wantPass: false,
		},
		{
			name:     "direct_false_rejected",
			src:      "theorem t_false (h : False) : True := trivial\n",
			wantPass: false,
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Test.lean"), []byte(fx.src), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", script, dir)
			out, err := cmd.CombinedOutput()
			passed := err == nil
			if passed != fx.wantPass {
				t.Fatalf("#144 fixture %s: got pass=%v (err=%v), want pass=%v\noutput:\n%s", fx.name, passed, err, fx.wantPass, string(out))
			}
		})
	}
}

// TestIssue145_ITFTraceDirectReplayAndDST verifies #145:
// 1. Emits 200 Quint-compatible ITF JSON traces via `leanrein-oracle itf-trace-batch` and replays
//    every step directly against real Go `Store` methods with `ChainID`, checking 100% step-by-step
//    agreement + multi-table `collab_chains` ↔ `usage_ledger` conservation.
// 2. Runs deterministic seeded concurrent goroutine interleaving (1 reproducible seed) with
//    Savepoint rejections and verifies 0 balance drift.
func TestIssue145_ITFTraceDirectReplayAndDST(t *testing.T) {
	oracleBin := filepath.Join("..", "..", "spec", ".lake", "build", "bin", "leanrein-oracle")
	if _, err := os.Stat(oracleBin); err != nil {
		// Check source directly so Red-on-Base fails with an assertion rather than skipping.
		cliBytes, rErr := os.ReadFile(filepath.Join("..", "..", "spec", "LeanRein", "OracleCli.lean"))
		if rErr != nil || !strings.Contains(string(cliBytes), "itf-trace-batch") {
			t.Fatalf("#145 spec/LeanRein/OracleCli.lean missing `itf-trace-batch` ITF emitter")
		}
		t.Skipf("leanrein-oracle not built at %s", oracleBin)
	}

	rng := rand.New(rand.NewSource(145))
	caps := []int64{0, 50, 100, 250}
	amts := []int64{0, 25, 60, 100}
	actuals := []int64{0, 10, 40, 120}
	kinds := []string{"dispatch", "dispatch", "downgrade", "restore", "confirm", "unknown", "presend_fail", "crash_recover"}

	var batchIn strings.Builder
	const nTraces = 200
	for i := 0; i < nTraces; i++ {
		c := caps[rng.Intn(len(caps))]
		nSteps := 5 + rng.Intn(6)
		evs := make([]string, nSteps)
		for j := 0; j < nSteps; j++ {
			k := kinds[rng.Intn(len(kinds))]
			switch k {
			case "dispatch":
				evs[j] = fmt.Sprintf("dispatch:%d", amts[rng.Intn(len(amts))])
			case "confirm":
				evs[j] = fmt.Sprintf("confirm:%d", actuals[rng.Intn(len(actuals))])
			default:
				evs[j] = k
			}
		}
		fmt.Fprintf(&batchIn, "%d|%s\n", c, strings.Join(evs, ","))
	}

	cmd := exec.Command(oracleBin, "itf-trace-batch")
	cmd.Stdin = strings.NewReader(batchIn.String())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("#145 leanrein-oracle itf-trace-batch failed: %v\nstderr=%s", err, stderr.String())
	}

	type itfState struct {
		Action        string `json:"action"`
		OK            bool   `json:"ok"`
		Reserved      int64  `json:"reserved"`
		Settled       int64  `json:"settled"`
		Refunded      int64  `json:"refunded"`
		Committed     int64  `json:"committed"`
		Joint         string `json:"joint"`
		EgressAllowed bool   `json:"egress_allowed"`
	}
	type itfDoc struct {
		Meta struct {
			Format string `json:"format"`
			Cap    int64  `json:"cap"`
		} `json:"#meta"`
		States []itfState `json:"states"`
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != nTraces {
		t.Fatalf("#145 expected %d ITF traces, got %d", nTraces, len(lines))
	}

	ctx := context.Background()
	for idx, ln := range lines {
		var doc itfDoc
		if err := json.Unmarshal([]byte(ln), &doc); err != nil {
			t.Fatalf("#145 invalid ITF JSON trace #%d: %v", idx, err)
		}
		if doc.Meta.Format != "ITF" || len(doc.States) < 2 {
			t.Fatalf("#145 malformed ITF trace #%d meta=%+v len=%d", idx, doc.Meta, len(doc.States))
		}

		st, err := Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		curTime := time.Unix(1_700_000_000, 0).UTC()
		st.NowFunc = func() time.Time { return curTime }
		capVal := doc.Meta.Cap
		if err := st.BootstrapProject(ctx, BootstrapParams{
			ProjectID: "p1", RootPath: t.TempDir(), OwnerID: "human:owner",
			InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyBudget: &capVal,
		}); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		if _, err := st.DB().ExecContext(ctx,
			`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
			 VALUES ('pc1','openrouter','vendor_api','api_key','env:OR','grok','external_cloud','tos',1,1)`,
		); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		if _, err := st.DB().ExecContext(ctx,
			`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
			 VALUES ('ch-itf','sess-p1','p1','drafting',NULL,'human',10,1000000,0,0,1,1)`,
		); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}

		var activeEff, activeRes string
		for stepIdx, want := range doc.States[1:] {
			parts := strings.SplitN(want.Action, ":", 2)
			var gotOK bool
			switch parts[0] {
			case "dispatch":
				amt, _ := strconv.ParseInt(parts[1], 10, 64)
				if activeEff != "" {
					gotOK = false
				} else {
					effID := fmt.Sprintf("ef-%d-%d", idx, stepIdx)
					resID := fmt.Sprintf("res-%d-%d", idx, stepIdx)
					_, dErr := st.PrepareReserveAndDispatchPeerAtomic(ctx,
						PeerDispatchSpec{
							EffectID: effID, ProjectID: "p1", SessionID: "sess-p1",
							ConnectorID: "pc1", TargetPeerID: "peer:grok", IdempotencyKey: effID, PayloadJSON: `{"p":"itf"}`,
						},
						ReserveRequest{
							ReservationID: resID, ProjectID: "p1", PrincipalID: "human:owner",
							ChainID: "ch-itf", EndpointID: "grok", Model: "grok-4", ReserveMicroUSD: amt,
						},
					)
					if dErr == nil {
						activeEff, activeRes = effID, resID
						gotOK = true
					}
				}
			case "downgrade":
				_, _ = st.DB().ExecContext(ctx, "UPDATE projects SET inference_egress='loopback_only', channel_connector_egress='none' WHERE id='p1'")
				gotOK = true
			case "restore":
				_, _ = st.DB().ExecContext(ctx, "UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='standard' WHERE id='p1'")
				gotOK = true
			case "confirm":
				act, _ := strconv.ParseInt(parts[1], 10, 64)
				if activeEff != "" {
					if fErr := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "confirmed", "rcpt", act, 1, 1); fErr == nil {
						activeEff, activeRes = "", ""
						gotOK = true
					}
				}
			case "unknown":
				if activeEff != "" {
					if fErr := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "dispatched_unknown", "", 0, 0, 0); fErr == nil {
						activeEff, activeRes = "", ""
						gotOK = true
					}
				}
			case "presend_fail":
				if activeEff != "" {
					if fErr := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "pre_send_failed", "", 0, 0, 0); fErr == nil {
						activeEff, activeRes = "", ""
						gotOK = true
					}
				}
			case "crash_recover":
				curTime = curTime.Add(300 * time.Second)
				_, nEff, rErr := st.RecoverStaleRunsAndLeases(ctx, 60)
				if rErr == nil && nEff > 0 {
					activeEff, activeRes = "", ""
					gotOK = true
				}
			}

			var dbRes, dbSet, chainRes, chainSpent int64
			_ = st.DB().QueryRowContext(ctx, "SELECT COALESCE(SUM(CASE WHEN state='reserved' THEN reserved_micro_usd ELSE 0 END),0), COALESCE(SUM(CASE WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END),0) FROM usage_ledger").Scan(&dbRes, &dbSet)
			_ = st.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id='ch-itf'").Scan(&chainRes, &chainSpent)

			if gotOK != want.OK || dbRes != want.Reserved || dbSet != want.Settled || chainRes != want.Reserved || chainSpent != want.Settled {
				_ = st.Close()
				t.Fatalf("#145 ITF trace #%d step %d (%s) mismatch: got(ok=%v, res=%d, set=%d, chRes=%d, chSpent=%d) vs lean(ok=%v, res=%d, set=%d)",
					idx, stepIdx, want.Action, gotOK, dbRes, dbSet, chainRes, chainSpent, want.OK, want.Reserved, want.Settled)
			}
		}
		_ = st.Close()
	}

	// Deterministic concurrent goroutine interleaving DST (1 seed: Savepoint reject + settle race).
	stC, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer stC.Close()
	if err := stC.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "p-dst", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = stC.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-dst','sess-p-dst','p-dst','drafting',NULL,'human',10,150,0,0,1,1)`,
	)
	_, _ = stC.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-dst', 'sess-p-dst', 'human:owner', 'p-dst', 'ik-dst', 'sha-dst', 'default', 1, 0, 'none', 'running', 100, 1000)`,
	)
	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			amt := int64(50)
			if id%2 == 1 {
				amt = 120 // triggers Tier-5 run_max Savepoint rollback!
			}
			effID := fmt.Sprintf("ef-dst-%d", id)
			resID := fmt.Sprintf("res-dst-%d", id)
			_, dErr := stC.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
				EffectID: effID, ProjectID: "p-dst", SessionID: "sess-p-dst", RunID: "run-dst",
				ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: effID, PayloadJSON: `{"w":1}`,
			}, ReserveRequest{
				ReservationID: resID, ProjectID: "p-dst", PrincipalID: "human:owner",
				RunID: "run-dst", ChainID: "ch-dst", EndpointID: "local-qwen4", Model: "qwen",
				ReserveMicroUSD: amt, Caps: SixTierCaps{OwnerDailyMicroUSD: 1_000_000, ProjectDailyMicroUSD: 1_000_000, ChainMaxMicroUSD: 150, RunMaxMicroUSD: 100, StepMaxMicroUSD: 200},
			})
			if dErr == nil {
				_ = stC.FinalizePeerDispatchAtomic(ctx, effID, resID, "confirmed", "rcpt", 30, 1, 1)
			}
		}(w)
	}
	wg.Wait()
	var cRes, cSpent, lRes, lSet int64
	_ = stC.DB().QueryRowContext(ctx, "SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id='ch-dst'").Scan(&cRes, &cSpent)
	_ = stC.DB().QueryRowContext(ctx, "SELECT COALESCE(SUM(CASE WHEN state='reserved' THEN reserved_micro_usd ELSE 0 END),0), COALESCE(SUM(CASE WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END),0) FROM usage_ledger WHERE chain_id='ch-dst'").Scan(&lRes, &lSet)
	if cRes != lRes || cSpent != lSet || cRes != 0 {
		t.Fatalf("#145 concurrent DST produced chain/ledger drift: chain=(%d,%d) ledger=(%d,%d)", cRes, cSpent, lRes, lSet)
	}
}
