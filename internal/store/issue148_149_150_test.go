package store

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// TestIssue148_ManualReservationWithSettledHistoryPreserved verifies #148:
// 1. A manual reservation (30) coexisting with a normally settled reservation (50 -> 20)
//    gives chain=(30, 20) and ledger=(active=0, settled=20, finalizedRes=50). Startup
//    reconciliation MUST preserve (30, 20) and report AutoCorrected=false.
// 2. Manual balance with 0 finalized rows is preserved untouched.
// 3. Traceable legacy v1.12.1 leak (beforeSpent=0, deltaRes==finalizedRes) is auto-corrected.
// 4. Traceable legacy leak coexisting with an active reservation preserves the active part
//    while releasing the leaked reservation.
// 5. All four cases remain identical across 2 reopens.
func TestIssue148_ManualReservationWithSettledHistoryPreserved(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "issue148.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "proj-148", ProjectName: "Proj148", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-148', 'sess-proj-148', 'human:owner', 'proj-148', 'ik-run-148', 'sha-148', 'default', 1, 0, 'none', 'running', 10000, 1000)`,
	); err != nil {
		t.Fatalf("seed run: %v", err)
	}

	// Policy predicate direct check for the #148 exact counterexample.
	if policy.CanAutoReconcileChainBalance(1, 30, 20, 0, 20, 50) {
		t.Fatalf("#148 policy.CanAutoReconcileChainBalance(1, 30, 20, 0, 20, 50) must be false")
	}

	// Case 1: Manual reservation 30 + normally settled 50 -> 20 => chain=(30, 20).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-manual-settled', 'sess-proj-148', 'proj-148', 'drafting', NULL, 'human', 5, 100, 30, 20, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-manual-settled: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-ms-1', 'run-148', 'ch-manual-settled', 'run-148', 'proj-148', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 50, 20, 'settled', 1000)`,
	); err != nil {
		t.Fatalf("seed res-ms-1: %v", err)
	}

	// Case 2: Zero finalized rows + manual balance (40, 0).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-manual-zero', 'sess-proj-148', 'proj-148', 'drafting', NULL, 'human', 5, 100, 40, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-manual-zero: %v", err)
	}

	// Case 3: Traceable legacy leak (50, 0) with settled 50 -> 20.
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-legacy-leak', 'sess-proj-148', 'proj-148', 'drafting', NULL, 'human', 5, 100, 50, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-legacy-leak: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-ll-1', 'run-148', 'ch-legacy-leak', 'run-148', 'proj-148', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 50, 20, 'settled', 1000)`,
	); err != nil {
		t.Fatalf("seed res-ll-1: %v", err)
	}

	// Case 4: Traceable legacy leak (50) + coexisting active reservation (25) => (75, 0) -> (25, 20).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-leak-active', 'sess-proj-148', 'proj-148', 'drafting', NULL, 'human', 5, 100, 75, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-leak-active: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-la-1', 'run-148', 'ch-leak-active', 'run-148', 'proj-148', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 50, 20, 'settled', 1000),
		        ('res-la-2', 'run-148', 'ch-leak-active', 'run-148', 'proj-148', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 25, 0, 'reserved', 1000)`,
	); err != nil {
		t.Fatalf("seed res-la-1/2: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close initial: %v", err)
	}

	// Reopen twice and verify all 4 chains + diagnostic diffs.
	for reopen := 1; reopen <= 2; reopen++ {
		st2, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open #%d: %v", reopen, err)
		}
		checkBal := func(chainID string, wantRes, wantSpent int64) {
			t.Helper()
			var r, sp int64
			if err := st2.DB().QueryRowContext(ctx,
				"SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = ?", chainID,
			).Scan(&r, &sp); err != nil {
				t.Fatalf("query %s: %v", chainID, err)
			}
			if r != wantRes || sp != wantSpent {
				t.Fatalf("#148 reopen #%d %s: got (reserved=%d, spent=%d), want (%d, %d)", reopen, chainID, r, sp, wantRes, wantSpent)
			}
		}
		checkBal("ch-manual-settled", 30, 20)
		checkBal("ch-manual-zero", 40, 0)
		checkBal("ch-legacy-leak", 0, 20)
		checkBal("ch-leak-active", 25, 20)

		diffs, err := st2.ReconcileChainBalances(ctx)
		if err != nil {
			_ = st2.Close()
			t.Fatalf("ReconcileChainBalances #%d: %v", reopen, err)
		}
		foundManualSettled := false
		for _, d := range diffs {
			if d.ChainID == "ch-manual-settled" {
				foundManualSettled = true
				if d.AutoCorrected {
					_ = st2.Close()
					t.Fatalf("#148 reopen #%d ch-manual-settled must report AutoCorrected=false", reopen)
				}
			}
		}
		if !foundManualSettled {
			_ = st2.Close()
			t.Fatalf("#148 reopen #%d ch-manual-settled missing from ReconcileChainBalances diagnostics", reopen)
		}
		if err := st2.Close(); err != nil {
			t.Fatalf("Close #%d: %v", reopen, err)
		}
	}
}

// TestIssue149_LifetimeRefundedOverflowDoesNotBreakOpen verifies #149:
// 1. Healthy chain with refunded principal == MaxInt64 opens cleanly.
// 2. Healthy chain with 2 refunded rows of 2^62 each (sum == 2^63 > MaxInt64) opens cleanly
//    without SQLite `integer overflow`.
// 3. Divergent chain with overflowing refunded history does not break Open(), preserves balance.
// 4. Other chains in the same DB reconcile normally.
func TestIssue149_LifetimeRefundedOverflowDoesNotBreakOpen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "issue149.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "proj-149", ProjectName: "Proj149", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
		ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, max_budget_micro_usd, started_at)
		 VALUES ('run-149', 'sess-proj-149', 'human:owner', 'proj-149', 'ik-run-149', 'sha-149', 'default', 1, 0, 'none', 'running', 10000, 1000)`,
	); err != nil {
		t.Fatalf("seed run: %v", err)
	}

	halfCap := int64(1) << 62 // 2^62; two rows sum to 2^63 > MaxInt64

	// Chain 1: exact MaxInt64 refunded principal, healthy balance (0, 0).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-maxint', 'sess-proj-149', 'proj-149', 'drafting', NULL, 'human', 5, ?, 0, 0, 1000, 1000)`,
		int64(math.MaxInt64),
	); err != nil {
		t.Fatalf("seed ch-maxint: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-max-1', 'run-149', 'ch-maxint', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', ?, 0, 'refunded', 1000)`,
		int64(math.MaxInt64),
	); err != nil {
		t.Fatalf("seed res-max-1: %v", err)
	}

	// Chain 2: 2 refunded rows of 2^62 each (lifetime sum = 2^63 > MaxInt64), healthy balance (0, 0).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-overflow', 'sess-proj-149', 'proj-149', 'drafting', NULL, 'human', 5, ?, 0, 0, 1000, 1000)`,
		halfCap,
	); err != nil {
		t.Fatalf("seed ch-overflow: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-ov-1', 'run-149', 'ch-overflow', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', ?, 0, 'refunded', 1000),
		        ('res-ov-2', 'run-149', 'ch-overflow', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', ?, 0, 'refunded', 1001)`,
		halfCap, halfCap,
	); err != nil {
		t.Fatalf("seed res-ov-1/2: %v", err)
	}

	// Chain 3: divergent chain with overflowing refunded history (must preserve (100, 0), not crash).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-div-overflow', 'sess-proj-149', 'proj-149', 'drafting', NULL, 'human', 5, ?, 100, 0, 1000, 1000)`,
		halfCap,
	); err != nil {
		t.Fatalf("seed ch-div-overflow: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-dov-1', 'run-149', 'ch-div-overflow', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', ?, 0, 'refunded', 1000),
		        ('res-dov-2', 'run-149', 'ch-div-overflow', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', ?, 0, 'refunded', 1001)`,
		halfCap, halfCap,
	); err != nil {
		t.Fatalf("seed res-dov-1/2: %v", err)
	}

	// Chain 4: normal traceable legacy leak on another chain must still reconcile!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
		 VALUES ('ch-other-leak', 'sess-proj-149', 'proj-149', 'drafting', NULL, 'human', 5, 50, 50, 0, 1000, 1000)`,
	); err != nil {
		t.Fatalf("seed ch-other-leak: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at)
		 VALUES ('res-ol-1', 'run-149', 'ch-other-leak', 'run-149', 'proj-149', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 50, 20, 'settled', 1000)`,
	); err != nil {
		t.Fatalf("seed res-ol-1: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close initial: %v", err)
	}

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("#149 Open failed on DB with >MaxInt64 lifetime refunded principal: %v", err)
	}
	defer st2.Close()

	for _, tc := range []struct {
		id        string
		wantRes   int64
		wantSpent int64
	}{
		{"ch-maxint", 0, 0},
		{"ch-overflow", 0, 0},
		{"ch-div-overflow", 100, 0},
		{"ch-other-leak", 0, 20},
	} {
		var r, sp int64
		if err := st2.DB().QueryRowContext(ctx,
			"SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id = ?", tc.id,
		).Scan(&r, &sp); err != nil {
			t.Fatalf("query %s: %v", tc.id, err)
		}
		if r != tc.wantRes || sp != tc.wantSpent {
			t.Fatalf("#149 %s: got (%d, %d), want (%d, %d)", tc.id, r, sp, tc.wantRes, tc.wantSpent)
		}
	}
}

// TestIssue150_Gate2GUsesCompiledGoASTAcrossDirs verifies #150:
// 1. Passing Go files from two distinct directories runs compiled `go_ast_metrics`
//    and reports `go_parser="go_ast"`, `go_files_parsed=2`, and metrics from BOTH directories.
// 2. Passing a syntactically broken Go file fails loudly (non-zero exit), never treated as 0 items.
// 3. Explicit `--no-go-ast` selects `python_fallback`.
func TestIssue150_Gate2GUsesCompiledGoASTAcrossDirs(t *testing.T) {
	script := filepath.Join("..", "..", "ci", "measure_lean_coverage.py")
	tmpRepo := t.TempDir()
	dirA := filepath.Join(tmpRepo, "pkga")
	dirB := filepath.Join(tmpRepo, "pkgb")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "a.go"), []byte("package pkga\n\nconst Alpha = 1\n\nfunc Foo(x int) int {\n\tif x > 0 {\n\t\treturn x\n\t}\n\treturn 0\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "b.go"), []byte("package pkgb\n\nconst Beta = 2\n\nfunc Bar(y int) int {\n\tif y < 0 {\n\t\treturn -y\n\t}\n\treturn y\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("python3", script, tmpRepo, "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#150 measure_lean_coverage.py failed on valid 2-dir Go repo: %v\n%s", err, string(out))
	}
	var rep struct {
		GoParser      string `json:"go_parser"`
		GoFilesParsed int    `json:"go_files_parsed"`
		Overall       struct {
			Constants struct {
				Total int `json:"total"`
			} `json:"constants"`
			Functions struct {
				Total int `json:"total"`
			} `json:"functions"`
		} `json:"overall"`
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, string(out))
	}
	if rep.GoParser != "go_ast" || rep.GoFilesParsed != 2 {
		t.Fatalf("#150 expected go_parser=go_ast and go_files_parsed=2, got parser=%q files=%d", rep.GoParser, rep.GoFilesParsed)
	}
	if rep.Overall.Constants.Total != 2 || rep.Overall.Functions.Total != 2 {
		t.Fatalf("#150 expected 2 constants & 2 functions across 2 dirs, got consts=%d funcs=%d", rep.Overall.Constants.Total, rep.Overall.Functions.Total)
	}

	// Explicit --no-go-ast selects python_fallback.
	outPy, err := exec.Command("python3", script, tmpRepo, "--no-go-ast", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#150 --no-go-ast failed: %v\n%s", err, string(outPy))
	}
	var repPy struct {
		GoParser string `json:"go_parser"`
	}
	if err := json.Unmarshal(outPy, &repPy); err != nil {
		t.Fatalf("unmarshal python report: %v", err)
	}
	if repPy.GoParser != "python_fallback" {
		t.Fatalf("#150 expected --no-go-ast to report go_parser=python_fallback, got %q", repPy.GoParser)
	}

	// Broken Go syntax MUST fail loudly (non-zero exit), never treated as 0 items.
	if err := os.WriteFile(filepath.Join(dirB, "broken.go"), []byte("package pkgb\nfunc Broken( {\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if outBad, errBad := exec.Command("python3", script, tmpRepo, "--json").CombinedOutput(); errBad == nil {
		t.Fatalf("#150 expected broken Go file to fail loudly, but exited 0:\n%s", string(outBad))
	}
}
