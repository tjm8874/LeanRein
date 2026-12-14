package store

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// SQLite raises a read error only when the cursor steps onto row limit+1.
// The first query only needs the settled row. No scan error can be treated
// as end-of-history, even if the prefix would authorize a correction.
func TestIssue189ProbeError(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "p", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatal(err)
	}
	const limit = policy.MaxScanRows
	if _, err := st.DB().Exec(`INSERT INTO collab_chains(chain_id,session_id,project_id,stage,
		lead_model_family,chain_budget_micro_usd,reserved_micro_usd,created_at,updated_at)
		VALUES ('probe','sess-p','p','drafting','human',?1,?1,1,1)`, limit); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(fmt.Sprintf(`CREATE TEMP VIEW usage_ledger AS
		WITH RECURSIVE history(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM history WHERE i<=%[1]d)
		SELECT 'probe' AS chain_id, CASE WHEN i=1 THEN 'settled' ELSE 'refunded' END AS state,
		       i=1 AS settled_micro_usd, CASE WHEN i>%[1]d THEN abs(-9223372036854775808)
		       ELSE 1 END AS reserved_micro_usd FROM history`, limit)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReconcileChainBalances(ctx); err == nil || !strings.Contains(err.Error(), "integer overflow") {
		t.Fatalf("expected SQLite error on extra row, got %v", err)
	}
	var held, spent int64
	if err := st.DB().QueryRow("SELECT reserved_micro_usd, spent_micro_usd FROM collab_chains WHERE chain_id='probe'").Scan(&held, &spent); err != nil || held != limit || spent != 0 {
		t.Fatalf("probe error must preserve balance: held=%d spent=%d err=%v", held, spent, err)
	}
}

// The first MaxScanRows finalized principals add up to the stored excess in
// every possible row order. Only looking past the bound distinguishes "more".
func TestIssue189CompleteFinalizedHistory(t *testing.T) {
	const limit = policy.MaxScanRows
	path := filepath.Join(t.TempDir(), "chain.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapProject(context.Background(), BootstrapParams{
		ProjectID: "p", ProjectName: "test", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyMicroUSD: 1_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	scenarios := []struct {
		id                        string
		rows                      int
		principal, active, excess int64
		reason                    string
	}{
		{"more", limit + 1, 1, 0, limit, "truncated_unverifiable_history"},
		{"exact", limit, 1, 7, limit, "auto_reconciled_legacy_leak"},
		{"below", limit - 1, 1, 0, limit - 1, "auto_reconciled_legacy_leak"},
		{"max", 1, math.MaxInt64, 0, math.MaxInt64, "auto_reconciled_legacy_leak"},
		{"overflow", 2, 1 << 62, 0, 1 << 62, "overflow_unverifiable_history"},
	}
	for _, c := range scenarios {
		_, err := st.DB().Exec(`INSERT INTO collab_chains(chain_id,session_id,project_id,stage,
            lead_model_family,chain_budget_micro_usd,reserved_micro_usd,created_at,updated_at)
            VALUES (?,'sess-p','p','drafting','human',?,?,1,1)`, c.id, int64(math.MaxInt64), c.active+c.excess)
		if err != nil {
			t.Fatal(err)
		}
		_, err = st.DB().Exec(`WITH RECURSIVE history(i) AS (
            SELECT 1 UNION ALL SELECT i+1 FROM history WHERE i<?1)
            INSERT INTO usage_ledger(reservation_id,chain_id,run_id_audit,project_id,accounting_day_utc,
            pricing_version,endpoint_id,model,reserved_micro_usd,settled_micro_usd,state,created_at)
            SELECT ?2||i,?2,'archived','p','2026-12-14','1','local','test',?3,
                   i=1,CASE WHEN i=1 THEN 'settled' ELSE 'refunded' END,i FROM history`, c.rows, c.id, c.principal)
		if err != nil {
			t.Fatal(err)
		}
		if c.active > 0 {
			_, err = st.DB().Exec(`INSERT INTO usage_ledger(reservation_id,chain_id,run_id_audit,accounting_day_utc,
                pricing_version,endpoint_id,model,reserved_micro_usd,state,created_at)
                VALUES ('active',?,'live','2026-12-14','1','local','test',?,'reserved',1)`, c.id, c.active)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		diffs := make(map[string]ChainBalanceDiff)
		for _, d := range st.StartupReconcileDiffs() {
			diffs[d.ChainID] = d
		}
		for _, c := range scenarios {
			var held, spent int64
			if err := st.DB().QueryRow("SELECT reserved_micro_usd,spent_micro_usd FROM collab_chains WHERE chain_id=?", c.id).Scan(&held, &spent); err != nil {
				t.Fatal(err)
			}
			safe := c.reason == "auto_reconciled_legacy_leak"
			wantHeld, wantSpent := c.excess+c.active, int64(0)
			if safe {
				wantHeld, wantSpent = c.active, 1
			}
			if held != wantHeld || spent != wantSpent {
				t.Fatalf("ISSUE_189_PARTIAL_SUM: %s open %d got (%d,%d) want (%d,%d)", c.id, attempt, held, spent, wantHeld, wantSpent)
			}
			d, found := diffs[c.id]
			if safe && attempt == 2 {
				if found {
					t.Fatalf("corrected twice: %+v", d)
				}
			} else if !found || d.Reason != c.reason || d.AutoCorrected != safe || d.HistoryOverflow != (c.id == "overflow") {
				t.Fatalf("%s open %d: unexpected diagnostic %+v", c.id, attempt, d)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
