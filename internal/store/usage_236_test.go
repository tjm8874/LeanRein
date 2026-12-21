package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boundaryStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err = s.BootstrapProject(context.Background(), BootstrapParams{ProjectID: "default"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func mustExecBoundary(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

const usageInsert = "INSERT INTO usage_ledger(reservation_id,run_id_audit,accounting_day_utc,pricing_version,endpoint_id,model,created_at,state,reserved_micro_usd,settled_micro_usd) VALUES (?,'a','2026-12-21','v','e','m',0,?,?,?)"

func TestUsage236(t *testing.T) {
	ctx := context.Background()
	s := boundaryStore(t, ":memory:")
	req := ReserveRequest{ReservationID: "r", ProjectID: "default", ReserveMicroUSD: 2, ServerOwnerCap: 2}
	if err := s.Reserve6Tier(ctx, req); err != nil {
		t.Fatal(err)
	}
	mustExecBoundary(t, s.DB(), "UPDATE usage_ledger SET state='settled_uncancelable_unknown',settled_micro_usd=2")
	if _, err := s.DB().Exec("UPDATE usage_ledger SET settled_micro_usd=1"); err == nil {
		t.Fatal("reduced unknown settlement")
	}
	var paid int
	if err := s.DB().QueryRow("SELECT settled_micro_usd FROM usage_ledger").Scan(&paid); err != nil || paid != 2 {
		t.Fatal(paid, err)
	}
	req.ReservationID, req.ReserveMicroUSD = "next", 1
	if err := s.Reserve6Tier(ctx, req); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatal(err)
	}
	mustExecBoundary(t, s.DB(), usageInsert, "partial", "settled", 2, 1)
	for _, amount := range []any{-1, 0.5, "non-numeric"} {
		if _, err := s.DB().Exec(usageInsert, "invalid", "settled", 2, amount); err == nil || !strings.Contains(err.Error(), "joint invariant") {
			t.Fatalf("invalid amount %v: %v", amount, err)
		}
	}
	checkGuardMigration(t, "usage_before_236.sql", "usage_ledger_joint_invariant_guard", "usage_ledger")
	path := filepath.Join(t.TempDir(), "old.db")
	old := boundaryStore(t, path)
	ddl, err := os.ReadFile("../../tests/usage_before_236.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExecBoundary(t, old.DB(), string(ddl))
	mustExecBoundary(t, old.DB(), usageInsert, "dirty", "settled_uncancelable_unknown", 2, 1)
	if err = old.Close(); err != nil {
		t.Fatal(err)
	}
	if migrated, err := Open(path); err == nil {
		migrated.Close()
		t.Fatal("silently migrated")
	} else if !strings.Contains(err.Error(), "invalid usage_ledger") {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var guards int
	if err = db.QueryRow("SELECT settled_micro_usd,(SELECT count(*) FROM sqlite_master WHERE name LIKE 'usage_ledger_joint_invariant_guard%' AND sql NOT LIKE '%typeof%') FROM usage_ledger WHERE reservation_id='dirty'").Scan(&paid, &guards); err != nil || paid != 1 || guards != 2 {
		t.Fatal(paid, guards, err)
	}
}
