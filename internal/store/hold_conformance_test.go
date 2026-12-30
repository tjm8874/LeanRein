package store

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestHolds258(t *testing.T) {
	for _, line := range boundaryRows(t, "usage-vectors", 48) {
		v := strings.Split(line, "|")
		cap, err1 := strconv.ParseInt(v[1], 10, 64)
		paid, err2 := strconv.ParseInt(v[2], 10, 64)
		if err1 != nil || err2 != nil || policy.CanSettleUsage(cap, paid, v[0]) != (v[3] == "true") {
			t.Fatal(line)
		}
	}
	if policy.CanSettleUsage(1, -1, "settled") || policy.CanSettleUsage(2, 1, "other") {
		t.Fatal("invalid settlement")
	}
	for _, line := range boundaryRows(t, "hold-leases", 3) {
		v := strings.Split(line, "|")
		now, err := strconv.ParseInt(v[0], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		s := boundaryStore(t, ":memory:")
		s.NowFunc = func() time.Time { return time.Unix(now, 0) }
		ctx := t.Context()
		req := ReserveRequest{ReservationID: "held", ProjectID: "default", ReserveMicroUSD: 7, ServerOwnerCap: 14}
		if err = s.Reserve6Tier(ctx, req); err != nil {
			t.Fatal(err)
		}
		if s.Reserve6Tier(ctx, req) == nil {
			t.Fatal("duplicate hold")
		}
		mustExecBoundary(t, s.DB(), `INSERT INTO external_effects(effect_id,project_id,run_id_audit,session_id_audit,
        target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,external_receipt_id,status,updated_at,lease_expires_at)
        VALUES ('e','default','r','sess-default','scm_merge','main','ik','sha','res:held','prepared',1,100)`)
		mustExecBoundary(t, s.DB(), "UPDATE external_effects SET status='dispatched_unknown'")
		for attempt := 0; attempt < 2; attempt++ {
			_, count, err := s.RecoverStaleRunsAndLeases(ctx, 60)
			if err != nil || (count == 1) != (v[1] != "reserved" && attempt == 0) || count > 1 {
				t.Fatal("lease boundary", line, count, err)
			}
			got := migrationRows247(t, s.DB(), "SELECT state||'|'||settled_micro_usd FROM usage_ledger")
			if len(got) != 1 || got[0] != strings.Join(v[1:], "|") {
				t.Fatal(line, got)
			}
		}
	}
	s := boundaryStore(t, ":memory:")
	mustExecBoundary(t, s.DB(), usageInsert, "paid", "settled", 5, 2)
	if _, err := s.DB().Exec("UPDATE usage_ledger SET settled_micro_usd=1"); err == nil {
		t.Fatal("revised terminal payment")
	}
}

// #253: a zero-cost final row must not become outstanding. Two rows with
// equal amounts are distinct reservations even with duplicate references.
func TestUsageBag254(t *testing.T) {
	s := boundaryStore(t, ":memory:")
	db := s.DB()
	s.NowFunc = func() time.Time { return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) }
	seed247(t, db)
	report := func(want int64) {
		t.Helper()
		got, err := s.GetUsageReport(t.Context(), "")
		if err != nil || got.ReservedMicro != want || got.SettledMicroUSD != 12 {
			t.Fatal(got, err)
		}
	}
	report(5)
	mustExecBoundary(t, db, "SAVEPOINT zero")
	mustExecBoundary(t, db, usageInsert, "free", "settled", 5, 0)
	report(5)
	for _, predicate := range []string{"settled_micro_usd=0", "state='reserved' OR (state='settled' AND settled_micro_usd=0)"} {
		var wrong int
		if err := db.QueryRow("SELECT sum(reserved_micro_usd) FROM usage_ledger WHERE " + predicate).Scan(&wrong); err != nil || wrong != 10 {
			t.Fatal(predicate, wrong, err)
		}
	}
	var equivalent int
	if err := db.QueryRow("SELECT sum(settled_micro_usd) FROM usage_ledger").Scan(&equivalent); err != nil || equivalent != 12 {
		t.Fatal(equivalent, err)
	}
	mustExecBoundary(t, db, "ROLLBACK TO zero; RELEASE zero")
	report(5)
	mustExecBoundary(t, db, usageInsert, "second", "reserved", 5, 0)
	mustExecBoundary(t, db, "CREATE TEMP TABLE refs(id TEXT)")
	var over, under int
	for _, line := range boundaryRows(t, "bag-vectors", 16) {
		var a, b, once, joined int
		if _, err := fmt.Sscanf(line, "%d|%d|%d|%d", &a, &b, &once, &joined); err != nil {
			t.Fatal(err)
		}
		mustExecBoundary(t, db, "DELETE FROM refs")
		for id, n := range map[string]int{"pending": a, "second": b} {
			for range n {
				mustExecBoundary(t, db, "INSERT INTO refs VALUES (?)", id)
			}
		}
		var exists, total, distinct int
		if err := db.QueryRow(`SELECT
            (SELECT coalesce(sum(reserved_micro_usd),0) FROM usage_ledger WHERE EXISTS(SELECT 1 FROM refs WHERE id=reservation_id)),
            coalesce(sum(reserved_micro_usd),0),coalesce(sum(DISTINCT reserved_micro_usd),0)
            FROM usage_ledger JOIN refs ON id=reservation_id`).Scan(&exists, &total, &distinct); err != nil || exists != once || total != joined {
			t.Fatal(line, exists, total, err)
		}
		if total != once {
			over++
		}
		if distinct != once {
			under++
		}
	}
	if over != 12 || under != 9 {
		t.Fatal(over, under)
	}
}
