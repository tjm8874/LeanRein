package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	sqlite "modernc.org/sqlite"
)

const splitRead = false
const historyEffect = "INSERT INTO external_effects(effect_id,project_id,run_id,run_id_audit,session_id_audit,target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,approval_id,status,updated_at) VALUES (?,'default',?,?,'sess-default','scm_issue','ref',?,'hash',?,?,1)"
const historyApproval = "INSERT INTO approvals(approval_id,project_id,run_id,run_id_audit,requested_by_principal,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status) VALUES (?,'default',?,?,'human:owner','t','write_external','ref','hash','cmd','sha',100,9999999998,9999999999,?)"

// Use the unit counter for repeated increments. A terminal charge is immutable (#258).
var versionQuery = []string{
	"SELECT input_units FROM usage_ledger WHERE reservation_id='r'",
	"SELECT coalesce(lease_expires_at,0) FROM external_effects WHERE effect_id='lease'",
	"SELECT count(*) FROM approvals WHERE consumed_by_effect_id IS NOT NULL",
}

// One pinned connection per client. The first attempt must observe the blocker.
// The overlay moves only the ledger read outside the critical section.
func historyClient(ctx context.Context, c *sql.Conn, id int, clock *atomic.Int64, ready chan<- error, start <-chan struct{}, history [][]int64) error {
	k := id % 4
	if k == 3 {
		k = 0
	}
	begin := clock.Add(1)
	var old, next int64
	read := func(v *int64) error { return c.QueryRowContext(ctx, versionQuery[k]).Scan(v) }
	split := splitRead && k == 0
	if split {
		if err := read(&old); err != nil {
			ready <- err
			return err
		}
	}
	var retries int64
	for {
		_, err := c.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err == nil {
			if retries == 0 {
				err = fmt.Errorf("missing contention")
				ready <- err
				return err
			}
			break
		}
		if e, ok := err.(*sqlite.Error); !ok || e.Code()&255 != 5 {
			if retries == 0 {
				ready <- err
			}
			return err
		}
		retries++
		if retries == 1 {
			ready <- nil
			<-start
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(time.Millisecond)
	}
	defer c.ExecContext(ctx, "ROLLBACK")
	if !split {
		if err := read(&old); err != nil {
			return err
		}
	}
	var err error
	switch k {
	case 0:
		_, err = c.ExecContext(ctx, "UPDATE usage_ledger SET input_units=? WHERE reservation_id='r'", old+1)
	case 1:
		_, err = c.ExecContext(ctx, "UPDATE external_effects SET lease_expires_at=? WHERE effect_id='lease'", old+1)
	case 2:
		token := fmt.Sprint(id)
		_, err = c.ExecContext(ctx, historyEffect, token, nil, "manual", token, token, "prepared")
	}
	if err != nil {
		return err
	}
	if err = read(&next); err != nil {
		return err
	}
	if next != old+1 {
		return fmt.Errorf("write did not take effect: %d -> %d", old, next)
	}
	if _, err = c.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	history[id] = []int64{begin, clock.Add(1), retries, int64(k), next, int64(k), old}
	return nil
}

func TestIsolation235(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "history.db")
	s := boundaryStore(t, path)
	db := s.DB()
	mustExecBoundary(t, db, "PRAGMA journal_mode=WAL")
	if err := s.Reserve6Tier(ctx, ReserveRequest{ReservationID: "r", ProjectID: "default", ReserveMicroUSD: 4, ServerOwnerCap: 4}); err != nil {
		t.Fatal(err)
	}
	mustExecBoundary(t, db, historyEffect, "lease", nil, "manual", "lease", nil, "prepared")
	const clients = 8
	var conns [clients]*sql.Conn
	for i := range conns {
		if i%4 == 2 {
			mustExecBoundary(t, db, historyApproval, fmt.Sprint(i), nil, "manual", "pending")
		}
		pool, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		pool.SetMaxOpenConns(1)
		c, err := pool.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err = c.ExecContext(ctx, "PRAGMA busy_timeout=0;PRAGMA foreign_keys=ON"); err != nil {
			t.Fatal(err)
		}
		var mode string
		if err = c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
			t.Fatal(mode, err)
		}
		conns[i] = c
	}
	mustExecBoundary(t, db, "UPDATE approvals SET status='approved',decided_by_principal='human:owner',decided_at=1,auth_assurance='session_token'")
	blocker, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if _, err = blocker.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	ready, done, start := make(chan error, clients), make(chan error, clients), make(chan struct{})
	history := make([][]int64, clients)
	var clock atomic.Int64
	for i, c := range conns {
		go func() { done <- historyClient(ctx, c, i, &clock, ready, start, history) }()
	}
	var failure error
	for range conns {
		if err := <-ready; err != nil {
			failure = err
		}
	}
	_, err = blocker.ExecContext(ctx, "COMMIT")
	blocker.Close()
	close(start)
	for range conns {
		if e := <-done; e != nil {
			failure = e
		}
	}
	if failure != nil || err != nil {
		t.Fatal(failure, err)
	}
	expected := []int{4, 2, 2}
	if splitRead {
		expected[0] = 1
	}
	for k, q := range versionQuery {
		var n int
		if err = db.QueryRow(q).Scan(&n); err != nil || n != expected[k] {
			t.Fatalf("key %d: %d want %d: %v", k, n, expected[k], err)
		}
	}
	if dest := os.Getenv("LEANREIN_HISTORY"); dest != "" {
		payload, err := json.Marshal(history)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(dest, append(payload, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
