package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// RecoverStaleRunsAndLeases marks timed-out running runs and expired prepared effects as reconcile_required (#30).
func (s *Store) RecoverStaleRunsAndLeases(ctx context.Context, staleAfterSec int64) (int64, int64, error) {
	if staleAfterSec <= 0 {
		staleAfterSec = policy.MaxChallengeTTLSec
	}
	now := s.nowUnix()
	cutoff := now - staleAfterSec
	var staleRuns, staleEff int64
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res1, err := tx.ExecContext(ctx,
			`UPDATE runs SET status = 'reconcile_required', stop_reason = 'stale_heartbeat_timeout', finished_at = ?
			  WHERE status = 'running' AND COALESCE(last_heartbeat_at, started_at) < ?`,
			now, cutoff,
		)
		if err != nil {
			return err
		}
		staleRuns, _ = res1.RowsAffected()
		res2, err := tx.ExecContext(ctx,
			`UPDATE external_effects SET status = 'reconcile_required', updated_at = ?
			  WHERE status = 'prepared' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?`,
			now, now,
		)
		if err != nil {
			return err
		}
		staleEff, _ = res2.RowsAffected()
		return nil
	})
	return staleRuns, staleEff, err
}

// CountStaleRuns returns the count of runs requiring reconciliation or past heartbeat timeout (#30).
func (s *Store) CountStaleRuns(ctx context.Context, staleAfterSec int64) int {
	if staleAfterSec <= 0 {
		staleAfterSec = policy.MaxChallengeTTLSec
	}
	cutoff := s.nowUnix() - staleAfterSec
	var n int
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM runs WHERE status = 'reconcile_required' OR (status = 'running' AND COALESCE(last_heartbeat_at, started_at) < ?)`,
		cutoff,
	).Scan(&n)
	return n
}

type UsageReport struct {
	DayUTC          string `json:"accounting_day_utc"`
	SettledMicroUSD int64  `json:"settled_micro_usd"`
	ReservedMicro   int64  `json:"reserved_micro_usd"`
	InputTokens     int64  `json:"input_tokens"`
	OutputTokens    int64  `json:"output_tokens"`
}

func (s *Store) GetUsageReport(ctx context.Context, projectID string) (UsageReport, error) {
	now := time.Now().UTC()
	if s.NowFunc != nil {
		now = s.NowFunc().UTC()
	}
	day := now.Format("2006-01-02")
	rep := UsageReport{DayUTC: day}
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(CASE WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN state = 'reserved' THEN reserved_micro_usd ELSE 0 END), 0),
		        COALESCE(SUM(input_units), 0),
		        COALESCE(SUM(output_units), 0)
		   FROM usage_ledger
		  WHERE accounting_day_utc = ? AND (? = '' OR project_id = ?)`,
		day, projectID, projectID,
	).Scan(&rep.SettledMicroUSD, &rep.ReservedMicro, &rep.InputTokens, &rep.OutputTokens)
	return rep, err
}
