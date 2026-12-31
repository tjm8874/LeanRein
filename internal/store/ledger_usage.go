package store

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// RecoverStaleRunsAndLeases marks timed-out running runs and expired prepared effects as
// reconcile_required (#30), and atomically reconciles expired dispatched_unknown peer effects
// with their linked unsettled usage_ledger reservations (#129).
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

		// (#129) Reconcile expired dispatched_unknown effects linked to unsettled ('reserved') usage_ledger rows.
		// Legacy duplicate receipts form one hold. Charge it once and flag all ambiguous sends.
		rows, err := tx.QueryContext(ctx,
			`SELECT DISTINCT u.reservation_id
			   FROM external_effects e
			   JOIN usage_ledger u ON u.reservation_id = SUBSTR(e.external_receipt_id, 5)
			  WHERE e.status = 'dispatched_unknown'
			    AND e.lease_expires_at IS NOT NULL
			    AND e.lease_expires_at < ?
			    AND u.reservation_id <> '' AND e.external_receipt_id = 'res:' || u.reservation_id
			    AND u.state = 'reserved'`,
			now,
		)
		if err != nil {
			return err
		}
		var pairs []string
		for policy.CanContinueBoundedScan(len(pairs), policy.MaxScanRows) && rows.Next() {
			var pair string
			if err := rows.Scan(&pair); err != nil {
				rows.Close()
				return err
			}
			pairs = append(pairs, pair)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for idx := 0; policy.CanContinueBoundedScan(idx, len(pairs)); idx++ {
			p := pairs[idx]
			var reserved int64
			var chainID sql.NullString
			if err := tx.QueryRowContext(ctx,
				"SELECT reserved_micro_usd, chain_id FROM usage_ledger WHERE reservation_id = ? AND state = 'reserved'",
				p,
			).Scan(&reserved, &chainID); err != nil {
				return err
			}
			settled := int64(policy.BoundedSettlement("settled_uncancelable_unknown", int(reserved), 0))
			if !policy.CanSettleUsage(reserved, settled, "settled_uncancelable_unknown") {
				return errors.New("invalid recovery settlement")
			}
			if err := releaseChainReservationTx(ctx, tx, chainID, reserved, settled, now); err != nil {
				return err
			}
			if policy.CanTransitionUsageState("reserved", "settled_uncancelable_unknown") {
				if _, err := tx.ExecContext(ctx,
					`UPDATE usage_ledger
					    SET state = 'settled_uncancelable_unknown', settled_micro_usd = ?
					  WHERE reservation_id = ? AND state = 'reserved'`,
					settled, p,
				); err != nil {
					return err
				}
			}
			if policy.CanFinalizeEffect("dispatched_unknown", "reconcile_required") {
				res3, err := tx.ExecContext(ctx,
					`UPDATE external_effects
					    SET status = 'reconcile_required', external_receipt_id = ?, updated_at = ?
					  WHERE external_receipt_id GLOB 'res:*' AND external_receipt_id = ? AND status = 'dispatched_unknown'`,
					"reconciled:"+p, now, "res:"+p,
				)
				if err != nil {
					return err
				}
				if n, _ := res3.RowsAffected(); n > 0 {
					staleEff += n
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return staleRuns, staleEff, nil
}

// releaseChainReservationTx atomically releases reserved_micro_usd and adds settled_micro_usd
// to collab_chains within the caller's write transaction (#139). Shared by SettleReservation,
// FinalizePeerDispatchAtomic, and RecoverStaleRunsAndLeases.
func releaseChainReservationTx(ctx context.Context, tx *sql.Tx, chainID sql.NullString, reserved, settled, now int64) error {
	if !chainID.Valid || chainID.String == "" {
		return nil
	}
	var curRes int64
	if err := tx.QueryRowContext(ctx, "SELECT reserved_micro_usd FROM collab_chains WHERE chain_id = ?", chainID.String).Scan(&curRes); err != nil {
		return err
	}
	nextRes := int64(policy.NextChainReserved(int(curRes), int(reserved)))
	_, err := tx.ExecContext(ctx,
		`UPDATE collab_chains
		    SET reserved_micro_usd = ?,
		        spent_micro_usd    = spent_micro_usd + ?,
		        updated_at         = ?
		  WHERE chain_id = ?`,
		nextRes, settled, now, chainID.String,
	)
	return err
}

// ChainBalanceDiff reports a discrepancy between `collab_chains` materialized balances
// and `usage_ledger` history (#143, #148, #149). Only provably traceable v1.12.1 leaks
// are auto-corrected transactionally. Manual balances and ambiguous, truncated or
// overflowing histories are preserved and reported in diagnostics (#189).
type ChainBalanceDiff struct {
	ChainID            string
	BeforeReserved     int64
	BeforeSpent        int64
	LedgerReserved     int64
	LedgerSettled      int64
	LedgerFinalizedRes int64
	HistoryOverflow    bool
	HistoryTruncated   bool
	AutoCorrected      bool
	Reason             string
}

// ReconcileChainBalances detects discrepancies between `collab_chains` and `usage_ledger`,
// atomically correcting only provably traceable legacy leaks while preserving active
// reservations, normal chains, manual balances, and int64-safe lifetime refunded history (#143, #148, #149).
func (s *Store) ReconcileChainBalances(ctx context.Context) ([]ChainBalanceDiff, error) {
	now := s.nowUnix()
	var diffs []ChainBalanceDiff
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// Step 1 (#149): Filter divergent chains using only active-reserved and settled rows so
		// unbounded lifetime refunded reservation principals never trigger SQLite SUM integer overflow.
		rows, err := tx.QueryContext(ctx,
			`SELECT c.chain_id, c.reserved_micro_usd, c.spent_micro_usd,
			        COALESCE(SUM(CASE WHEN u.state = 'reserved' THEN u.reserved_micro_usd ELSE 0 END), 0) AS l_res,
			        COALESCE(SUM(CASE WHEN u.state IN ('settled','settled_uncancelable_unknown') THEN u.settled_micro_usd ELSE 0 END), 0) AS l_set
			   FROM collab_chains c
			   LEFT JOIN usage_ledger u
			     ON u.chain_id = c.chain_id
			    AND u.state IN ('reserved','settled','settled_uncancelable_unknown')
			  GROUP BY c.chain_id, c.reserved_micro_usd, c.spent_micro_usd
			 HAVING c.reserved_micro_usd != l_res OR c.spent_micro_usd != l_set`,
		)
		if err != nil {
			return err
		}
		var cands []ChainBalanceDiff
		for policy.CanContinueBoundedScan(len(cands), policy.MaxScanRows) && rows.Next() {
			var d ChainBalanceDiff
			if err := rows.Scan(
				&d.ChainID, &d.BeforeReserved, &d.BeforeSpent,
				&d.LedgerReserved, &d.LedgerSettled,
			); err != nil {
				rows.Close()
				return err
			}
			cands = append(cands, d)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			return rowsErr
		}
		// Step 2 (#148, #149): For divergent chains only, accumulate finalized reservation
		// evidence in exact overflow-checked int64 arithmetic (never floating point).
		for idx := 0; policy.CanContinueBoundedScan(idx, len(cands)); idx++ {
			d := cands[idx]
			frows, fErr := tx.QueryContext(ctx,
				`SELECT reserved_micro_usd
				   FROM usage_ledger
				  WHERE chain_id = ?
				    AND state IN ('settled','settled_uncancelable_unknown','refunded')`,
				d.ChainID,
			)
			if fErr != nil {
				return fErr
			}
			var finalizedCnt int
			var finalizedRes int64
			var overflowed bool
			for policy.CanContinueProgressScan(finalizedCnt, policy.MaxScanRows, overflowed) && frows.Next() {
				var r int64
				if err := frows.Scan(&r); err != nil {
					frows.Close()
					return err
				}
				finalizedCnt++
				if r < 0 || r > math.MaxInt64-finalizedRes {
					overflowed = true
					continue
				}
				finalizedRes += r
			}
			// At the bound only, probe this same cursor once. A prefix can
			// match the stored excess even when the complete principal does not.
			hasMore := !overflowed && finalizedCnt == policy.MaxScanRows && frows.Next()
			if err := errors.Join(frows.Close(), frows.Err()); err != nil {
				return err
			}
			d.LedgerFinalizedRes = finalizedRes
			d.HistoryOverflow = overflowed
			d.HistoryTruncated = hasMore

			switch {
			case !policy.CanUseFinalizedTotal(overflowed, hasMore):
				d.Reason = "truncated_unverifiable_history"
				if overflowed {
					d.Reason = "overflow_unverifiable_history"
				}
			case finalizedCnt <= 0:
				d.Reason = "unbacked_no_finalized_ledger"
			case policy.CanAutoReconcileChainBalance(
				finalizedCnt, int(d.BeforeReserved), int(d.BeforeSpent),
				int(d.LedgerReserved), int(d.LedgerSettled), int(finalizedRes),
			):
				_, uErr := tx.ExecContext(ctx,
					`UPDATE collab_chains
					    SET reserved_micro_usd = ?, spent_micro_usd = ?, updated_at = ?
					  WHERE chain_id = ?`,
					d.LedgerReserved, d.LedgerSettled, now, d.ChainID,
				)
				if uErr != nil {
					return uErr
				}
				d.AutoCorrected = true
				d.Reason = "auto_reconciled_legacy_leak"
			default:
				d.Reason = "ambiguous_manual_or_partial_history"
			}
			diffs = append(diffs, d)
		}
		return nil
	})
	return diffs, err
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
	day := s.Now().UTC().Format("2006-01-02")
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
