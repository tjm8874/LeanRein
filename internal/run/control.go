package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

// CancelResult is the outcome at commit time. A repeated cancellation preserves
// the original reason and never releases the same reservation twice.
type CancelResult struct {
	Status, StopReason string
	CanceledEffects    int64
}

func CancelRun(ctx context.Context, st *store.Store, projectID, runID, reason string) (CancelResult, error) {
	var result CancelResult
	if reason == "" {
		reason = "user_cancelled"
	}
	now := time.Now().Unix()
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT status, COALESCE(stop_reason,'') FROM runs WHERE run_id = ? AND billing_project_id = ?", runID, projectID).Scan(&result.Status, &result.StopReason); err != nil {
			return err
		}
		if policy.IsTerminalRunStatus(result.Status) || !policy.CanTransitionRunStatus(result.Status, "cancelled") {
			return nil
		}
		result.Status, result.StopReason = "cancelled", reason
		if _, err := tx.ExecContext(ctx,
			"UPDATE runs SET status = 'cancelled', stop_reason = ?, finished_at = ? WHERE run_id = ?",
			reason, now, runID,
		); err != nil {
			return err
		}
		// Only a prepared effect bound to this reservation proves non-dispatch.
		// A host inference may already be running on any other reservation (#207).
		const unsent = `run_id = ? AND state = 'reserved' AND EXISTS (
			SELECT 1 FROM external_effects e WHERE e.run_id = usage_ledger.run_id
			AND e.status = 'prepared' AND e.external_receipt_id = 'res:' || usage_ledger.reservation_id)`
		var inFlight int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM external_effects WHERE run_id = ? AND status IN ('dispatched_unknown','confirmed','reconcile_required')", runID,
		).Scan(&inFlight); err != nil {
			return fmt.Errorf("check in-flight effects: %w", err)
		}
		var activeInf int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM collab_hops WHERE run_id = ? AND status = 'dispatched'", runID,
		).Scan(&activeInf); err != nil {
			return fmt.Errorf("check active collab hops: %w", err)
		}
		if policy.CanRefundOnCancel(inFlight, activeInf) && policy.CanTransitionUsageState("reserved", "refunded") {
			if _, err := tx.ExecContext(ctx,
				`UPDATE collab_chains
				    SET reserved_micro_usd = MAX(0, reserved_micro_usd - COALESCE((
				      SELECT SUM(reserved_micro_usd) FROM usage_ledger
				       WHERE `+unsent+` AND chain_id = collab_chains.chain_id
				    ), 0))
				  WHERE chain_id IN (
				    SELECT DISTINCT chain_id FROM usage_ledger
				     WHERE `+unsent+` AND chain_id IS NOT NULL
				  )`, runID, runID,
			); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				"UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE "+unsent,
				runID,
			); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE external_effects SET status = 'canceled_before_dispatch', updated_at = ? WHERE run_id = ? AND status = 'prepared'",
			now, runID,
		)
		if err != nil {
			return err
		}
		canceledEffects, err := res.RowsAffected()
		if err != nil {
			return err
		}
		result.CanceledEffects = canceledEffects
		return nil
	})
	if err != nil {
		return CancelResult{}, err
	}
	return result, nil
}

// SetTakeover returns the effective flag, including when the run was already
// terminal. Resume the persisted loop only for an actual takeover pause.
func SetTakeover(ctx context.Context, st *store.Store, projectID, runID string, request bool) (bool, error) {
	var effective bool
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus, raw string
		if err := tx.QueryRowContext(ctx, "SELECT status, human_takeover, COALESCE(loop_state_json, '{}') FROM runs WHERE run_id = ? AND billing_project_id = ?", runID, projectID).Scan(&curStatus, &effective, &raw); err != nil {
			return err
		}
		if !policy.CanStepRunStatus(curStatus) {
			return nil
		}
		effective = request
		if !request {
			var state LoopState
			if err := json.Unmarshal([]byte(raw), &state); err != nil {
				return err
			}
			if state.Stop == StopPausedTakeover {
				state.Stop = StopRunning
				state.HumanTakeover = false
				upd, err := json.Marshal(state)
				if err != nil {
					return err
				}
				_, err = tx.ExecContext(ctx, "UPDATE runs SET human_takeover = 0, loop_state_json = ?, stop_reason = 'running' WHERE run_id = ?", string(upd), runID)
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "UPDATE runs SET human_takeover = ? WHERE run_id = ?", request, runID)
		return err
	})
	return effective && err == nil, err
}
