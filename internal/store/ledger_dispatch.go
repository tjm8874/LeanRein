package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// PrepareReserveAndDispatchPeerAtomic executes egress/consent/taint gating, 6-tier budget
// reservation, and `dispatched_unknown` + `res:<reservation_id>` binding inside ONE single
// SQLite write transaction (#100, #122, #129, #131 — LeanRein.SSOTIr.peer_joint_no_orphan_reserved).
//
// Commit-boundary invariants:
//   - Egress/consent/taint rejection: rolls back cleanly (0 effects, 0 reservations).
//   - Budget rejection: commits `external_effects.status = 'failed'` with 0 reservations (#100).
//   - Success: commits `(external_effects.status = 'dispatched_unknown', external_receipt_id = 'res:' || resID)`
//     AND `(usage_ledger.state = 'reserved')` together, eliminating any `(prepared, reserved)` crash window (#131).
func (s *Store) PrepareReserveAndDispatchPeerAtomic(ctx context.Context, spec PeerDispatchSpec, req ReserveRequest) (string, error) {
	nowTime := time.Now().UTC()
	if s.NowFunc != nil {
		nowTime = s.NowFunc().UTC()
	}
	nowUnix := nowTime.Unix()
	var packetSHA string
	var budgetErr error

	txErr := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		sha, err := s.preparePeerDispatchTx(ctx, tx, spec, nowUnix)
		if err != nil {
			return fmt.Errorf("egress/consent gate blocked peer_dispatch: %w", err)
		}
		packetSHA = sha

		// (#136) Wrap reserve6TierTx in a SQLite SAVEPOINT so that if Tier 5 (run_max) or any
		// later tier rejects after Tier 4 incremented collab_chains.reserved_micro_usd, all
		// partial reservation writes are rolled back before committing the failed-effect audit row.
		if _, err := tx.ExecContext(ctx, "SAVEPOINT sp_reserve6tier"); err != nil {
			return fmt.Errorf("create reserve savepoint: %w", err)
		}
		if err := s.reserve6TierTx(ctx, tx, req, nowTime); err != nil {
			if _, rbErr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT sp_reserve6tier"); rbErr != nil {
				return fmt.Errorf("%w (savepoint rollback error: %v)", err, rbErr)
			}
			if _, relErr := tx.ExecContext(ctx, "RELEASE SAVEPOINT sp_reserve6tier"); relErr != nil {
				return fmt.Errorf("%w (savepoint release error: %v)", err, relErr)
			}
			// (#136) Non-budget DB errors propagate out so the outer WithWriteTx rolls back completely.
			if !errors.Is(err, ErrBudgetExceeded) {
				return err
			}
			// (#100, #131) Atomically mark unsent effect 'failed' with 0 usage_ledger rows and commit.
			if !policy.CanFinalizeEffect("prepared", "failed") {
				return fmt.Errorf("%w (illegal prepared->failed FSM transition)", err)
			}
			if _, uErr := tx.ExecContext(ctx,
				"UPDATE external_effects SET status = 'failed', updated_at = ? WHERE effect_id = ? AND status = 'prepared'",
				nowUnix, spec.EffectID,
			); uErr != nil {
				return fmt.Errorf("%w (effect cleanup error: %v)", err, uErr)
			}
			budgetErr = err
			return nil
		}
		if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT sp_reserve6tier"); err != nil {
			return fmt.Errorf("release reserve savepoint: %w", err)
		}

		if !policy.CanFinalizeEffect("prepared", "dispatched_unknown") {
			return fmt.Errorf("illegal prepared->dispatched_unknown FSM transition for %s", spec.EffectID)
		}
		var receipt any
		if req.ReservationID != "" {
			receipt = "res:" + req.ReservationID
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE external_effects SET status = 'dispatched_unknown', external_receipt_id = COALESCE(?, external_receipt_id), updated_at = ? WHERE effect_id = ? AND status = 'prepared'",
			receipt, nowUnix, spec.EffectID,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("effect %s failed atomic transition to dispatched_unknown", spec.EffectID)
		}
		return nil
	})
	if txErr != nil {
		return "", txErr
	}
	if budgetErr != nil {
		return packetSHA, budgetErr
	}
	return packetSHA, nil
}
