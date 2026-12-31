package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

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
	nowTime := s.Now().UTC()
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
		res, err := tx.ExecContext(ctx, markDispatch, req.ReservationID, nowUnix, spec.EffectID)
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

type peerFacts struct {
	zone, transport, auth, owner, requester, inference, channel string
	enabled                                                     bool
}

func readPeerFacts(ctx context.Context, tx *sql.Tx, spec PeerDispatchSpec) (peerFacts, error) {
	var f peerFacts
	err := tx.QueryRowContext(ctx, `SELECT c.trust_zone,c.transport,c.auth_kind,COALESCE(c.owner_principal_id,''),
  COALESCE(r.requester_principal_id,''),p.inference_egress,p.channel_connector_egress,c.enabled
  FROM peer_connectors c JOIN projects p ON p.id=? LEFT JOIN runs r ON r.run_id=?
  WHERE c.connector_id=?`, spec.ProjectID, spec.RunID, spec.ConnectorID).Scan(
		&f.zone, &f.transport, &f.auth, &f.owner, &f.requester, &f.inference, &f.channel, &f.enabled)
	return f, err
}

// These callers change status and receipt only. SQLite compares all seven binding
// columns for arbitrary updates, including changes that do not touch status.
func (s *Store) checkPeerUpdateTx(ctx context.Context, tx *sql.Tx, id, next string) error {
	var spec PeerDispatchSpec
	var prev, kind string
	if err := tx.QueryRowContext(ctx, `SELECT target_kind,status,project_id,COALESCE(connector_id,''),COALESCE(run_id,'')
  FROM external_effects WHERE effect_id=?`, id).Scan(&kind, &prev, &spec.ProjectID, &spec.ConnectorID, &spec.RunID); err != nil {
		return err
	}
	if kind != "peer_dispatch" || policy.CanUpdatePeerDispatchEgress(prev, next, true, false) {
		return nil
	}
	f, err := readPeerFacts(ctx, tx, spec)
	if err != nil {
		return err
	}
	eligible := policy.IsValidPeerConnectorSpec(f.transport, f.zone, f.auth, f.owner) &&
		policy.CanPreparePeerDispatchEgress(f.enabled, f.transport, f.zone, f.inference, f.channel, spec.RunID, f.requester, f.owner)
	if !policy.CanUpdatePeerDispatchEgress(prev, next, true, eligible) {
		return errors.New("peer dispatch no longer allowed")
	}
	return nil
}

// An unbound reservation can still settle on its own. A pending dispatch
// must settle in the same transaction as its own effect (#247).
const settlementLookup = `SELECT reserved_micro_usd, state, chain_id FROM usage_ledger
 WHERE reservation_id = ? AND NOT EXISTS (
 SELECT 1 FROM external_effects WHERE external_receipt_id GLOB 'res:*' AND external_receipt_id = 'res:' || usage_ledger.reservation_id
 AND effect_id IS NOT NULLIF(?, ''))`

// Never attach a second sender to an outstanding reservation, including on the legacy path.
const markDispatch = `UPDATE external_effects SET status = 'dispatched_unknown',
 external_receipt_id = COALESCE('res:' || NULLIF(?1,''),external_receipt_id), updated_at = ?2
 WHERE effect_id = ?3 AND status = 'prepared'
 AND (?1 = '' OR EXISTS (SELECT 1 FROM usage_ledger WHERE reservation_id = ?1 AND state = 'reserved'))
 AND NOT EXISTS (SELECT 1 FROM external_effects other WHERE other.external_receipt_id GLOB 'res:*'
 AND other.external_receipt_id = COALESCE('res:' || NULLIF(?1,''),external_effects.external_receipt_id)
 AND other.effect_id <> ?3)`
