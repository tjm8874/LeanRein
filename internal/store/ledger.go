package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
)

var ErrBudgetExceeded = errors.New("6-tier budget ceiling exceeded (spent + unsettled reserved)")
var ErrConsentMissing = errors.New("external AI dispatch blocked: active space member has consent_external_ai = 0")

type SixTierCaps struct {
	OwnerDailyMicroUSD        int64
	ProjectDailyMicroUSD      int64
	AutomationPerFireMicroUSD int64
	ChainMaxMicroUSD          int64
	RunMaxMicroUSD            int64
	StepMaxMicroUSD           int64
}

type ReserveRequest struct {
	ReservationID    string
	ProjectID        string
	RunID            string
	ChainID          string
	AutomationID     string
	PrincipalID      string
	EndpointID       string
	Model            string
	ReserveMicroUSD  int64
	Caps             SixTierCaps // Optional stricter caller caps (clamped strictly downward against server DB/Config caps!)
	ServerOwnerCap   int64       // Authoritative Owner Ceiling from trusted server config (#14)
	ServerStepCap    int64       // Authoritative Step Max from trusted server config (#14)
	AccountingDayUTC string      // Ignored by Reserve6TierAuthoritative; always derived from server UTC clock (#14)
}

func clampPositiveCap(serverCap, callerCap int64) int64 {
	return int64(policy.ClampPositiveCap(int(serverCap), int(callerCap)))
}

// Reserve6Tier enforces `spent + unsettled reserved + req <= cap` across all 6 tiers
// inside a single serialized SQLite transaction (LeanRein.BudgetLedger.no_overspend).
// Authoritative caps & UTC accounting day are always derived from server clock, config,
// and persistent SQLite rows; caller-supplied caps can only tighten limits (#14).
func (s *Store) Reserve6Tier(ctx context.Context, req ReserveRequest) error {
	if req.ReserveMicroUSD < 0 {
		return fmt.Errorf("negative reservation %d", req.ReserveMicroUSD)
	}
	now := time.Now().UTC()
	if s.NowFunc != nil {
		now = s.NowFunc().UTC()
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		return s.reserve6TierTx(ctx, tx, req, now)
	})
}

func (s *Store) reserve6TierTx(ctx context.Context, tx *sql.Tx, req ReserveRequest, now time.Time) error {
	if req.ReserveMicroUSD < 0 {
		return fmt.Errorf("negative reservation %d", req.ReserveMicroUSD)
	}
	dayUTC := now.Format("2006-01-02")
	runAudit := req.RunID
	if runAudit == "" {
		runAudit = "standalone"
	}
	// Authoritative Tier 6: Step Max
		stepCap := clampPositiveCap(req.ServerStepCap, req.Caps.StepMaxMicroUSD)
		if stepCap > 0 && req.ReserveMicroUSD > stepCap {
			return fmt.Errorf("%w: step (%d > %d)", ErrBudgetExceeded, req.ReserveMicroUSD, stepCap)
		}

		sumActive := func(where string, args ...any) (int64, error) {
			var total int64
			q := `SELECT COALESCE(SUM(CASE WHEN state = 'reserved' THEN reserved_micro_usd
			                               WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd
			                               ELSE 0 END), 0)
			        FROM usage_ledger WHERE ` + where
			if err := tx.QueryRowContext(ctx, q, args...).Scan(&total); err != nil {
				return 0, err
			}
			return total, nil
		}

		// Authoritative Tier 1: Owner Daily (overflow-safe via policy.AllowProjectBudget #102)
		ownerCap := clampPositiveCap(req.ServerOwnerCap, req.Caps.OwnerDailyMicroUSD)
		if ownerCap > 0 {
			used, err := sumActive("accounting_day_utc = ?", dayUTC)
			if err != nil {
				return err
			}
			if !policy.AllowProjectBudget(int(ownerCap), int(used), int(req.ReserveMicroUSD)) {
				return fmt.Errorf("%w: owner_daily (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, ownerCap)
			}
		}

		// Authoritative Tier 2: Project Daily (always loaded from `projects` table first!)
		var dbProjCap int64
		if req.ProjectID != "" {
			if err := tx.QueryRowContext(ctx,
				"SELECT project_daily_budget_micro_usd FROM projects WHERE id = ?", req.ProjectID,
			).Scan(&dbProjCap); err != nil {
				return fmt.Errorf("project %q lookup failed: %w", req.ProjectID, err)
			}
		}
		projCap := clampPositiveCap(dbProjCap, req.Caps.ProjectDailyMicroUSD)
		if projCap >= 0 && req.ProjectID != "" {
			used := int64(0)
			if projCap > 0 {
				var uErr error
				used, uErr = sumActive("project_id = ? AND accounting_day_utc = ?", req.ProjectID, dayUTC)
				if uErr != nil {
					return uErr
				}
			}
			effProj := projCap
			if dbProjCap == 0 {
				effProj = 0
			}
			if !policy.AllowProjectBudget(int(effProj), int(used), int(req.ReserveMicroUSD)) {
				return fmt.Errorf("%w: project_daily (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, effProj)
			}
		}

		// Authoritative Tier 3: Automation Per-Fire (loaded from `automations.max_budget_per_fire_micro_usd` #89)
		var dbAutoCap sql.NullInt64
		if req.AutomationID != "" {
			if err := tx.QueryRowContext(ctx,
				"SELECT max_budget_per_fire_micro_usd FROM automations WHERE automation_id = ?", req.AutomationID,
			).Scan(&dbAutoCap); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("automation %q cap lookup failed: %w", req.AutomationID, err)
			}
		}
		autoCap := clampPositiveCap(dbAutoCap.Int64, req.Caps.AutomationPerFireMicroUSD)
		if req.AutomationID != "" && autoCap > 0 {
			used, err := sumActive("automation_id = ? AND accounting_day_utc = ?", req.AutomationID, dayUTC)
			if err != nil {
				return err
			}
			if !policy.AllowProjectBudget(int(autoCap), int(used), int(req.ReserveMicroUSD)) {
				return fmt.Errorf("%w: automation_per_fire (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, autoCap)
			}
		}

		// Authoritative Tier 4: Collab Chain (overflow-safe pre-addition check #102)
		if req.ChainID != "" {
			var chainSpent, chainRes, chainCap int64
			if err := tx.QueryRowContext(ctx,
				"SELECT spent_micro_usd, reserved_micro_usd, chain_budget_micro_usd FROM collab_chains WHERE chain_id = ?",
				req.ChainID,
			).Scan(&chainSpent, &chainRes, &chainCap); err != nil {
				return fmt.Errorf("chain %q lookup failed: %w", req.ChainID, err)
			}
			effChainCap := clampPositiveCap(chainCap, req.Caps.ChainMaxMicroUSD)
			if effChainCap >= 0 {
				if chainSpent < 0 || chainRes < 0 || chainSpent > effChainCap || chainRes > effChainCap-chainSpent ||
					!policy.AllowProjectBudget(int(effChainCap), int(chainSpent+chainRes), int(req.ReserveMicroUSD)) {
					return fmt.Errorf("%w: chain_max (%d + %d + %d > %d)", ErrBudgetExceeded, chainSpent, chainRes, req.ReserveMicroUSD, effChainCap)
				}
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE collab_chains SET reserved_micro_usd = reserved_micro_usd + ?, updated_at = ? WHERE chain_id = ?`,
				req.ReserveMicroUSD, now.Unix(), req.ChainID,
			); err != nil {
				// (#141) Preserve underlying DB error via %w without wrapping ErrBudgetExceeded,
				// so PrepareReserveAndDispatchPeerAtomic rolls back the outer Tx instead of committing failed.
				return fmt.Errorf("chain %q reserve update failed: %w", req.ChainID, err)
			}
		}

		// Authoritative Tier 5: Run Max (loaded from `runs.max_budget_micro_usd` when present #89)
		var dbRunCap sql.NullInt64
		if req.RunID != "" {
			if err := tx.QueryRowContext(ctx,
				"SELECT max_budget_micro_usd FROM runs WHERE run_id = ?", req.RunID,
			).Scan(&dbRunCap); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("run %q cap lookup failed: %w", req.RunID, err)
			}
		}
		runCap := clampPositiveCap(dbRunCap.Int64, req.Caps.RunMaxMicroUSD)
		if req.RunID != "" && runCap > 0 {
			used, err := sumActive("run_id_audit = ?", req.RunID)
			if err != nil {
				return err
			}
			if !policy.AllowProjectBudget(int(runCap), int(used), int(req.ReserveMicroUSD)) {
				return fmt.Errorf("%w: run_max (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, runCap)
			}
		}

		var nullRun, nullChain, nullAuto any
		if req.RunID != "" {
			nullRun = req.RunID
		}
		if req.ChainID != "" {
			nullChain = req.ChainID
		}
		if req.AutomationID != "" {
			nullAuto = req.AutomationID
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO usage_ledger(
			   reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, automation_id,
			   accounting_day_utc, pricing_version, endpoint_id, model, unit_kind,
			   input_units, output_units, reserved_micro_usd, settled_micro_usd, state, latency_ms, created_at
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '0.9.5', ?, ?, 'tokens', 0, 0, ?, 0, 'reserved', 0, ?)`,
			req.ReservationID, nullRun, nullChain, runAudit, req.ProjectID, req.PrincipalID, nullAuto,
			dayUTC, req.EndpointID, req.Model, req.ReserveMicroUSD, now.Unix(),
		)
		return err
}

func (s *Store) SettleReservation(ctx context.Context, reservationID string, actualMicroUSD, inTokens, outTokens, latencyMS int64, refund bool) error {
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var reserved int64
		var curState string
		var chainID sql.NullString
		err := tx.QueryRowContext(ctx,
			settlementLookup, reservationID, "",
		).Scan(&reserved, &curState, &chainID)
		if err != nil {
			return fmt.Errorf("lookup reservation %s: %w", reservationID, err)
		}
		state := "settled"
		if refund {
			state = "refunded"
		}
		settled := int64(policy.BoundedSettlement(state, int(reserved), int(actualMicroUSD)))
		if !policy.CanTransitionUsageState(curState, state) || !policy.CanSettleUsage(reserved, settled, state) {
			return fmt.Errorf("usage_ledger reservation %s illegal FSM transition %s -> %s", reservationID, curState, state)
		}
		if err := releaseChainReservationTx(ctx, tx, chainID, reserved, settled, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE usage_ledger
			    SET settled_micro_usd = ?, input_units = ?, output_units = ?, latency_ms = ?, state = ?
			  WHERE reservation_id = ?`,
			settled, inTokens, outTokens, latencyMS, state, reservationID,
		)
		return err
	})
}

type PeerDispatchSpec struct {
	EffectID       string
	ProjectID      string
	SessionID      string
	RunID          string
	ConnectorID    string
	TargetPeerID   string
	IdempotencyKey string
	PayloadJSON    string
	ApprovalID     string
	Unleased       bool // PreparePeerDispatch only. Atomic dispatch always retains its lease.
}

func (s *Store) PreparePeerDispatch(ctx context.Context, spec PeerDispatchSpec) (string, error) {
	now := s.nowUnix()
	var packetSHA string
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var e error
		packetSHA, e = s.preparePeerDispatchTx(ctx, tx, spec, now)
		if e != nil || !spec.Unleased {
			return e
		}
		_, e = tx.ExecContext(ctx, "UPDATE external_effects SET lease_owner = NULL, lease_expires_at = NULL WHERE effect_id = ?", spec.EffectID)
		return e
	})
	return packetSHA, err
}

func (s *Store) preparePeerDispatchTx(ctx context.Context, tx *sql.Tx, spec PeerDispatchSpec, now int64) (string, error) {
	sum := sha256.Sum256([]byte(spec.PayloadJSON))
	packetSHA := hex.EncodeToString(sum[:])
	runAudit := spec.RunID
	if runAudit == "" {
		runAudit = "mcp-broker"
	}
	f, err := readPeerFacts(ctx, tx, spec)
	if err != nil {
		return "", err
	}
	if !policy.IsValidPeerConnectorSpec(f.transport, f.zone, f.auth, f.owner) ||
		!policy.CanPreparePeerDispatchEgress(f.enabled, f.transport, f.zone, f.inference, f.channel, spec.RunID, f.requester, f.owner) {
		return "", errors.New("peer dispatch violates connector, project egress or ACP ownership policy")
	}
	if f.zone == policy.PeerCloudZone && spec.SessionID != "" {
		var unconsented int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM space_members WHERE session_id = ? AND project_id = ? AND consent_external_ai = 0",
			spec.SessionID, spec.ProjectID,
		).Scan(&unconsented); err != nil {
			return "", err
		}
		if unconsented > 0 {
			return "", ErrConsentMissing
		}
	}
	var nullRun, nullAppr any
	if spec.RunID != "" {
		nullRun = spec.RunID
	}
	if spec.ApprovalID != "" {
		nullAppr = spec.ApprovalID
	}
	// Pre-check external-tainted run approval guard via machine-verified policy.AllowExternalEffect (#95, #106, #123)
	if spec.RunID != "" {
		var rTaint string
		if err := tx.QueryRowContext(ctx, "SELECT taint_class FROM runs WHERE run_id = ?", spec.RunID).Scan(&rTaint); err != nil {
			return "", fmt.Errorf("run %q lookup failed for peer_dispatch: %w", spec.RunID, err)
		}
		hasAppr := spec.ApprovalID != ""
		statusAppr, hashNonEmpty, hashMatch, runMatch := false, false, false, true
		if hasAppr {
			var aStatus, aHash, audit string
			var aRun sql.NullString
			if err := tx.QueryRowContext(ctx,
				"SELECT status, COALESCE(canonical_args_hash, ''), run_id, run_id_audit FROM approvals WHERE approval_id = ? AND project_id = ?",
				spec.ApprovalID, spec.ProjectID,
			).Scan(&aStatus, &aHash, &aRun, &audit); err == nil {
				statusAppr = aStatus == "approved"
				hashNonEmpty = aHash != ""
				hashMatch = aHash == packetSHA
				runMatch = (!aRun.Valid && (audit == "manual" || audit == "delegated" || audit == "")) || (aRun.Valid && aRun.String == spec.RunID && audit == spec.RunID)
			}
		}
		if !policy.AllowExternalEffect(rTaint == "external", true, hasAppr, statusAppr, hashNonEmpty, hashMatch, runMatch) {
			return "", fmt.Errorf("external-tainted run %s requires valid matching approval_id for peer_dispatch", spec.RunID)
		}
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO external_effects(
		   effect_id, project_id, run_id, run_id_audit, session_id_audit, connector_id,
		   target_kind, target_ref, effect_idempotency_key, canonical_req_sha256,
		   durable_payload_json, lease_owner, lease_expires_at, external_receipt_id, approval_id, status, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, 'peer_dispatch', ?, ?, ?, ?, 'core-writer', ?, NULL, ?, 'prepared', ?)`,
		spec.EffectID, spec.ProjectID, nullRun, runAudit, spec.SessionID, spec.ConnectorID,
		spec.TargetPeerID, spec.IdempotencyKey, packetSHA, spec.PayloadJSON,
		now+120, nullAppr, now,
	)
	return packetSHA, err
}

// MarkEffectDispatched transitions an external_effects row from `prepared` to
// `dispatched_unknown` BEFORE executing the upstream network call (#122), and binds
// the reservation_id (`res:<id>`) durably for crash recovery (#129).
func (s *Store) MarkEffectDispatched(ctx context.Context, effectID, reservationID string) error {
	now := s.nowUnix()
	var receipt any
	if reservationID != "" {
		receipt = "res:" + reservationID
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkPeerUpdateTx(ctx, tx, effectID, "dispatched_unknown"); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			"UPDATE external_effects SET status = 'dispatched_unknown', external_receipt_id = COALESCE(?, external_receipt_id), updated_at = ? WHERE effect_id = ? AND status = 'prepared'",
			receipt, now, effectID,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("effect %s is no longer prepared (cancelled or already dispatched)", effectID)
		}
		return nil
	})
}

func (s *Store) CompleteEffect(ctx context.Context, effectID, receiptID string, ok bool) error {
	status := "confirmed"
	if !ok {
		status = "failed"
	}
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		if err := tx.QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = ? AND NOT (COALESCE(external_receipt_id,'') GLOB 'res:*' OR COALESCE(external_receipt_id,'') GLOB 'settled_unknown:*')", effectID).Scan(&curStatus); err != nil {
			return err
		}
		if !policy.CanFinalizeEffect(curStatus, status) {
			return errors.New("effect was canceled_before_dispatch prior to completion")
		}
		_, err := tx.ExecContext(ctx,
			"UPDATE external_effects SET status = ?, external_receipt_id = ?, updated_at = ? WHERE effect_id = ?",
			status, receiptID, now, effectID,
		)
		return err
	})
}

// boundedSettlementMicroUSD enforces LeanRein.BudgetLedger & internal/policy.BoundedSettlement conservation (#73, v1.6.0).
func boundedSettlementMicroUSD(ledgerState string, reserved, reported int64) (settled int64, overage int64) {
	settled = int64(policy.BoundedSettlement(ledgerState, int(reserved), int(reported)))
	if ledgerState != "refunded" && ledgerState != "settled_uncancelable_unknown" && reported > reserved {
		overage = reported - reserved
	}
	return settled, overage
}

// FinalizePeerDispatchAtomic atomically finalizes both external_effects and usage_ledger
// in a single SQLite write transaction (#36, #73). Unknown/ambiguous post-send outcomes NEVER
// refund reserved micro-USD, and confirmed settlements are bounded by reserved_micro_usd.
func (s *Store) FinalizePeerDispatchAtomic(ctx context.Context, effectID, resID, outcome, receiptID string, settledMicroUSD, inTok, outTok int64) error {
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		now := s.nowUnix()
		var effStatus, ledgerState string
		switch outcome {
		case "confirmed":
			effStatus, ledgerState = "confirmed", "settled"
		case "pre_send_failed":
			effStatus, ledgerState = "canceled_before_dispatch", "refunded"
			settledMicroUSD = 0
		default: // "dispatched_unknown" or any ambiguous post-send error
			effStatus, ledgerState = "dispatched_unknown", "settled_uncancelable_unknown"
		}
		var curEffStatus, binding string
		if effectID != "" {
			if err := tx.QueryRowContext(ctx, `SELECT status,COALESCE(external_receipt_id,'') FROM external_effects
                WHERE effect_id = ? AND (? = 'dispatched_unknown' OR lease_expires_at IS NULL
                    OR lease_expires_at >= ? OR COALESCE(external_receipt_id,'') NOT GLOB 'res:*')`, effectID, effStatus, now).Scan(&curEffStatus, &binding); err != nil {
				return err
			}
			// A bound dispatch can only settle its own reservation. Legacy unbound effects remain valid.
			if strings.HasPrefix(binding, "settled_unknown:") ||
				(strings.HasPrefix(binding, "res:") && (resID == "" || binding != "res:"+resID)) {
				return errors.New("peer dispatch reservation mismatch")
			}
			// (#130) Route effect status transition through Lean-generated policy.CanFinalizeEffect.
			if (curEffStatus != effStatus || effStatus != "dispatched_unknown") && !policy.CanFinalizeEffect(curEffStatus, effStatus) {
				return fmt.Errorf("effect %s illegal FSM transition %s -> %s", effectID, curEffStatus, effStatus)
			}
			if err := s.checkPeerUpdateTx(ctx, tx, effectID, effStatus); err != nil {
				return err
			}
			// (#134) Enforce PeerDispatchJointState invariant: never refund reservation linked to confirmed/reconcile_required effect.
			if ledgerState == "refunded" && !policy.CanRefundLedgerForEffect(curEffStatus) {
				return fmt.Errorf("usage_ledger reservation %s cannot refund while effect %s is %s", resID, effectID, curEffStatus)
			}
		}
		var overage int64
		if resID != "" {
			var reserved int64
			var curLedgerState string
			var chainID sql.NullString
			if err := tx.QueryRowContext(ctx, settlementLookup, resID, effectID).Scan(&reserved, &curLedgerState, &chainID); err != nil {
				return err
			}
			// (#134) Route usage_ledger.state transition through Lean-generated policy.CanTransitionUsageState.
			var finalSettled int64
			finalSettled, overage = boundedSettlementMicroUSD(ledgerState, reserved, settledMicroUSD)
			if !policy.CanTransitionUsageState(curLedgerState, ledgerState) || !policy.CanSettleUsage(reserved, finalSettled, ledgerState) {
				return fmt.Errorf("usage_ledger reservation %s illegal FSM transition %s -> %s", resID, curLedgerState, ledgerState)
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE usage_ledger
				    SET state = ?, settled_micro_usd = ?, input_units = ?, output_units = ?
				  WHERE reservation_id = ? AND state = 'reserved'`,
				ledgerState, finalSettled, inTok, outTok, resID,
			)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("usage_ledger reservation %s already finalized or missing (rows=%d)", resID, n)
			}
			// (#139) Release collab_chains reservation & credit settled spend atomically after ledger finalize succeeds.
			if err := releaseChainReservationTx(ctx, tx, chainID, reserved, finalSettled, now); err != nil {
				return err
			}
		}
		if effectID != "" {
			finalReceipt := receiptID
			if effStatus == "dispatched_unknown" && resID != "" && (finalReceipt == "" || strings.HasPrefix(binding, "res:")) {
				finalReceipt = "settled_unknown:" + resID
			}
			if overage > 0 {
				finalReceipt = fmt.Sprintf("%s|overage_micro_usd=%d", finalReceipt, overage)
			}
			if _, err := tx.ExecContext(ctx,
				"UPDATE external_effects SET status = ?, external_receipt_id = ?, updated_at = ? WHERE effect_id = ?",
				effStatus, finalReceipt, now, effectID,
			); err != nil {
				return err
			}
		}
		return nil
	})
}
