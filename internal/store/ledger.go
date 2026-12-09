package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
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
	Caps             SixTierCaps
	AccountingDayUTC string
}

// Reserve6Tier enforces `spent + unsettled reserved + req <= cap` across all 6 tiers
// inside a single serialized SQLite transaction (LeanRein.BudgetLedger.no_overspend).
func (s *Store) Reserve6Tier(ctx context.Context, req ReserveRequest) error {
	if req.ReserveMicroUSD < 0 {
		return fmt.Errorf("negative reservation %d", req.ReserveMicroUSD)
	}
	if req.AccountingDayUTC == "" {
		req.AccountingDayUTC = time.Now().UTC().Format("2006-01-02")
	}
	runAudit := req.RunID
	if runAudit == "" {
		runAudit = "standalone"
	}

	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// Tier 6: Step Max
		if req.Caps.StepMaxMicroUSD > 0 && req.ReserveMicroUSD > req.Caps.StepMaxMicroUSD {
			return fmt.Errorf("%w: step (%d > %d)", ErrBudgetExceeded, req.ReserveMicroUSD, req.Caps.StepMaxMicroUSD)
		}

		// Helper summing settled + active unsettled reservations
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

		// Tier 1: Owner Daily
		if req.Caps.OwnerDailyMicroUSD > 0 {
			used, err := sumActive("accounting_day_utc = ?", req.AccountingDayUTC)
			if err != nil {
				return err
			}
			if used+req.ReserveMicroUSD > req.Caps.OwnerDailyMicroUSD {
				return fmt.Errorf("%w: owner_daily (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, req.Caps.OwnerDailyMicroUSD)
			}
		}

		// Tier 2: Project Daily
		projCap := req.Caps.ProjectDailyMicroUSD
		if projCap <= 0 && req.ProjectID != "" {
			_ = tx.QueryRowContext(ctx, "SELECT project_daily_budget_micro_usd FROM projects WHERE id = ?", req.ProjectID).Scan(&projCap)
		}
		if projCap > 0 && req.ProjectID != "" {
			used, err := sumActive("project_id = ? AND accounting_day_utc = ?", req.ProjectID, req.AccountingDayUTC)
			if err != nil {
				return err
			}
			if used+req.ReserveMicroUSD > projCap {
				return fmt.Errorf("%w: project_daily (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, projCap)
			}
		}

		// Tier 3: Automation Per-Fire
		if req.AutomationID != "" && req.Caps.AutomationPerFireMicroUSD > 0 {
			used, err := sumActive("automation_id = ? AND accounting_day_utc = ?", req.AutomationID, req.AccountingDayUTC)
			if err != nil {
				return err
			}
			if used+req.ReserveMicroUSD > req.Caps.AutomationPerFireMicroUSD {
				return fmt.Errorf("%w: automation_per_fire (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, req.Caps.AutomationPerFireMicroUSD)
			}
		}

		// Tier 4: Collab Chain (also updates collab_chains.reserved_micro_usd trigger/CHECK!)
		if req.ChainID != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE collab_chains SET reserved_micro_usd = reserved_micro_usd + ?, updated_at = ? WHERE chain_id = ?`,
				req.ReserveMicroUSD, time.Now().Unix(), req.ChainID,
			); err != nil {
				return fmt.Errorf("%w: chain_max (%v)", ErrBudgetExceeded, err)
			}
		}

		// Tier 5: Run Max
		if req.RunID != "" && req.Caps.RunMaxMicroUSD > 0 {
			used, err := sumActive("run_id_audit = ?", req.RunID)
			if err != nil {
				return err
			}
			if used+req.ReserveMicroUSD > req.Caps.RunMaxMicroUSD {
				return fmt.Errorf("%w: run_max (%d + %d > %d)", ErrBudgetExceeded, used, req.ReserveMicroUSD, req.Caps.RunMaxMicroUSD)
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
			req.AccountingDayUTC, req.EndpointID, req.Model, req.ReserveMicroUSD, time.Now().Unix(),
		)
		return err
	})
}

func (s *Store) SettleReservation(ctx context.Context, reservationID string, actualMicroUSD, inTokens, outTokens, latencyMS int64, refund bool) error {
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var reserved int64
		var chainID sql.NullString
		err := tx.QueryRowContext(ctx,
			"SELECT reserved_micro_usd, chain_id FROM usage_ledger WHERE reservation_id = ? AND state = 'reserved'",
			reservationID,
		).Scan(&reserved, &chainID)
		if err != nil {
			return fmt.Errorf("lookup reservation %s: %w", reservationID, err)
		}
		state := "settled"
		settled := actualMicroUSD
		if settled < 0 {
			settled = 0
		}
		if settled > reserved {
			settled = reserved
		}
		if refund {
			state = "refunded"
			settled = 0
		}
		if chainID.Valid && chainID.String != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE collab_chains
				    SET reserved_micro_usd = MAX(0, reserved_micro_usd - ?),
				        spent_micro_usd    = spent_micro_usd + ?,
				        updated_at         = ?
				  WHERE chain_id = ?`,
				reserved, settled, time.Now().Unix(), chainID.String,
			); err != nil {
				return err
			}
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
}

// PreparePeerDispatch inserts a `peer_dispatch` Outbox record enforced by SQLite
// 2-axis Egress triggers (`peer_dispatch_egress_guard_ins`) and unanimous member consent.
func (s *Store) PreparePeerDispatch(ctx context.Context, spec PeerDispatchSpec) (string, error) {
	sum := sha256.Sum256([]byte(spec.PayloadJSON))
	packetSHA := hex.EncodeToString(sum[:])
	runAudit := spec.RunID
	if runAudit == "" {
		runAudit = "mcp-broker"
	}

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var trustZone string
		if err := tx.QueryRowContext(ctx, "SELECT trust_zone FROM peer_connectors WHERE connector_id = ?", spec.ConnectorID).Scan(&trustZone); err != nil {
			return fmt.Errorf("unknown connector %s: %w", spec.ConnectorID, err)
		}
		if trustZone == "external_cloud" && spec.SessionID != "" {
			var unconsented int
			if err := tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM space_members WHERE session_id = ? AND project_id = ? AND consent_external_ai = 0",
				spec.SessionID, spec.ProjectID,
			).Scan(&unconsented); err != nil {
				return err
			}
			if unconsented > 0 {
				return ErrConsentMissing
			}
		}
		var nullRun any
		if spec.RunID != "" {
			nullRun = spec.RunID
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO external_effects(
			   effect_id, project_id, run_id, run_id_audit, session_id_audit, connector_id,
			   target_kind, target_ref, effect_idempotency_key, canonical_req_sha256,
			   durable_payload_json, lease_owner, lease_expires_at, external_receipt_id, status, updated_at
			 ) VALUES (?, ?, ?, ?, ?, ?, 'peer_dispatch', ?, ?, ?, ?, 'core-writer', ?, NULL, 'prepared', ?)`,
			spec.EffectID, spec.ProjectID, nullRun, runAudit, spec.SessionID, spec.ConnectorID,
			spec.TargetPeerID, spec.IdempotencyKey, packetSHA, spec.PayloadJSON,
			time.Now().Unix()+120, time.Now().Unix(),
		)
		return err
	})
	return packetSHA, err
}

func (s *Store) CompleteEffect(ctx context.Context, effectID, receiptID string, ok bool) error {
	status := "confirmed"
	if !ok {
		status = "failed"
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// Recheck that effect was not canceled_before_dispatch by an egress downgrade or consent revocation!
		var curStatus string
		if err := tx.QueryRowContext(ctx, "SELECT status FROM external_effects WHERE effect_id = ?", effectID).Scan(&curStatus); err != nil {
			return err
		}
		if curStatus == "canceled_before_dispatch" {
			return errors.New("effect was canceled_before_dispatch prior to completion")
		}
		_, err := tx.ExecContext(ctx,
			"UPDATE external_effects SET status = ?, external_receipt_id = ?, updated_at = ? WHERE effect_id = ?",
			status, receiptID, time.Now().Unix(), effectID,
		)
		return err
	})
}

type UsageReport struct {
	DayUTC          string `json:"accounting_day_utc"`
	SettledMicroUSD int64  `json:"settled_micro_usd"`
	ReservedMicro   int64  `json:"reserved_micro_usd"`
	InputTokens     int64  `json:"input_tokens"`
	OutputTokens    int64  `json:"output_tokens"`
}

func (s *Store) GetUsageReport(ctx context.Context, projectID string) (UsageReport, error) {
	day := time.Now().UTC().Format("2006-01-02")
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
