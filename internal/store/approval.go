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
	"github.com/tjm8874/LeanRein/internal/principal"
)

var (
	ErrApprovalNotPending = errors.New("approval is no longer pending")
	ErrApprovalExpired    = errors.New("approval idle or hard deadline expired")
	ErrChallengeConsumed  = errors.New("approval challenge expired, mismatched, or already consumed")
	ErrWebAuthnUVRequired = errors.New("high-risk approval requires W3C WebAuthn assertion with UV=1 and UP=1")
	ErrNonCanonicalECDSA  = errors.New("non-canonical or malleable high-S ECDSA signature rejected")
)

type DeviceRegistration struct {
	DeviceID          string
	PrincipalID       string
	DeviceKind        string
	DeviceLabel       string
	PublicKeyPEM      string
	BiometricCapable  bool
	VisualDiffCapable bool
}

func (s *Store) nowUnix() int64 { return s.Now().Unix() }

// Now shares the injected ledger clock with outbox handlers.
func (s *Store) Now() time.Time {
	if s.NowFunc != nil {
		return s.NowFunc()
	}
	return time.Now()
}

func (s *Store) PairDevice(ctx context.Context, d DeviceRegistration) error {
	if _, err := parseDevicePublicKey(d.PublicKeyPEM); err != nil {
		return fmt.Errorf("invalid device public_key_pem: %w", err)
	}
	bio, vis := 0, 0
	if d.BiometricCapable {
		bio = 1
	}
	if d.VisualDiffCapable {
		vis = 1
	}
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var principalKind string
		_ = tx.QueryRowContext(ctx, "SELECT principal_kind FROM principals WHERE principal_id = ?", d.PrincipalID).Scan(&principalKind)
		if !policy.CanPairDevice(principalKind, d.DeviceKind, d.VisualDiffCapable) {
			return fmt.Errorf("paired_devices requires human principal and forbids biometric_wearable visual_diff_capable=1")
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO paired_devices(
			   device_id, principal_id, device_kind, device_label, public_key_pem,
			   biometric_capable, visual_diff_capable, last_sign_count, status, paired_at, revoked_at
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'active', ?, NULL)`,
			d.DeviceID, d.PrincipalID, d.DeviceKind, d.DeviceLabel, d.PublicKeyPEM,
			bio, vis, now,
		)
		return err
	})
}

func (s *Store) RevokeDevice(ctx context.Context, deviceID string) error {
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		if err := tx.QueryRowContext(ctx,
			"SELECT status FROM paired_devices WHERE device_id = ?", deviceID,
		).Scan(&curStatus); err != nil {
			return fmt.Errorf("device %s not found: %w", deviceID, err)
		}
		if policy.IsTerminalPairedDeviceStatus(curStatus) || !policy.CanTransitionPairedDeviceStatus(curStatus, "revoked") {
			return fmt.Errorf("device %s cannot transition %s -> revoked", deviceID, curStatus)
		}
		_, err := tx.ExecContext(ctx,
			"UPDATE paired_devices SET status = 'revoked', revoked_at = ? WHERE device_id = ?",
			now, deviceID,
		)
		return err
	})
}

type PendingApprovalReq struct {
	ApprovalID        string
	ProjectID         string
	RunID             string
	RequestedBy       string
	RequiredRole      string
	ActionScope       principal.ActionScope
	ToolName          string
	SideEffectClass   principal.SideEffectClass
	TaintSource       string
	TargetResource    string
	CanonicalArgsHash string
	CommandPreview    string
	RiskScoreBps      int
	IdleTTLOverride   int64
}

func SummaryDigestHex(preview string) string {
	sum := sha256.Sum256([]byte(preview))
	return hex.EncodeToString(sum[:])
}

func (s *Store) CreatePendingApproval(ctx context.Context, r PendingApprovalReq) error {
	now := s.nowUnix()
	idleTTL := principal.MaxIdleExpirySec(r.RiskScoreBps)
	if r.IdleTTLOverride > 0 && r.IdleTTLOverride < idleTTL {
		idleTTL = r.IdleTTLOverride
	}
	idleExp := now + idleTTL
	hardExp := now + policy.ApprovalHardTTLMaxSec
	if hardExp < idleExp {
		hardExp = idleExp
	}
	runAudit := r.RunID
	if runAudit == "" {
		runAudit = "manual"
	}
	var nullRun any
	if r.RunID != "" {
		nullRun = r.RunID
	}
	if r.RequiredRole == "" {
		r.RequiredRole = "owner"
	}
	summaryHex := SummaryDigestHex(r.CommandPreview)
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO approvals(
			   approval_id, project_id, run_id, run_id_audit, event_id, requested_by_principal,
			   required_role, action_scope, decision_mode, merge_policy_id, connector_id,
			   tool_name, side_effect_class, taint_source_summary, target_resource,
			   canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at,
			   status
			 ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, 'interactive', NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
			r.ApprovalID, r.ProjectID, nullRun, runAudit, r.RequestedBy,
			r.RequiredRole, string(r.ActionScope), r.ToolName, string(r.SideEffectClass),
			r.TaintSource, r.TargetResource, r.CanonicalArgsHash, r.CommandPreview, summaryHex,
			r.RiskScoreBps, idleExp, hardExp,
		)
		return err
	})
}

type ChallengePayload struct {
	ChallengeID       string `json:"challenge_id"`
	TargetApprovalID  string `json:"target_approval_id"`
	ProjectID         string `json:"project_id"`
	DeviceID          string `json:"device_id"`
	ActionScope       string `json:"action_scope"`
	TargetResource    string `json:"target_resource"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	SummarySHA256     string `json:"summary_sha256"`
	ExpiresAt         int64  `json:"expires_at"`
}

func (c ChallengePayload) SigningMessage() []byte {
	msg := fmt.Sprintf("leanrein-approval-v2|%s|%s|%s|%s|%s|%s|%s",
		c.ChallengeID, c.TargetApprovalID, c.ProjectID, c.ActionScope, c.TargetResource, c.CanonicalArgsHash, c.SummarySHA256)
	return []byte(msg)
}

func (s *Store) IssueChallenge(ctx context.Context, challengeID, approvalID, deviceID string, ttlSec int64) (ChallengePayload, error) {
	if ttlSec <= 0 || ttlSec > policy.MaxChallengeTTLSec {
		ttlSec = policy.DefaultChallengeTTLSec
	}
	var cp ChallengePayload
	now := s.nowUnix()
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var idleExp, hardExp int64
		var status string
		err := tx.QueryRowContext(ctx,
			`SELECT project_id, action_scope, target_resource, canonical_args_hash, summary_sha256, idle_expires_at, hard_expires_at, status
			   FROM approvals WHERE approval_id = ?`,
			approvalID,
		).Scan(&cp.ProjectID, &cp.ActionScope, &cp.TargetResource, &cp.CanonicalArgsHash, &cp.SummarySHA256, &idleExp, &hardExp, &status)
		if err != nil {
			return fmt.Errorf("approval %s not found: %w", approvalID, err)
		}
		if status != "pending" {
			return fmt.Errorf("%w: status=%s", ErrApprovalNotPending, status)
		}
		// Reject challenge issuance for unknown, revoked, or unauthorized devices (#47-5)
		var devOwner, devStatus string
		if err := tx.QueryRowContext(ctx,
			"SELECT principal_id, status FROM paired_devices WHERE device_id = ?", deviceID,
		).Scan(&devOwner, &devStatus); err != nil {
			return fmt.Errorf("device %s not found: %w", deviceID, err)
		}
		if !policy.IsPairedDeviceActive(devStatus) {
			return fmt.Errorf("device %s is not active (status=%s)", deviceID, devStatus)
		}
		var memberCnt int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM project_members
			  WHERE project_id = ? AND principal_id = ? AND role IN ('owner','admin','member','reviewer')`,
			cp.ProjectID, devOwner,
		).Scan(&memberCnt); err != nil || memberCnt == 0 {
			return fmt.Errorf("device owner %s lacks active role in project %s", devOwner, cp.ProjectID)
		}
		if now > idleExp || now > hardExp {
			return fmt.Errorf("%w: now=%d idle=%d hard=%d", ErrApprovalExpired, now, idleExp, hardExp)
		}
		exp := now + ttlSec
		if idleExp < exp {
			exp = idleExp
		}
		if hardExp < exp {
			exp = hardExp
		}
		if exp <= now {
			return ErrApprovalExpired
		}
		cp.ChallengeID = challengeID
		cp.TargetApprovalID = approvalID
		cp.DeviceID = deviceID
		cp.ExpiresAt = exp

		_, err = tx.ExecContext(ctx,
			`INSERT INTO approval_challenges(
			   challenge_id, target_approval_id, project_id, device_id, action_scope, target_resource,
			   canonical_args_hash, summary_sha256, issued_at, expires_at, consumed_by_approval_id
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			cp.ChallengeID, cp.TargetApprovalID, cp.ProjectID, cp.DeviceID, cp.ActionScope,
			cp.TargetResource, cp.CanonicalArgsHash, cp.SummarySHA256, now, cp.ExpiresAt,
		)
		return err
	})
	return cp, err
}

func (s *Store) DecideApprovalRejected(ctx context.Context, approvalID, decidedBy string) error {
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var status string
		var idleExp, hardExp int64
		if err := tx.QueryRowContext(ctx,
			"SELECT status, idle_expires_at, hard_expires_at FROM approvals WHERE approval_id = ?", approvalID,
		).Scan(&status, &idleExp, &hardExp); err != nil {
			return err
		}
		if !policy.CanTransitionApprovalStatus(status, "rejected") {
			return fmt.Errorf("%w (current=%s)", ErrApprovalNotPending, status)
		}
		if now > idleExp || now > hardExp {
			return ErrApprovalExpired
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE approvals SET status = 'rejected', decided_by_principal = ?, decided_at = ?
			  WHERE approval_id = ? AND status = 'pending' AND ? <= idle_expires_at AND ? <= hard_expires_at`,
			decidedBy, now, approvalID, now, now,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrApprovalNotPending
		}
		return nil
	})
}

func (s *Store) ApproveWithSessionToken(ctx context.Context, approvalID, authenticatedPrincipal string) error {
	now := s.nowUnix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var status, scope string
		var riskBps int
		var idleExp, hardExp int64
		if err := tx.QueryRowContext(ctx,
			"SELECT status, action_scope, risk_score_bps, idle_expires_at, hard_expires_at FROM approvals WHERE approval_id = ?", approvalID,
		).Scan(&status, &scope, &riskBps, &idleExp, &hardExp); err != nil {
			return err
		}
		if !policy.CanTransitionApprovalStatus(status, "approved") {
			return fmt.Errorf("%w (current=%s)", ErrApprovalNotPending, status)
		}
		if !policy.CanApproveWithSessionToken(riskBps, scope) {
			return ErrWebAuthnUVRequired
		}
		if now > idleExp || now > hardExp {
			return ErrApprovalExpired
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE approvals
			    SET status = 'approved', auth_assurance = 'session_token',
			        decided_by_principal = ?, decided_at = ?
			  WHERE approval_id = ? AND status = 'pending' AND ? <= idle_expires_at AND ? <= hard_expires_at`,
			authenticatedPrincipal, now, approvalID, now, now,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrApprovalNotPending
		}
		return nil
	})
}

func (s *Store) ApproveWithDeviceProof(ctx context.Context, approvalID, decidedBy, deviceID, challengeID string, rawSignature []byte, webauthn *WebAuthnAssertion) (string, error) {
	if len(rawSignature) == 0 && (webauthn == nil || len(webauthn.Signature) == 0) {
		return "", errors.New("missing cryptographic signature or WebAuthn assertion")
	}
	now := s.nowUnix()
	var derivedAssurance string

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var pubPEM, devStatus, devOwner, devKind string
		var bioCap, visCap int
		var lastSignCount uint32
		if err := tx.QueryRowContext(ctx,
			`SELECT principal_id, device_kind, public_key_pem, status, biometric_capable, visual_diff_capable, last_sign_count
			   FROM paired_devices WHERE device_id = ?`,
			deviceID,
		).Scan(&devOwner, &devKind, &pubPEM, &devStatus, &bioCap, &visCap, &lastSignCount); err != nil {
			return fmt.Errorf("device %s lookup failed: %w", deviceID, err)
		}
		if !policy.IsPairedDeviceActive(devStatus) {
			return fmt.Errorf("device %s is %s", deviceID, devStatus)
		}
		if decidedBy == "" {
			decidedBy = devOwner
		} else if decidedBy != devOwner {
			return fmt.Errorf("device %s belongs to %s, not %s", deviceID, devOwner, decidedBy)
		}

		var apprStatus, apprScope, apprProj, apprTarget, apprArgs, apprSum string
		var idleExp, hardExp int64
		var riskBps int
		if err := tx.QueryRowContext(ctx,
			`SELECT project_id, action_scope, target_resource, canonical_args_hash, summary_sha256,
			        risk_score_bps, idle_expires_at, hard_expires_at, status
			   FROM approvals WHERE approval_id = ?`,
			approvalID,
		).Scan(&apprProj, &apprScope, &apprTarget, &apprArgs, &apprSum, &riskBps, &idleExp, &hardExp, &apprStatus); err != nil {
			return fmt.Errorf("approval %s lookup failed: %w", approvalID, err)
		}
		if !policy.CanTransitionApprovalStatus(apprStatus, "approved") {
			return fmt.Errorf("%w (current=%s)", ErrApprovalNotPending, apprStatus)
		}
		if now > idleExp || now > hardExp {
			return ErrApprovalExpired
		}

		var cp ChallengePayload
		var consumed sql.NullString
		cp.ChallengeID = challengeID
		cp.DeviceID = deviceID
		if err := tx.QueryRowContext(ctx,
			`SELECT target_approval_id, project_id, action_scope, target_resource, canonical_args_hash, summary_sha256, expires_at, consumed_by_approval_id
			   FROM approval_challenges WHERE challenge_id = ? AND device_id = ?`,
			challengeID, deviceID,
		).Scan(&cp.TargetApprovalID, &cp.ProjectID, &cp.ActionScope, &cp.TargetResource, &cp.CanonicalArgsHash, &cp.SummarySHA256, &cp.ExpiresAt, &consumed); err != nil {
			return fmt.Errorf("%w: %v", ErrChallengeConsumed, err)
		}
		if consumed.Valid || now > cp.ExpiresAt {
			return ErrChallengeConsumed
		}
		if cp.TargetApprovalID != approvalID || cp.ProjectID != apprProj || cp.ActionScope != apprScope ||
			cp.TargetResource != apprTarget || cp.CanonicalArgsHash != apprArgs || cp.SummarySHA256 != apprSum {
			return fmt.Errorf("%w: challenge attributes do not match target approval %s", ErrChallengeConsumed, approvalID)
		}

		// (#106) Pre-check human & role guard via machine-verified policy.CanDecideApprovalRole
		var pKind, mRole, reqRole string
		if err := tx.QueryRowContext(ctx, "SELECT principal_kind FROM principals WHERE principal_id = ?", decidedBy).Scan(&pKind); err != nil {
			return fmt.Errorf("decider principal %s lookup failed: %w", decidedBy, err)
		}
		if err := tx.QueryRowContext(ctx, "SELECT required_role FROM approvals WHERE approval_id = ?", approvalID).Scan(&reqRole); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT role FROM project_members WHERE project_id = ? AND principal_id = ?", apprProj, decidedBy).Scan(&mRole); err != nil {
			return fmt.Errorf("decider %s is not a member of project %s", decidedBy, apprProj)
		}
		if !policy.CanDecideApprovalRole(pKind, mRole, reqRole, apprScope) {
			return fmt.Errorf("principal %s (kind=%s, role=%s) cannot approve scope=%s required_role=%s", decidedBy, pKind, mRole, apprScope, reqRole)
		}

		pubKey, err := parseDevicePublicKey(pubPEM)
		if err != nil {
			return err
		}

		var proofInput []byte
		if webauthn != nil {
			if apprScope == string(principal.ScopeTrustCoreOverride) && webauthn.ExpectedDiffSHA == "" {
				if idx := strings.LastIndex(apprArgs, ":"); idx > 0 && idx+1 < len(apprArgs) {
					webauthn.ExpectedDiffSHA = apprArgs[idx+1:]
				}
			}
			newCount, verifyErr := verifyWebAuthnUVAssertion(pubKey, cp.SigningMessage(), apprScope, apprSum, lastSignCount, webauthn)
			if verifyErr != nil {
				return verifyErr
			}
			if bioCap != 1 {
				return fmt.Errorf("%w: paired device %s is not enrolled as biometric_capable", ErrWebAuthnUVRequired, deviceID)
			}
			if apprScope == string(principal.ScopeTrustCoreOverride) {
				// (#57, #107) Derive hardware attestation strictly from enrolled device_kind + capabilities
				// (biometric_wearable / smartphone_pwa, never desktop_cli/web_browser software keys)
				// and pass the real authenticatorData UV bit to policy.VerifyHardwareBiometricAssurance.
				wantDiff := apprSum
				if webauthn.ExpectedDiffSHA != "" {
					wantDiff = webauthn.ExpectedDiffSHA
				}
				enrolledHardware := policy.IsHardwareBiometricDeviceKind(devKind, bioCap == 1, visCap == 1)
				uvBit := len(webauthn.AuthenticatorData) >= 33 && (webauthn.AuthenticatorData[32]&0x04) != 0
				if !policy.VerifyHardwareBiometricAssurance(enrolledHardware, uvBit) ||
					webauthn.DisplayedDiffSHA == "" || webauthn.DisplayedDiffSHA != wantDiff {
					return fmt.Errorf("%w: trust_core_override requires enrolled hardware biometric device (biometric_wearable/smartphone_pwa), UV=1, visual_diff_capable=1, and exact displayed_diff_sha256", ErrWebAuthnUVRequired)
				}
				derivedAssurance = "hardware_biometric_visual_diff"
			} else {
				derivedAssurance = "hardware_biometric"
			}
			if newCount > lastSignCount {
				if _, err := tx.ExecContext(ctx, "UPDATE paired_devices SET last_sign_count = ? WHERE device_id = ?", newCount, deviceID); err != nil {
					return err
				}
			}
			proofInput = append(append([]byte(cp.ChallengeID+"|"), webauthn.AuthenticatorData...), webauthn.ClientDataJSON...)
		} else {
			if err := verifySignature(pubKey, cp.SigningMessage(), rawSignature); err != nil {
				return fmt.Errorf("cryptographic signature verification failed: %w", err)
			}
			if !policy.CanApproveWithDeviceKey(riskBps, apprScope) {
				return ErrWebAuthnUVRequired
			}
			derivedAssurance = "device_key"
			proofInput = append([]byte(cp.ChallengeID+"|"+pubPEM+"|"), cp.SigningMessage()...)
		}

		proofSum := sha256.Sum256(proofInput)
		proofHex := hex.EncodeToString(proofSum[:])
		if len(proofHex) < policy.MinAssuranceProofLen || !policy.CanAuthorizeApprovalInteractive(
			"approved", "interactive", apprScope, derivedAssurance, riskBps,
			true, bioCap == 1, visCap == 1, len(proofHex), true,
		) {
			return ErrWebAuthnUVRequired
		}

		cRes, err := tx.ExecContext(ctx,
			"UPDATE approval_challenges SET consumed_by_approval_id = ? WHERE challenge_id = ? AND consumed_by_approval_id IS NULL",
			approvalID, challengeID,
		)
		if err != nil {
			return err
		}
		if cn, _ := cRes.RowsAffected(); cn != 1 {
			return ErrChallengeConsumed
		}

		uRes, err := tx.ExecContext(ctx,
			`UPDATE approvals
			    SET status = 'approved',
			        approved_via_device_id = ?,
			        challenge_id = ?,
			        assurance_proof_sha256 = ?,
			        auth_assurance = ?,
			        decided_by_principal = ?,
			        decided_at = ?
			  WHERE approval_id = ? AND status = 'pending' AND ? <= idle_expires_at AND ? <= hard_expires_at`,
			deviceID, challengeID, proofHex, derivedAssurance, decidedBy, now, approvalID, now, now,
		)
		if err != nil {
			return err
		}
		if un, _ := uRes.RowsAffected(); un != 1 {
			return ErrApprovalNotPending
		}
		return nil
	})
	return derivedAssurance, err
}
