package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
)

type DeviceRegistration struct {
	DeviceID          string
	PrincipalID       string
	DeviceKind        string // biometric_wearable | smartphone_pwa | desktop_cli | web_browser
	DeviceLabel       string
	PublicKeyPEM      string
	BiometricCapable  bool
	VisualDiffCapable bool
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
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO paired_devices(
			   device_id, principal_id, device_kind, device_label, public_key_pem,
			   biometric_capable, visual_diff_capable, status, paired_at, revoked_at
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL)`,
			d.DeviceID, d.PrincipalID, d.DeviceKind, d.DeviceLabel, d.PublicKeyPEM,
			bio, vis, time.Now().Unix(),
		)
		return err
	})
}

func (s *Store) RevokeDevice(ctx context.Context, deviceID string) error {
	now := time.Now().Unix()
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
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
}

func (s *Store) CreatePendingApproval(ctx context.Context, r PendingApprovalReq) error {
	now := time.Now().Unix()
	idleExp := now + principal.MaxIdleExpirySec(r.RiskScoreBps)
	hardExp := now + 86400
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
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO approvals(
			   approval_id, project_id, run_id, run_id_audit, event_id, requested_by_principal,
			   required_role, action_scope, decision_mode, merge_policy_id, connector_id,
			   tool_name, side_effect_class, taint_source_summary, target_resource,
			   canonical_args_hash, command_preview, risk_score_bps, idle_expires_at, hard_expires_at,
			   status
			 ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, 'interactive', NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
			r.ApprovalID, r.ProjectID, nullRun, runAudit, r.RequestedBy,
			r.RequiredRole, string(r.ActionScope), r.ToolName, string(r.SideEffectClass),
			r.TaintSource, r.TargetResource, r.CanonicalArgsHash, r.CommandPreview,
			r.RiskScoreBps, idleExp, hardExp,
		)
		return err
	})
}

type ChallengePayload struct {
	ChallengeID       string `json:"challenge_id"`
	ProjectID         string `json:"project_id"`
	DeviceID          string `json:"device_id"`
	ActionScope       string `json:"action_scope"`
	TargetResource    string `json:"target_resource"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	SummarySHA256     string `json:"summary_sha256"`
	ExpiresAt         int64  `json:"expires_at"`
}

// SigningMessage returns the exact canonical byte payload signed by a paired WebAuthn / Ed25519 device.
func (c ChallengePayload) SigningMessage() []byte {
	msg := fmt.Sprintf("leanrein-approval-v1|%s|%s|%s|%s|%s|%s",
		c.ChallengeID, c.ProjectID, c.ActionScope, c.TargetResource, c.CanonicalArgsHash, c.SummarySHA256)
	return []byte(msg)
}

func (s *Store) IssueChallenge(ctx context.Context, challengeID, approvalID, deviceID string, ttlSec int64) (ChallengePayload, error) {
	if ttlSec <= 0 || ttlSec > 300 {
		ttlSec = 180
	}
	var cp ChallengePayload
	now := time.Now().Unix()
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var preview string
		err := tx.QueryRowContext(ctx,
			`SELECT project_id, action_scope, target_resource, canonical_args_hash, command_preview
			   FROM approvals WHERE approval_id = ? AND status = 'pending'`,
			approvalID,
		).Scan(&cp.ProjectID, &cp.ActionScope, &cp.TargetResource, &cp.CanonicalArgsHash, &preview)
		if err != nil {
			return fmt.Errorf("pending approval %s not found: %w", approvalID, err)
		}
		sum := sha256.Sum256([]byte(preview))
		cp.ChallengeID = challengeID
		cp.DeviceID = deviceID
		cp.SummarySHA256 = hex.EncodeToString(sum[:])
		cp.ExpiresAt = now + ttlSec

		_, err = tx.ExecContext(ctx,
			`INSERT INTO approval_challenges(
			   challenge_id, project_id, device_id, action_scope, target_resource,
			   canonical_args_hash, summary_sha256, issued_at, expires_at, consumed_by_approval_id
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			cp.ChallengeID, cp.ProjectID, cp.DeviceID, cp.ActionScope,
			cp.TargetResource, cp.CanonicalArgsHash, cp.SummarySHA256, now, cp.ExpiresAt,
		)
		return err
	})
	return cp, err
}

// ApproveWithSignature cryptographically verifies the device signature over the 1-time
// challenge and commits the approval inside a single SQLite Tx where `approvals_human_role_guard_upd`
// enforces role, active device, visual-diff capability, and 1-time challenge consumption.
func (s *Store) ApproveWithSignature(ctx context.Context, approvalID, decidedBy, deviceID, challengeID, assurance string, signature []byte) error {
	if len(signature) == 0 {
		return errors.New("missing cryptographic device signature")
	}
	now := time.Now().Unix()
	proofHash := sha256.Sum256(signature)
	proofHex := hex.EncodeToString(proofHash[:])

	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var pubPEM, devStatus string
		err := tx.QueryRowContext(ctx,
			"SELECT public_key_pem, status FROM paired_devices WHERE device_id = ?",
			deviceID,
		).Scan(&pubPEM, &devStatus)
		if err != nil {
			return fmt.Errorf("device %s lookup failed: %w", deviceID, err)
		}
		if devStatus != "active" {
			return fmt.Errorf("device %s is %s", deviceID, devStatus)
		}

		var cp ChallengePayload
		cp.ChallengeID = challengeID
		cp.DeviceID = deviceID
		err = tx.QueryRowContext(ctx,
			`SELECT project_id, action_scope, target_resource, canonical_args_hash, summary_sha256, expires_at
			   FROM approval_challenges WHERE challenge_id = ? AND device_id = ?`,
			challengeID, deviceID,
		).Scan(&cp.ProjectID, &cp.ActionScope, &cp.TargetResource, &cp.CanonicalArgsHash, &cp.SummarySHA256, &cp.ExpiresAt)
		if err != nil {
			return fmt.Errorf("challenge %s lookup failed: %w", challengeID, err)
		}

		pubKey, err := parseDevicePublicKey(pubPEM)
		if err != nil {
			return err
		}
		if err := verifySignature(pubKey, cp.SigningMessage(), signature); err != nil {
			return fmt.Errorf("cryptographic signature verification failed: %w", err)
		}

		_, err = tx.ExecContext(ctx,
			`UPDATE approvals
			    SET status = 'approved',
			        approved_via_device_id = ?,
			        challenge_id = ?,
			        assurance_proof_sha256 = ?,
			        auth_assurance = ?,
			        decided_by_principal = ?,
			        decided_at = ?
			  WHERE approval_id = ? AND status = 'pending'`,
			deviceID, challengeID, proofHex, assurance, decidedBy, now, approvalID,
		)
		return err
	})
}

func parseDevicePublicKey(pemStr string) (any, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("PEM decode failed")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

func verifySignature(pub any, msg, sig []byte) error {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 signature mismatch")
		}
		return nil
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("ecdsa ASN.1 signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}
