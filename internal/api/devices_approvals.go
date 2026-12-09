package api

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/store"
)

func (s *Server) registerDeviceAndApprovalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/devices", s.handleListDevices)
	mux.HandleFunc("POST /api/v1/devices", s.handlePairDevice)
	mux.HandleFunc("DELETE /api/v1/devices/{device_id}", s.handleRevokeDevice)

	mux.HandleFunc("POST /api/v1/risk/evaluate", s.handleEvaluateRisk)
	mux.HandleFunc("GET /api/v1/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /api/v1/approvals", s.handleCreateApproval)
	mux.HandleFunc("POST /api/v1/approvals/{approval_id}/challenge", s.handleIssueChallenge)
	mux.HandleFunc("POST /api/v1/approvals/{approval_id}", s.handleDecideApproval)
	mux.HandleFunc("POST /api/v1/approvals/delegated", s.handleDelegatedApproval)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB().QueryContext(r.Context(),
		`SELECT device_id, principal_id, device_kind, device_label, biometric_capable, visual_diff_capable, status, paired_at
		   FROM paired_devices ORDER BY paired_at DESC`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	devices := []map[string]any{}
	for rows.Next() {
		var id, pid, kind, label, status string
		var bio, vis int
		var pairedAt int64
		if err := rows.Scan(&id, &pid, &kind, &label, &bio, &vis, &status, &pairedAt); err != nil {
			continue
		}
		devices = append(devices, map[string]any{
			"device_id":           id,
			"principal_id":        pid,
			"device_kind":         kind,
			"device_label":        label,
			"biometric_capable":   bio == 1,
			"visual_diff_capable": vis == 1,
			"status":              status,
			"paired_at":           pairedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handlePairDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceID          string `json:"device_id"`
		PrincipalID       string `json:"principal_id"`
		DeviceKind        string `json:"device_kind"`
		DeviceLabel       string `json:"device_label"`
		PublicKeyPEM      string `json:"public_key_pem"`
		BiometricCapable  bool   `json:"biometric_capable"`
		VisualDiffCapable bool   `json:"visual_diff_capable"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.PrincipalID == "" {
		body.PrincipalID = "human:owner"
	}
	if body.DeviceID == "" {
		body.DeviceID = fmt.Sprintf("dev-%d", time.Now().UnixNano())
	}
	if err := s.Store.PairDevice(r.Context(), store.DeviceRegistration{
		DeviceID:          body.DeviceID,
		PrincipalID:       body.PrincipalID,
		DeviceKind:        body.DeviceKind,
		DeviceLabel:       body.DeviceLabel,
		PublicKeyPEM:      body.PublicKeyPEM,
		BiometricCapable:  body.BiometricCapable,
		VisualDiffCapable: body.VisualDiffCapable,
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device_id": body.DeviceID, "status": "active"})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	devID := r.PathValue("device_id")
	if err := s.Store.RevokeDevice(r.Context(), devID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": devID, "status": "revoked"})
}

func (s *Server) handleEvaluateRisk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ActionScope      principal.ActionScope     `json:"action_scope"`
		SideEffectClass  principal.SideEffectClass `json:"side_effect_class"`
		TaintClass       principal.TaintClass      `json:"taint_class"`
		IsolatedWorktree bool                      `json:"isolated_worktree"`
		SensitiveTarget  bool                      `json:"sensitive_target"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	bps := principal.ComputeRiskBps(body.ActionScope, body.SideEffectClass, body.TaintClass, body.IsolatedWorktree, body.SensitiveTarget)
	writeJSON(w, http.StatusOK, map[string]any{
		"risk_score_bps":     bps,
		"auto_allow":         bps < 2500,
		"requires_biometric": bps >= 7500,
		"idle_expiry_sec":    principal.MaxIdleExpirySec(bps),
	})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB().QueryContext(r.Context(),
		`SELECT approval_id, project_id, action_scope, target_resource, risk_score_bps, status, COALESCE(auth_assurance,'')
		   FROM approvals WHERE project_id = ? ORDER BY idle_expires_at DESC`, s.ProjectID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		var id, pid, scope, target, status, assurance string
		var bps int
		if rows.Scan(&id, &pid, &scope, &target, &bps, &status, &assurance) == nil {
			list = append(list, map[string]any{
				"approval_id":     id,
				"project_id":      pid,
				"action_scope":    scope,
				"target_resource": target,
				"risk_score_bps":  bps,
				"status":          status,
				"auth_assurance":  assurance,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ApprovalID        string                    `json:"approval_id"`
		ProjectID         string                    `json:"project_id"`
		RunID             string                    `json:"run_id"`
		RequestedBy       string                    `json:"requested_by"`
		RequiredRole      string                    `json:"required_role"`
		ActionScope       principal.ActionScope     `json:"action_scope"`
		ToolName          string                    `json:"tool_name"`
		SideEffectClass   principal.SideEffectClass `json:"side_effect_class"`
		TaintSource       string                    `json:"taint_source"`
		TargetResource    string                    `json:"target_resource"`
		CanonicalArgsHash string                    `json:"canonical_args_hash"`
		CommandPreview    string                    `json:"command_preview"`
		RiskScoreBps      *int                      `json:"risk_score_bps,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ApprovalID == "" {
		body.ApprovalID = fmt.Sprintf("appr-%d", time.Now().UnixNano())
	}
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}
	if body.RequestedBy == "" {
		body.RequestedBy = "system:core"
	}
	if body.ActionScope == "" {
		body.ActionScope = principal.ScopeToolCall
	}
	if body.ToolName == "" {
		body.ToolName = string(body.ActionScope)
	}
	if body.SideEffectClass == "" {
		body.SideEffectClass = principal.EffectWriteExternal
	}
	if body.CanonicalArgsHash == "" {
		body.CanonicalArgsHash = "sha256:empty"
	}
	if body.CommandPreview == "" {
		body.CommandPreview = body.TargetResource
	}
	bps := principal.ComputeRiskBps(body.ActionScope, body.SideEffectClass, principal.TaintNone, false, false)
	if body.RiskScoreBps != nil {
		bps = *body.RiskScoreBps
	}
	if err := s.Store.CreatePendingApproval(r.Context(), store.PendingApprovalReq{
		ApprovalID:        body.ApprovalID,
		ProjectID:         body.ProjectID,
		RunID:             body.RunID,
		RequestedBy:       body.RequestedBy,
		RequiredRole:      body.RequiredRole,
		ActionScope:       body.ActionScope,
		ToolName:          body.ToolName,
		SideEffectClass:   body.SideEffectClass,
		TaintSource:       body.TaintSource,
		TargetResource:    body.TargetResource,
		CanonicalArgsHash: body.CanonicalArgsHash,
		CommandPreview:    body.CommandPreview,
		RiskScoreBps:      bps,
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"approval_id":    body.ApprovalID,
		"risk_score_bps": bps,
		"status":         "pending",
	})
}

func (s *Server) handleIssueChallenge(w http.ResponseWriter, r *http.Request) {
	apprID := r.PathValue("approval_id")
	var body struct {
		ChallengeID string `json:"challenge_id"`
		DeviceID    string `json:"device_id"`
		TTLSec      int64  `json:"ttl_sec"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ChallengeID == "" {
		body.ChallengeID = fmt.Sprintf("chal-%d", time.Now().UnixNano())
	}
	cp, err := s.Store.IssueChallenge(r.Context(), body.ChallengeID, apprID, body.DeviceID, body.TTLSec)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"challenge":       cp,
		"signing_message": string(cp.SigningMessage()),
	})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	apprID := r.PathValue("approval_id")
	var body struct {
		Decision      string `json:"decision"` // "approved" | "rejected"
		DecidedBy     string `json:"decided_by"`
		DeviceID      string `json:"device_id"`
		ChallengeID   string `json:"challenge_id"`
		AuthAssurance string `json:"auth_assurance"` // "session_token" | "hardware_biometric" | "hardware_biometric_visual_diff"
		SignatureHex  string `json:"signature_hex,omitempty"`
		SignatureB64  string `json:"signature_b64,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.DecidedBy == "" {
		body.DecidedBy = "human:owner"
	}
	if body.Decision == "rejected" {
		err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
			_, e := tx.ExecContext(r.Context(),
				"UPDATE approvals SET status = 'rejected', decided_by_principal = ?, decided_at = ? WHERE approval_id = ? AND status = 'pending'",
				body.DecidedBy, time.Now().Unix(), apprID,
			)
			return e
		})
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approval_id": apprID, "status": "rejected"})
		return
	}

	// Standard `< 7500 bps` session_token approval path (SQLite `approvals_human_role_guard_upd` still rejects if risk >= 7500!)
	if body.AuthAssurance == "session_token" && body.SignatureHex == "" && body.SignatureB64 == "" {
		err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
			res, e := tx.ExecContext(r.Context(),
				`UPDATE approvals
				    SET status = 'approved', auth_assurance = 'session_token',
				        decided_by_principal = ?, decided_at = ?
				  WHERE approval_id = ? AND status = 'pending'`,
				body.DecidedBy, time.Now().Unix(), apprID,
			)
			if e != nil {
				return e
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("approval %s not pending", apprID)
			}
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approval_id": apprID, "status": "approved", "auth_assurance": "session_token"})
		return
	}

	var sig []byte
	var err error
	if body.SignatureHex != "" {
		sig, err = hex.DecodeString(strings.TrimSpace(body.SignatureHex))
	} else if body.SignatureB64 != "" {
		sig, err = base64.StdEncoding.DecodeString(strings.TrimSpace(body.SignatureB64))
	}
	if err != nil || len(sig) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid signature_hex or signature_b64 required"})
		return
	}
	if body.AuthAssurance == "" {
		body.AuthAssurance = "hardware_biometric"
	}
	if err := s.Store.ApproveWithSignature(r.Context(), apprID, body.DecidedBy, body.DeviceID, body.ChallengeID, body.AuthAssurance, sig); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approval_id":    apprID,
		"status":         "approved",
		"auth_assurance": body.AuthAssurance,
	})
}

// CanAutoApproveViaPlaybook mirrors LeanRein.ApprovalAcl.canAutoApproveViaPlaybook.
func CanAutoApproveViaPlaybook(enabled bool, taint principal.TaintClass, scope principal.ActionScope) bool {
	if !enabled || taint == principal.TaintExternal {
		return false
	}
	switch scope {
	case principal.ScopeSCMMerge, principal.ScopeSCMRelease, principal.ScopeTrustCoreOverride:
		return false
	default:
		return true
	}
}

func (s *Server) handleDelegatedApproval(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode            string                `json:"mode"` // "playbook" | "merge_policy"
		PlaybookEnabled bool                  `json:"playbook_enabled"`
		TaintClass      principal.TaintClass  `json:"taint_class"`
		ActionScope     principal.ActionScope `json:"action_scope"`
		ProjectID       string                `json:"project_id"`
		RunID           string                `json:"run_id"`
		MergePolicyID   string                `json:"merge_policy_id"`
		TargetResource  string                `json:"target_resource"`
		DecidedBy       string                `json:"decided_by"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Mode == "playbook" || body.MergePolicyID == "" {
		allowed := CanAutoApproveViaPlaybook(body.PlaybookEnabled, body.TaintClass, body.ActionScope)
		if !allowed {
			writeJSON(w, http.StatusConflict, map[string]any{
				"allowed": false,
				"error":   "playbook auto-approval blocked by external taint or protected scope",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"allowed": true})
		return
	}

	// SQLite `approvals_human_role_guard_ins` enforces delegated merge_policy rules
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}
	if body.DecidedBy == "" {
		body.DecidedBy = "human:owner"
	}
	apprID := fmt.Sprintf("appr-del-%d", time.Now().UnixNano())
	now := time.Now().Unix()
	var nullRun any
	runAudit := "delegated"
	if body.RunID != "" {
		nullRun = body.RunID
		runAudit = body.RunID
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO approvals(
			   approval_id, project_id, run_id, run_id_audit, event_id, requested_by_principal,
			   required_role, action_scope, decision_mode, merge_policy_id, connector_id,
			   tool_name, side_effect_class, taint_source_summary, target_resource,
			   canonical_args_hash, command_preview, risk_score_bps, idle_expires_at, hard_expires_at,
			   status, auth_assurance, decided_by_principal, decided_at
			 ) VALUES (?, ?, ?, ?, NULL, 'system:core', 'owner', ?, 'delegated_policy', ?, NULL, ?, 'write_external', NULL, ?, 'sha256:del', ?, 7500, ?, ?, 'approved', 'delegated_policy', ?, ?)`,
			apprID, body.ProjectID, nullRun, runAudit, string(body.ActionScope), body.MergePolicyID,
			string(body.ActionScope), body.TargetResource, body.TargetResource, now+900, now+3600, body.DecidedBy, now,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"allowed": true, "approval_id": apprID})
}
