package api

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/store"
)

func (s *Server) registerDeviceAndApprovalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/devices", s.handleListDevices)
	mux.HandleFunc("POST /api/v1/devices/enroll", s.handleIssueEnrollmentCode)
	mux.HandleFunc("POST /api/v1/devices", s.handlePairDevice)
	mux.HandleFunc("DELETE /api/v1/devices/{device_id}", s.handleRevokeDevice)

	mux.HandleFunc("POST /api/v1/risk/evaluate", s.handleEvaluateRisk)
	mux.HandleFunc("GET /api/v1/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /api/v1/approvals", s.handleCreateApproval)
	mux.HandleFunc("POST /api/v1/approvals/{approval_id}/challenge", s.handleIssueChallenge)
	mux.HandleFunc("POST /api/v1/approvals/{approval_id}", s.handleDecideApproval)
	mux.HandleFunc("POST /api/v1/approvals/delegated", s.handleDelegatedApproval)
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
	if body.ActionScope == "" {
		body.ActionScope = principal.ScopeToolCall
	}
	if body.SideEffectClass == "" {
		body.SideEffectClass = principal.EffectRead
	}
	if body.TaintClass == "" {
		body.TaintClass = principal.TaintNone
	}
	if _, err := principal.ParseActionScope(string(body.ActionScope)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if _, err := principal.ParseSideEffectClass(string(body.SideEffectClass)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if _, err := principal.ParseTaintClass(string(body.TaintClass)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	bps := principal.ComputeRiskBps(body.ActionScope, body.SideEffectClass, body.TaintClass, body.IsolatedWorktree, body.SensitiveTarget)
	writeJSON(w, http.StatusOK, map[string]any{
		"risk_score_bps":     bps,
		"auto_allow":         bps < policy.AutoAllowMaxBps,
		"requires_biometric": bps >= policy.HighRiskBiometricBps,
		"idle_expiry_sec":    principal.MaxIdleExpirySec(bps),
	})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB().QueryContext(r.Context(),
		`SELECT approval_id, project_id, action_scope, target_resource, summary_sha256, risk_score_bps, status, COALESCE(auth_assurance,''), COALESCE(run_id,''), MIN(idle_expires_at,hard_expires_at), canonical_args_hash
		   FROM approvals WHERE project_id = ? ORDER BY idle_expires_at DESC`, s.ProjectID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		var id, pid, scope, target, sumSHA, status, assurance string
		var runID, digest string
		var expiry int64
		var bps int
		if rows.Scan(&id, &pid, &scope, &target, &sumSHA, &bps, &status, &assurance, &runID, &expiry, &digest) == nil {
			list = append(list, map[string]any{
				"approval_id":         id,
				"project_id":          pid,
				"action_scope":        scope,
				"target_resource":     target,
				"summary_sha256":      sumSHA,
				"risk_score_bps":      bps,
				"status":              status,
				"auth_assurance":      assurance,
				"run_id":              runID,
				"expires_at":          expiry,
				"canonical_args_hash": digest,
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
		IdleTTLOverride   int64                     `json:"idle_ttl_sec,omitempty"`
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
	if _, err := principal.ParseActionScope(string(body.ActionScope)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if _, err := principal.ParseSideEffectClass(string(body.SideEffectClass)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.CanonicalArgsHash == "" {
		body.CanonicalArgsHash = "sha256:empty"
	}
	if body.CommandPreview == "" {
		body.CommandPreview = body.TargetResource
	}

	actualTaint := principal.TaintNone
	isolatedWT := false
	if body.RunID != "" {
		var dbTaint string
		var dbWT sql.NullString
		if err := s.Store.DB().QueryRowContext(r.Context(),
			"SELECT taint_class, worktree_path FROM runs WHERE run_id = ?", body.RunID,
		).Scan(&dbTaint, &dbWT); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "referenced run_id not found"})
			return
		}
		actualTaint = principal.TaintClass(dbTaint)
		isolatedWT = dbWT.Valid && strings.TrimSpace(dbWT.String) != ""
	}
	sensitive := principal.IsForbiddenSecretPath(body.TargetResource)
	serverBps := principal.ComputeRiskBps(body.ActionScope, body.SideEffectClass, actualTaint, isolatedWT, sensitive)
	bps := serverBps
	if body.RiskScoreBps != nil && *body.RiskScoreBps > bps {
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
		IdleTTLOverride:   body.IdleTTLOverride,
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"approval_id":    body.ApprovalID,
		"risk_score_bps": bps,
		"summary_sha256": store.SummaryDigestHex(body.CommandPreview),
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

func extractHostname(hostPort string) string {
	h := strings.TrimSpace(hostPort)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func (s *Server) expectedWebAuthnOrigin(r *http.Request) string {
	// (#93, #107, #113-5, #126) Bind expected origin to configured server bind address (supports loopback & LAN).
	// For wildcard binds (`0.0.0.0:<port>` / `[::]:<port>`), allow `http://` + r.Host only if `isAllowedHost` passes.
	if s.Auth != nil && strings.TrimSpace(s.Auth.BindAddr) != "" {
		bind := strings.TrimSpace(s.Auth.BindAddr)
		bHost := extractHostname(bind)
		if bHost != "0.0.0.0" && bHost != "::" {
			return "http://" + bind
		}
		if isAllowedHost(r.Host, bind) {
			return "http://" + strings.TrimSpace(r.Host)
		}
		return ""
	}
	host := strings.TrimSpace(r.Host)
	hn := extractHostname(host)
	if hn != "localhost" && hn != "127.0.0.1" && hn != "::1" {
		return ""
	}
	return "http://" + host
}

func decodeHexOrB64(hexStr, b64Str string) ([]byte, error) {
	if h := strings.TrimSpace(hexStr); h != "" {
		return hex.DecodeString(h)
	}
	if b := strings.TrimSpace(b64Str); b != "" {
		if out, err := base64.StdEncoding.DecodeString(b); err == nil {
			return out, nil
		}
		return base64.RawURLEncoding.DecodeString(b)
	}
	return nil, nil
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	apprID := r.PathValue("approval_id")
	authedPrincipal, _ := authenticatedPrincipal(r.Context())

	var body struct {
		Decision     string `json:"decision"`
		DeviceID     string `json:"device_id"`
		ChallengeID  string `json:"challenge_id"`
		UseSession   bool   `json:"use_session_token,omitempty"`
		SignatureHex string `json:"signature_hex,omitempty"`
		SignatureB64 string `json:"signature_b64,omitempty"`
		WebAuthn     *struct {
			RPID              string `json:"rp_id"`
			AuthenticatorB64  string `json:"authenticator_data_b64"`
			ClientDataJSONB64 string `json:"client_data_json_b64"`
			AttestationObjB64 string `json:"attestation_object_b64,omitempty"`
			SignatureHex      string `json:"signature_hex,omitempty"`
			SignatureB64      string `json:"signature_b64,omitempty"`
			DisplayedDiffSHA  string `json:"displayed_diff_sha256,omitempty"`
		} `json:"webauthn_assertion,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Decision == "rejected" {
		if err := s.Store.DecideApprovalRejected(r.Context(), apprID, authedPrincipal); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approval_id": apprID, "status": "rejected"})
		return
	}

	if body.UseSession && body.WebAuthn == nil && body.SignatureHex == "" && body.SignatureB64 == "" {
		if err := s.Store.ApproveWithSessionToken(r.Context(), apprID, authedPrincipal); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approval_id": apprID, "status": "approved", "auth_assurance": "session_token"})
		return
	}

	var wa *store.WebAuthnAssertion
	var rawSig []byte
	if body.WebAuthn != nil {
		ad, err1 := decodeHexOrB64("", body.WebAuthn.AuthenticatorB64)
		cd, err2 := decodeHexOrB64("", body.WebAuthn.ClientDataJSONB64)
		sig, err3 := decodeHexOrB64(body.WebAuthn.SignatureHex, body.WebAuthn.SignatureB64)
		if err1 != nil || err2 != nil || err3 != nil || len(sig) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "malformed webauthn_assertion fields"})
			return
		}
		// (#107) Never trust client-supplied attestation_object_b64 or AT bit; hardware attestation
		// is verified server-side from enrolled paired_devices metadata in store.ApproveWithDeviceProof.
		wa = &store.WebAuthnAssertion{
			RPID:              body.WebAuthn.RPID,
			ExpectedRPID:      extractHostname(r.Host),
			ExpectedOrigin:    s.expectedWebAuthnOrigin(r),
			AuthenticatorData: ad,
			ClientDataJSON:    cd,
			Signature:         sig,
			DisplayedDiffSHA:  body.WebAuthn.DisplayedDiffSHA,
		}
	} else {
		var err error
		rawSig, err = decodeHexOrB64(body.SignatureHex, body.SignatureB64)
		if err != nil || len(rawSig) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "webauthn_assertion, signature_hex/b64, or use_session_token required"})
			return
		}
	}

	derivedAssurance, err := s.Store.ApproveWithDeviceProof(r.Context(), apprID, authedPrincipal, body.DeviceID, body.ChallengeID, rawSig, wa)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approval_id":    apprID,
		"status":         "approved",
		"auth_assurance": derivedAssurance,
	})
}

func CanAutoApproveViaPlaybook(enabled bool, taint principal.TaintClass, scope principal.ActionScope) bool {
	return principal.CanAutoApproveViaPlaybook(enabled, taint, scope)
}

func (s *Server) handleDelegatedApproval(w http.ResponseWriter, r *http.Request) {
	authedPrincipal, _ := authenticatedPrincipal(r.Context())
	var body struct {
		Mode           string                `json:"mode"`
		PlaybookID     string                `json:"playbook_id,omitempty"`
		ActionScope    principal.ActionScope `json:"action_scope"`
		ProjectID      string                `json:"project_id"`
		RunID          string                `json:"run_id"`
		MergePolicyID  string                `json:"merge_policy_id"`
		PRRef          string                `json:"pr_ref,omitempty"`
		TargetResource string                `json:"target_resource"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}

	if body.Mode == "playbook" || body.MergePolicyID == "" {
		if body.PlaybookID == "" || body.RunID == "" {
			writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": "persistent playbook_id and run_id required"})
			return
		}
		var pbEnabled, pbBio, pbRisk int
		var pbPK, pbRole, runTaint string
		err1 := s.Store.DB().QueryRowContext(r.Context(),
			"SELECT op.enabled, op.require_biometric, op.max_risk_score_bps, COALESCE(p.principal_kind,''), COALESCE(pm.role,'') FROM owner_playbooks op LEFT JOIN principals p ON p.principal_id = op.owner_principal_id LEFT JOIN project_members pm ON pm.project_id = op.project_id AND pm.principal_id = op.owner_principal_id WHERE op.playbook_id = ? AND op.project_id = ?",
			body.PlaybookID, body.ProjectID).Scan(&pbEnabled, &pbBio, &pbRisk, &pbPK, &pbRole)
		err2 := s.Store.DB().QueryRowContext(r.Context(), "SELECT taint_class FROM runs WHERE run_id = ? AND billing_project_id = ?", body.RunID, body.ProjectID).Scan(&runTaint)
		if err1 != nil || err2 != nil || !validatePlaybookConfig(pbPK, pbRole, pbBio == 1, pbRisk) || !CanAutoApproveViaPlaybook(pbEnabled == 1, principal.TaintClass(runTaint), body.ActionScope) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"allowed": false,
				"error":   "playbook auto-approval blocked by disabled playbook, external taint, or protected scope",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"allowed": true, "taint_class": runTaint})
		return
	}

	// (#44, #58) Allowlist: delegated_policy may ONLY approve commit-bound scm_merge under an active merge_policy
	if body.ActionScope != principal.ScopeSCMMerge {
		writeJSON(w, http.StatusConflict, map[string]any{
			"allowed": false,
			"error":   "delegated_policy is restricted to commit-bound scm_merge (biometric challenge required for other scopes)",
		})
		return
	}
	var mpRevoked, mpTrust, mpMaxDiff int
	var mpCreated, mpExpires int64
	var mpActions, mpPK, mpRole string
	mpErr := s.Store.DB().QueryRowContext(r.Context(),
		"SELECT mp.revoked, COALESCE(mp.created_at,0), COALESCE(mp.expires_at,0), COALESCE(mp.allowed_actions,''), COALESCE(mp.touches_trust_core,0), COALESCE(mp.max_diff_lines,0), COALESCE(p.principal_kind,''), COALESCE(pm.role,'') FROM merge_policies mp LEFT JOIN principals p ON p.principal_id = mp.approved_by_principal LEFT JOIN project_members pm ON pm.project_id = mp.project_id AND pm.principal_id = mp.approved_by_principal WHERE mp.policy_id = ? AND mp.project_id = ?",
		body.MergePolicyID, body.ProjectID).Scan(&mpRevoked, &mpCreated, &mpExpires, &mpActions, &mpTrust, &mpMaxDiff, &mpPK, &mpRole)
	policyActive := mpErr == nil && mpRevoked == 0 && (mpExpires == 0 || time.Now().Unix() <= mpExpires) && validateMergePolicyConfig(mpPK, mpRole, mpTrust == 1, mpMaxDiff, mpCreated, mpExpires)
	if !policy.CanAuthorizeApprovalDelegated("delegated_policy", string(body.ActionScope), "delegated_policy", mpActions, "", policyActive, body.RunID != "") ||
		(mpActions != "merge_only" && mpActions != "merge_and_release") {
		writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": "merge_policy missing, revoked, expired, or disallows merge"})
		return
	}
	atIdx := strings.LastIndex(body.TargetResource, "@")
	targetRef := ""
	headSHA := ""
	if atIdx > 0 {
		targetRef = strings.TrimSpace(body.TargetResource[:atIdx])
		headSHA = strings.TrimSpace(body.TargetResource[atIdx+1:])
	}
	if !policy.IsSafeTargetRef(targetRef) || len(headSHA) < 7 || len(headSHA) > 40 {
		writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": "delegated scm_merge requires valid target_ref@<7..40-hex-sha>"})
		return
	}
	for _, ch := range headSHA {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": "delegated scm_merge head_sha must be hexadecimal"})
			return
		}
	}

	apprID := fmt.Sprintf("appr-del-%d", time.Now().UnixNano())
	now := time.Now().Unix()
	var nullRun any
	runAudit := "delegated"
	if body.RunID != "" {
		nullRun = body.RunID
		runAudit = body.RunID
	}
	// (#94, #108) Align target_resource (pr_ref) and canonical_args_hash (target_ref@head_sha) with
	// merge_queue_requires_approval trigger; keep merge_policy_id NULL on 'interactive' approval rows
	// to satisfy approvals CHECK constraint while recording merge_policy:<id> in taint_source_summary.
	mergeTarget := strings.TrimSpace(body.PRRef)
	if mergeTarget == "" {
		mergeTarget = body.TargetResource
	}
	canonicalArgs := targetRef + "@" + headSHA
	sumHex := store.SummaryDigestHex(mergeTarget + "|" + canonicalArgs)
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO approvals(
			   approval_id, project_id, run_id, run_id_audit, event_id, requested_by_principal,
			   required_role, action_scope, decision_mode, merge_policy_id, connector_id,
			   tool_name, side_effect_class, taint_source_summary, target_resource,
			   canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at,
			   status, auth_assurance, decided_by_principal, decided_at
			 ) VALUES (?, ?, ?, ?, NULL, ?, 'owner', ?, 'interactive', NULL, NULL, ?, 'write_external', ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL)`,
			apprID, body.ProjectID, nullRun, runAudit, authedPrincipal, string(body.ActionScope),
			string(body.ActionScope), "merge_policy:"+body.MergePolicyID, mergeTarget, canonicalArgs, body.TargetResource, sumHex,
			policy.HighRiskBiometricBps, now+policy.DefaultIdleTTLSec, now+policy.DefaultHardTTLSec,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"allowed": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"allowed":            false,
		"requires_biometric": true,
		"status":             "pending",
		"approval_id":        apprID,
	})
}
