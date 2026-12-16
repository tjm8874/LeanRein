package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

func (s *Server) registerEgressAndOutboxRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/v1/projects/{project_id}/egress", s.handleUpdateProjectEgress)
	mux.HandleFunc("POST /api/v1/peer-connectors", s.handleCreatePeerConnector)
	mux.HandleFunc("POST /api/v1/sessions/{session_id}/members", s.handleAddSpaceMember)
	mux.HandleFunc("PATCH /api/v1/sessions/{session_id}/members/{principal_id}/consent", s.handleUpdateMemberConsent)

	mux.HandleFunc("POST /api/v1/outbox/peer-dispatch", s.handlePreparePeerDispatch)
	mux.HandleFunc("POST /api/v1/outbox/{effect_id}/claim", s.handleClaimOutboxLease)
	mux.HandleFunc("GET /api/v1/outbox/{effect_id}", s.handleGetOutboxEffect)
}

func (s *Server) handleUpdateProjectEgress(w http.ResponseWriter, r *http.Request) {
	projID := r.PathValue("project_id")
	var body struct {
		InferenceEgress string `json:"inference_egress"`
		ChannelEgress   string `json:"channel_connector_egress"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.InferenceEgress != "" {
		if _, err := config.ParseInferenceEgress(body.InferenceEgress); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	if body.ChannelEgress != "" {
		if _, err := config.ParseChannelEgress(body.ChannelEgress); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			"UPDATE projects SET inference_egress = COALESCE(NULLIF(?,''), inference_egress), channel_connector_egress = COALESCE(NULLIF(?,''), channel_connector_egress) WHERE id = ?",
			body.InferenceEgress, body.ChannelEgress, projID,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	revokedTunnels := s.RevokeAllEgressTunnels()
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":               projID,
		"inference_egress":         body.InferenceEgress,
		"channel_connector_egress": body.ChannelEgress,
		"revoked_active_tunnels":   revokedTunnels,
	})
}

func (s *Server) handleCreatePeerConnector(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConnectorID     string `json:"connector_id"`
		PeerPrincipalID string `json:"peer_principal_id"`
		Vendor          string `json:"vendor"`
		Transport       string `json:"transport"`
		AuthKind        string `json:"auth_kind"`
		CredentialRef   string `json:"credential_ref"`
		OwnerID         string `json:"owner_principal_id,omitempty"`
		ModelFamily     string `json:"model_family"`
		TrustZone       string `json:"trust_zone"`
		Enabled         *int   `json:"enabled,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	en := 1
	if body.Enabled != nil {
		en = *body.Enabled
	}
	now := time.Now().Unix()
	var nullOwner any
	if body.OwnerID != "" {
		nullOwner = body.OwnerID
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		var human bool
		if body.OwnerID != "" {
			if err := tx.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM principals WHERE principal_id=? AND principal_kind='human')", body.OwnerID).Scan(&human); err != nil {
				return err
			}
		}
		if !policy.CanBindACPOwner(body.Transport == "official_harness_acp", human) {
			return fmt.Errorf("official_harness_acp connector must bind a single human owner_principal_id")
		}
		if _, e := tx.ExecContext(r.Context(),
			`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, owner_principal_id, model_family, trust_zone, tos_review_ref, rpm_limit, daily_micro_usd_cap, enabled, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'v0.9.5', 60, 1000000, ?, ?)`,
			body.ConnectorID, body.Vendor, body.Transport, body.AuthKind, body.CredentialRef, nullOwner, body.ModelFamily, body.TrustZone, en, now,
		); e != nil {
			return e
		}
		if body.PeerPrincipalID != "" {
			var enabled int
			var zone string
			if err := tx.QueryRowContext(r.Context(), "SELECT enabled, trust_zone FROM peer_connectors WHERE connector_id=?", body.ConnectorID).Scan(&enabled, &zone); err != nil {
				return err
			}
			if !policy.CanBindAIPeerConnector(true, body.ConnectorID != "", enabled == 1, zone == body.TrustZone) {
				return fmt.Errorf("ai_peer must bind an enabled peer_connector and inherit its trust_zone")
			}
			const role = "reviewer"
			if !policy.CanAssignProjectRole(role == "owner", role == "admin", false) {
				return fmt.Errorf("invalid peer role")
			}
			if _, e := tx.ExecContext(r.Context(),
				`INSERT INTO principals(principal_id, principal_kind, display_name, connector_id, trust_zone, created_at)
				 VALUES (?, 'ai_peer', ?, ?, ?, ?)`,
				body.PeerPrincipalID, body.PeerPrincipalID, body.ConnectorID, body.TrustZone, now,
			); e != nil {
				return e
			}
			_, e := tx.ExecContext(r.Context(),
				`INSERT OR IGNORE INTO project_members(project_id, principal_id, role, joined_at) VALUES (?, ?, ?, ?)`,
				s.ProjectID, body.PeerPrincipalID, role, now,
			)
			return e
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"connector_id": body.ConnectorID})
}

func (s *Server) handleAddSpaceMember(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	var body struct {
		ProjectID   string `json:"project_id"`
		PrincipalID string `json:"principal_id"`
		CollabRole  string `json:"collab_role"`
		EditorMode  string `json:"editor_mode"`
		Consent     int    `json:"consent_external_ai"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		var memberActive int
		var tz, tr, infEgress, chanEgress string
		if e := tx.QueryRowContext(r.Context(),
			`SELECT
			   EXISTS (SELECT 1 FROM project_members WHERE project_id = ? AND principal_id = ? AND role IN ('owner','admin','member','reviewer','viewer')),
			   COALESCE((SELECT trust_zone FROM principals WHERE principal_id = ?), ''),
			   COALESCE((SELECT pc.transport FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = ?), ''),
			   COALESCE((SELECT inference_egress FROM projects WHERE id = ?), ''),
			   COALESCE((SELECT channel_connector_egress FROM projects WHERE id = ?), '')`,
			body.ProjectID, body.PrincipalID, body.PrincipalID, body.PrincipalID, body.ProjectID, body.ProjectID,
		).Scan(&memberActive, &tz, &tr, &infEgress, &chanEgress); e != nil {
			return e
		}
		if !policy.CanJoinSpaceMember(memberActive == 1, tz, tr, infEgress, chanEgress, body.EditorMode) {
			return fmt.Errorf("space_member_guard: denied joining space %s as %s", sessID, body.PrincipalID)
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO space_members(session_id, project_id, principal_id, collab_role, editor_mode, consent_external_ai, joined_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sessID, body.ProjectID, body.PrincipalID, body.CollabRole, body.EditorMode, body.Consent, time.Now().Unix(),
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"session_id": sessID, "principal_id": body.PrincipalID})
}

func (s *Server) handleUpdateMemberConsent(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	pid := r.PathValue("principal_id")
	var body struct {
		Consent int `json:"consent_external_ai"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			"UPDATE space_members SET consent_external_ai = ? WHERE session_id = ? AND principal_id = ?",
			body.Consent, sessID, pid,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sessID, "principal_id": pid, "consent_external_ai": body.Consent})
}

func (s *Server) handlePreparePeerDispatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EffectID    string `json:"effect_id"`
		ProjectID   string `json:"project_id"`
		SessionID   string `json:"session_id"`
		ConnectorID string `json:"connector_id"`
		TargetPeer  string `json:"target_peer"`
		PayloadJSON string `json:"payload_json"`
		ApprovalID  string `json:"approval_id,omitempty"`
		Unleased    bool   `json:"unleased"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.EffectID == "" {
		body.EffectID = fmt.Sprintf("eff-%d", time.Now().UnixNano())
	}
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}
	if body.SessionID == "" {
		body.SessionID = "sess-" + body.ProjectID
	}
	if body.PayloadJSON == "" {
		body.PayloadJSON = `{"ping":true}`
	}
	sha, err := s.Store.PreparePeerDispatch(r.Context(), store.PeerDispatchSpec{
		EffectID:       body.EffectID,
		ProjectID:      body.ProjectID,
		SessionID:      body.SessionID,
		ConnectorID:    body.ConnectorID,
		TargetPeerID:   body.TargetPeer,
		IdempotencyKey: body.EffectID,
		PayloadJSON:    body.PayloadJSON,
		ApprovalID:     body.ApprovalID,
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if body.Unleased {
		_ = s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
			_, e := tx.ExecContext(r.Context(), "UPDATE external_effects SET lease_owner = NULL, lease_expires_at = NULL WHERE effect_id = ?", body.EffectID)
			return e
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{"effect_id": body.EffectID, "packet_sha256": sha})
}

// handleClaimOutboxLease enforces single-winner outbox claiming (LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel).
func (s *Server) handleClaimOutboxLease(w http.ResponseWriter, r *http.Request) {
	effID := r.PathValue("effect_id")
	var body struct {
		WorkerID string `json:"worker_id"`
	}
	if err := decodeJSON(r, &body); err != nil || body.WorkerID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "worker_id required"})
		return
	}
	now := time.Now().Unix()
	var claimed bool
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		res, e := tx.ExecContext(r.Context(),
			`UPDATE external_effects
			    SET lease_owner = ?, lease_expires_at = ?, updated_at = ?
			  WHERE effect_id = ? AND status = 'prepared' AND (lease_owner IS NULL OR lease_expires_at < ?)`,
			body.WorkerID, now+120, now, effID, now,
		)
		if e != nil {
			return e
		}
		n, _ := res.RowsAffected()
		claimed = n == 1
		return nil
	})
	if err != nil || !claimed {
		writeJSON(w, http.StatusConflict, map[string]any{"claimed": false, "error": "outbox lease already held or effect not prepared"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"effect_id": effID, "claimed": true, "lease_owner": body.WorkerID})
}

func (s *Server) handleGetOutboxEffect(w http.ResponseWriter, r *http.Request) {
	effID := r.PathValue("effect_id")
	var status string
	var lease, payload sql.NullString
	if err := s.Store.DB().QueryRowContext(r.Context(),
		"SELECT status, lease_owner, durable_payload_json FROM external_effects WHERE effect_id = ?", effID,
	).Scan(&status, &lease, &payload); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "effect not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"effect_id":            effID,
		"status":               status,
		"lease_owner":          lease.String,
		"payload_scrubbed":     !payload.Valid,
		"durable_payload_json": payload.String,
	})
}
