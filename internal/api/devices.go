package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
)

func (s *Server) handleIssueEnrollmentCode(w http.ResponseWriter, r *http.Request) {
	authedPrincipal, authKind := authenticatedPrincipal(r.Context())
	if authKind != AuthKindAdminToken {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "owner CLI admin token required to issue device enrollment codes"})
		return
	}
	var body struct {
		PrincipalID       string `json:"principal_id"`
		BiometricCapable  bool   `json:"biometric_capable"`
		VisualDiffCapable bool   `json:"visual_diff_capable"`
		TTLSec            int64  `json:"ttl_sec"`
	}
	_ = decodeJSON(r, &body)
	if body.PrincipalID == "" {
		body.PrincipalID = authedPrincipal
	}
	code := s.EnsureAuth().IssueEnrollmentCode(body.PrincipalID, body.BiometricCapable, body.VisualDiffCapable, body.TTLSec)
	writeJSON(w, http.StatusCreated, map[string]any{
		"enrollment_code":     code,
		"principal_id":        body.PrincipalID,
		"biometric_capable":   body.BiometricCapable,
		"visual_diff_capable": body.VisualDiffCapable,
	})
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
	authedPrincipal, authKind := authenticatedPrincipal(r.Context())
	var body struct {
		EnrollmentCode    string `json:"enrollment_code,omitempty"`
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

	var targetPrincipal string
	var bioCap, visCap bool
	if body.EnrollmentCode != "" {
		ticket, ok := s.EnsureAuth().ConsumeEnrollmentCode(body.EnrollmentCode)
		if !ok {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid or expired 1-time enrollment_code"})
			return
		}
		targetPrincipal = ticket.PrincipalID
		bioCap = ticket.BiometricCapable
		visCap = ticket.VisualDiffCapable
	} else if authKind == AuthKindAdminToken {
		targetPrincipal = body.PrincipalID
		if targetPrincipal == "" {
			targetPrincipal = authedPrincipal
		}
		bioCap = body.BiometricCapable
		visCap = body.VisualDiffCapable
	} else {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "device pairing requires 1-time CLI enrollment_code or owner admin token"})
		return
	}

	if body.DeviceID == "" {
		body.DeviceID = fmt.Sprintf("dev-%d", time.Now().UnixNano())
	}
	if err := s.Store.PairDevice(r.Context(), store.DeviceRegistration{
		DeviceID:          body.DeviceID,
		PrincipalID:       targetPrincipal,
		DeviceKind:        body.DeviceKind,
		DeviceLabel:       body.DeviceLabel,
		PublicKeyPEM:      body.PublicKeyPEM,
		BiometricCapable:  bioCap,
		VisualDiffCapable: visCap,
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device_id": body.DeviceID, "status": "active"})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	devID := r.PathValue("device_id")
	authedPrincipal, authKind := authenticatedPrincipal(r.Context())
	if authKind != AuthKindAdminToken {
		var owner string
		if err := s.Store.DB().QueryRowContext(r.Context(),
			"SELECT principal_id FROM paired_devices WHERE device_id = ?", devID,
		).Scan(&owner); err != nil || owner != authedPrincipal {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "only device owner or admin token may revoke a device"})
			return
		}
	}
	if err := s.Store.RevokeDevice(r.Context(), devID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": devID, "status": "revoked"})
}
