package api

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"
)

func (s *Server) registerV120Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/runs/{run_id}/cancel", s.handleCancelRun)
}

// handleCancelRun cancels an active/waiting run, cancels prepared un-dispatched effects,
// and releases their reserved budget (#30).
func (s *Server) handleCancelRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &body)
	if body.Reason == "" {
		body.Reason = "user_cancelled"
	}
	now := time.Now().Unix()
	var canceledEffects int64
	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		var cur string
		if err := tx.QueryRowContext(r.Context(), "SELECT status FROM runs WHERE run_id = ?", runID).Scan(&cur); err != nil {
			return err
		}
		if cur == "completed" || cur == "cancelled" || cur == "failed" {
			return nil
		}
		if _, err := tx.ExecContext(r.Context(),
			"UPDATE runs SET status = 'cancelled', stop_reason = ?, finished_at = ? WHERE run_id = ?",
			body.Reason, now, runID,
		); err != nil {
			return err
		}
		res, err := tx.ExecContext(r.Context(),
			"UPDATE external_effects SET status = 'canceled_before_dispatch', updated_at = ? WHERE run_id = ? AND status = 'prepared'",
			now, runID,
		)
		if err != nil {
			return err
		}
		canceledEffects, _ = res.RowsAffected()
		_, err = tx.ExecContext(r.Context(),
			"UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE run_id = ? AND state = 'reserved'",
			runID,
		)
		return err
	}); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":           runID,
		"status":           "cancelled",
		"stop_reason":      body.Reason,
		"canceled_effects": canceledEffects,
	})
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.buf.Write(p)
	return w.ResponseWriter.Write(p)
}

// serveWithIdempotency enforces persistent Idempotency-Key deduplication for mutating /api/v1/* calls (#40).
func (s *Server) serveWithIdempotency(w http.ResponseWriter, r *http.Request, next http.Handler) {
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" || !strings.HasPrefix(r.URL.Path, "/api/v1/") || r.Method == http.MethodGet || r.Method == http.MethodHead || s.Store == nil {
		next.ServeHTTP(w, r)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed reading body"})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	sum := sha256.Sum256(rawBody)
	fp := hex.EncodeToString(sum[:])
	principalID, _ := authenticatedPrincipal(r.Context())
	if principalID == "" {
		principalID = "human:owner"
	}
	now := time.Now().Unix()
	var existingState, existingFP, existingResp string
	var existingCode int
	var claimed bool

	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, _ = tx.ExecContext(r.Context(), "DELETE FROM api_idempotency WHERE expires_at < ?", now)
		err := tx.QueryRowContext(r.Context(),
			`SELECT state, fingerprint_sha256, status_code, response_json FROM api_idempotency
			  WHERE principal_id = ? AND idem_key = ? AND method = ? AND route = ?`,
			principalID, idemKey, r.Method, r.URL.Path,
		).Scan(&existingState, &existingFP, &existingCode, &existingResp)
		if err == nil {
			return nil
		}
		_, err = tx.ExecContext(r.Context(),
			`INSERT INTO api_idempotency(principal_id, idem_key, method, route, fingerprint_sha256, state, status_code, response_json, created_at, expires_at)
			 VALUES (?, ?, ?, ?, ?, 'in_progress', 0, '', ?, ?)`,
			principalID, idemKey, r.Method, r.URL.Path, fp, now, now+86400,
		)
		if err == nil {
			claimed = true
		}
		return err
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if !claimed {
		if existingFP != fp {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "Idempotency-Key reused with different request payload"})
			return
		}
		if existingState == "in_progress" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "request with this Idempotency-Key is already in progress"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Idempotency-Replayed", "true")
		w.WriteHeader(existingCode)
		_, _ = w.Write([]byte(existingResp))
		return
	}

	cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	next.ServeHTTP(cw, r)
	_ = s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if cw.status >= 500 {
			_, err := tx.ExecContext(r.Context(),
				"DELETE FROM api_idempotency WHERE principal_id = ? AND idem_key = ? AND method = ? AND route = ?",
				principalID, idemKey, r.Method, r.URL.Path,
			)
			return err
		}
		_, err := tx.ExecContext(r.Context(),
			`UPDATE api_idempotency SET state = 'completed', status_code = ?, response_json = ?
			  WHERE principal_id = ? AND idem_key = ? AND method = ? AND route = ?`,
			cw.status, cw.buf.String(), principalID, idemKey, r.Method, r.URL.Path,
		)
		return err
	})
}
