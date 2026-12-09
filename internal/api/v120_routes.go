package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/profile"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/session"
	"github.com/tjm8874/LeanRein/internal/tools"
)

func (s *Server) registerV120Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/runs/{run_id}/cancel", s.handleCancelRun)
	mux.HandleFunc("GET /api/v1/runs/{run_id}/trace", s.handleGetRunTrace)
	mux.HandleFunc("POST /api/v1/sessions/{session_id}/compact", s.handleCompactSession)
	mux.HandleFunc("POST /api/v1/tools/hash-read", s.handleHashRead)
	mux.HandleFunc("POST /api/v1/tools/search", s.handleWorkspaceSearch)
	mux.HandleFunc("POST /api/v1/mcp/verify-pins", s.handleVerifyMCPToolPins)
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
		if policy.IsTerminalRunStatus(cur) {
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
		// (#63, #82, #91, #97, #111) Fail-closed on COUNT errors; only refund non-chain or
		// explicitly canceled-before-dispatch reservations so in-flight chain inference can settle cleanly.
		var inFlight int
		if err := tx.QueryRowContext(r.Context(),
			"SELECT COUNT(*) FROM external_effects WHERE run_id = ? AND status IN ('dispatched_unknown','confirmed','reconcile_required')", runID,
		).Scan(&inFlight); err != nil {
			return fmt.Errorf("check in-flight effects: %w", err)
		}
		var activeInf int
		if err := tx.QueryRowContext(r.Context(),
			"SELECT COUNT(*) FROM collab_hops WHERE run_id = ? AND status = 'dispatched'", runID,
		).Scan(&activeInf); err != nil {
			return fmt.Errorf("check active collab hops: %w", err)
		}
		if policy.CanRefundOnCancel(inFlight, activeInf) {
			if canceledEffects > 0 {
				if _, err = tx.ExecContext(r.Context(),
					`UPDATE collab_chains
					    SET reserved_micro_usd = MAX(0, reserved_micro_usd - COALESCE((
					      SELECT SUM(reserved_micro_usd) FROM usage_ledger
					       WHERE run_id = ? AND state = 'reserved' AND chain_id = collab_chains.chain_id
					    ), 0))
					  WHERE chain_id IN (
					    SELECT DISTINCT chain_id FROM usage_ledger
					     WHERE run_id = ? AND state = 'reserved' AND chain_id IS NOT NULL
					  )`, runID, runID,
				); err != nil {
					return err
				}
				_, err = tx.ExecContext(r.Context(),
					"UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE run_id = ? AND state = 'reserved'",
					runID,
				)
			} else {
				// (#111) Without a canceled prepared effect, keep chain-bound reservations active so in-flight
				// inference calls can settle actual cost; refund only non-chain reservations.
				_, err = tx.ExecContext(r.Context(),
					"UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE run_id = ? AND state = 'reserved' AND chain_id IS NULL",
					runID,
				)
			}
		}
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
	// (#61) Enforce 4 MiB hard cap (413 on overflow, never silent truncation) + canonical JSON fingerprint
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, (4<<20)+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed reading body"})
		return
	}
	if len(rawBody) > 4<<20 {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body exceeds 4 MiB limit"})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	canonBytes := rawBody
	var parsed any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber() // (#84-1) Preserve >2^53 integers without float64 rounding
	if dec.Decode(&parsed) == nil {
		if cb, cErr := json.Marshal(parsed); cErr == nil {
			canonBytes = cb
		}
	}
	sum := sha256.Sum256(canonBytes)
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
	// (#61) Detach from request cancellation so client disconnect never leaves key stuck in_progress;
	// redact secret-bearing auth/enroll responses and never delete on 5xx after side effects.
	respBody := cw.buf.String()
	if strings.Contains(r.URL.Path, "/auth/session") || strings.Contains(r.URL.Path, "/devices/enroll") {
		respBody = `{"redacted":true}`
	}
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	_ = s.Store.WithWriteTx(persistCtx, func(tx *sql.Tx) error {
		if cw.status == http.StatusServiceUnavailable {
			// (#84-2, #98-5) Only clear idempotency key on pre-execution 503; post-side-effect 500 stays completed
			_, err := tx.ExecContext(persistCtx,
				"DELETE FROM api_idempotency WHERE principal_id = ? AND idem_key = ? AND method = ? AND route = ?",
				principalID, idemKey, r.Method, r.URL.Path,
			)
			return err
		}
		_, err := tx.ExecContext(persistCtx,
			`UPDATE api_idempotency SET state = 'completed', status_code = ?, response_json = ?
			  WHERE principal_id = ? AND idem_key = ? AND method = ? AND route = ?`,
			cw.status, respBody, principalID, idemKey, r.Method, r.URL.Path,
		)
		return err
	})
}

var errRunTerminal = errors.New("run is already in a terminal state")

// setTakeoverTx updates human_takeover and atomically clears paused_takeover on return-control (#85, #113-4).
func (s *Server) setTakeoverTx(ctx context.Context, runID string, val int) error {
	return s.Store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		if err := tx.QueryRowContext(ctx, "SELECT status FROM runs WHERE run_id = ?", runID).Scan(&curStatus); err != nil {
			return err
		}
		// (#113-4) Never overwrite stop_reason or loop_state_json on a terminal (cancelled/completed/failed) run!
		if policy.IsTerminalRunStatus(curStatus) {
			return nil
		}
		if val == 0 {
			var rawState string
			if err := tx.QueryRowContext(ctx, "SELECT COALESCE(loop_state_json, '{}') FROM runs WHERE run_id = ?", runID).Scan(&rawState); err == nil && rawState != "" && rawState != "{}" {
				var st run.LoopState
				if json.Unmarshal([]byte(rawState), &st) == nil && st.Stop == run.StopPausedTakeover {
					st.Stop = run.StopRunning
					st.HumanTakeover = false
					if upd, mErr := json.Marshal(st); mErr == nil {
						_, e := tx.ExecContext(ctx,
							"UPDATE runs SET human_takeover = 0, loop_state_json = ?, stop_reason = 'running' WHERE run_id = ?",
							string(upd), runID,
						)
						return e
					}
				}
			}
		}
		_, e := tx.ExecContext(ctx, "UPDATE runs SET human_takeover = ? WHERE run_id = ?", val, runID)
		return e
	})
}

// stepRunPersistent atomically verifies active run status, advances LoopState in SQLite `runs.loop_state_json`,
// and records a `run_spans` row inside a single WithWriteTx (#28, #33, #70).
func (s *Server) stepRunPersistent(ctx context.Context, runID string, cfg run.LoopConfig, obs run.StepObs) (run.LoopState, error) {
	var next run.LoopState
	err := s.Store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		var takeover int
		var rawState string
		if err := tx.QueryRowContext(ctx,
			"SELECT status, human_takeover, COALESCE(loop_state_json, '{}') FROM runs WHERE run_id = ?", runID,
		).Scan(&curStatus, &takeover, &rawState); err != nil {
			return err
		}
		if curStatus == "cancelled" || curStatus == "completed" || curStatus == "failed" || curStatus == "reconcile_required" {
			return fmt.Errorf("%w: %s", errRunTerminal, curStatus)
		}
		st := run.LoopState{Stop: run.StopRunning}
		if rawState != "" && rawState != "{}" {
			_ = json.Unmarshal([]byte(rawState), &st)
		}
		st.HumanTakeover = takeover == 1
		next = run.StepTransition(cfg, st, obs)
		nextJSON, err := json.Marshal(next)
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		runStatus := "running"
		var finishedAt any
		switch next.Stop {
		case run.StopWaitingApproval:
			runStatus = "waiting_approval"
		case run.StopCompleted:
			runStatus = "completed"
			finishedAt = now
		case run.StopBudgetExhausted, run.StopMaxTurns, run.StopMaxToolCalls, run.StopLoopDetected:
			runStatus = "failed"
			finishedAt = now
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE runs SET loop_state_json = ?, status = ?, stop_reason = ?, last_heartbeat_at = ?, finished_at = COALESCE(?, finished_at) WHERE run_id = ?",
			string(nextJSON), runStatus, string(next.Stop), now, finishedAt, runID,
		); err != nil {
			return err
		}
		spanID := fmt.Sprintf("sp-%s-%d", runID, time.Now().UnixNano())
		_, err = tx.ExecContext(ctx,
			`INSERT INTO run_spans(span_id, run_id, run_id_audit, kind, status, started_at, ended_at)
			 VALUES (?, ?, ?, 'step', ?, ?, ?)`,
			spanID, runID, runID, string(next.Stop), now, now,
		)
		return err
	})
	return next, err
}

func (s *Server) handleGetRunTrace(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	rows, err := s.Store.DB().QueryContext(r.Context(),
		`SELECT span_id, kind, COALESCE(tool_name,''), tokens_in, tokens_out, micro_usd, status, COALESCE(error_class,''), started_at
		   FROM run_spans WHERE run_id_audit = ? ORDER BY started_at ASC`, runID,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer rows.Close()
	spans := []map[string]any{}
	for rows.Next() {
		var id, kind, tool, status, errCls string
		var tIn, tOut, usd, started int64
		if rows.Scan(&id, &kind, &tool, &tIn, &tOut, &usd, &status, &errCls, &started) == nil {
			spans = append(spans, map[string]any{
				"span_id": id, "kind": kind, "tool_name": tool,
				"tokens_in": tIn, "tokens_out": tOut, "micro_usd": usd,
				"status": status, "error_class": errCls, "started_at": started,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_id": runID, "spans": spans})
}

func (s *Server) handleCompactSession(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	res, err := session.CompactSessionWithDBFacts(r.Context(), s.Store, s.ProjectID, sessID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHashRead(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line,omitempty"`
		EndLine   int    `json:"end_line,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tagged, shaHex, total, truncated, err := tools.ReadHashRangeConfined(s.WorkspaceRoot, body.Path, body.StartLine, body.EndLine)
	if err != nil {
		code := http.StatusNotFound
		if errors.Is(err, tools.ErrForbiddenTarget) {
			code = http.StatusForbidden
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":        body.Path,
		"file_sha256": shaHex,
		"total_lines": total,
		"truncated":   truncated,
		"content":     tagged,
	})
}

func (s *Server) handleWorkspaceSearch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Query   string `json:"query"`
		MaxHits int    `json:"max_hits,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	hits, err := tools.SearchWorkspaceConfined(s.WorkspaceRoot, body.Query, body.MaxHits)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": body.Query, "hits": hits})
}

func (s *Server) handleVerifyMCPToolPins(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServerID   string                    `json:"server_id"`
		ApproveNew *bool                     `json:"approve_new,omitempty"`
		Tools      []profile.MCPToolPinInput `json:"tools"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	approveNew := true
	if body.ApproveNew != nil {
		approveNew = *body.ApproveNew
	}
	dropped, pinned, err := profile.VerifyOrPinMCPTools(r.Context(), s.Store, body.ServerID, body.Tools, approveNew)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if len(dropped) > 0 {
		s.loopMu.Lock()
		s.toolsDropped = append(s.toolsDropped, dropped...)
		if len(s.toolsDropped) > 64 {
			s.toolsDropped = s.toolsDropped[len(s.toolsDropped)-64:]
		}
		s.loopMu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_id": body.ServerID,
		"pinned":    pinned,
		"dropped":   dropped,
	})
}
