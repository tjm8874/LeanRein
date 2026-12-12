package api

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/session"
	"github.com/tjm8874/LeanRein/internal/tools"
)

func (s *Server) registerSessionAndRunRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/artifacts/{artifact_id}", s.handleToolArtifact)
	mux.HandleFunc("POST /api/v1/sessions/{session_id}/events", s.handleAppendEvent)
	mux.HandleFunc("GET /api/v1/sessions/{session_id}/events", s.handleGetSessionEvents)
	mux.HandleFunc("POST /api/v1/sessions/{session_id}/fork", s.handleForkSession)
	mux.HandleFunc("GET /api/v1/sessions/{session_id}/stream", s.handleSessionStreamSSE)
	mux.HandleFunc("DELETE /api/v1/events/{event_id}", s.handleDeleteEventTombstone)

	mux.HandleFunc("POST /api/v1/topics/share", s.handleCreateTopicShare)
	mux.HandleFunc("GET /api/v1/topics/share/{share_id}", s.handleGetTopicShare)
	mux.HandleFunc("PATCH /api/v1/topics/share-items/{item_id}", s.handleMutateShareItem)
	mux.HandleFunc("GET /api/v1/search", s.handleSearchTrigram)

	mux.HandleFunc("POST /api/v1/sessions/{session_id}/runs", s.handleCreateRun)
	mux.HandleFunc("GET /api/v1/runs/{run_id}", s.handleGetRun)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/taint", s.handleEscalateRunTaint)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/takeover", s.handleRunTakeover)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/return-control", s.handleRunReturnControl)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/step", s.handleRunStepTransition)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/snapshots", s.handleRecordSnapshot)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/rewind", s.handleRewind)

	mux.HandleFunc("POST /api/v1/tools/hash-edit", s.handleHashEdit)
}

func (s *Server) handleToolArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("artifact_id")
	_, kind := authenticatedPrincipal(r.Context())
	if kind != AuthKindAdminToken {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin required"})
		return
	}
	data, sha, err := s.Store.ToolArtifact(r.Context(), s.ProjectID, id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifact_id": id, "text": data, "sha256": sha})
}

func (s *Server) handleAppendEvent(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	var body struct {
		RunID   string `json:"run_id"`
		Kind    string `json:"kind"`
		Text    string `json:"text"`
		Trust   string `json:"trust"`
		TurnSeq int    `json:"turn_seq"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	evID, artifactID, err := session.AppendEvent(r.Context(), s.Store, s.ProjectID, sessID, body.RunID, body.Kind, body.Text, body.Trust, body.TurnSeq)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"event_id": evID, "session_id": sessID, "artifact_id": artifactID})
}

func (s *Server) handleGetSessionEvents(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	after, _ := strconv.ParseInt(r.URL.Query().Get("after_event_id"), 10, 64)
	evs, err := session.VisibleEvents(r.Context(), s.Store, sessID, after)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sessID, "events": evs})
}

func (s *Server) handleForkSession(w http.ResponseWriter, r *http.Request) {
	parentID := r.PathValue("session_id")
	var body struct {
		ChildSessionID  string `json:"child_session_id"`
		Title           string `json:"title"`
		ForkedAtEventID int64  `json:"forked_at_event_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ChildSessionID == "" {
		body.ChildSessionID = fmt.Sprintf("sess-fork-%d", time.Now().UnixNano())
	}
	if body.Title == "" {
		body.Title = "Fork of " + parentID
	}
	if err := session.ForkSession(r.Context(), s.Store, parentID, body.ChildSessionID, body.Title, body.ForkedAtEventID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"parent_session_id":  parentID,
		"child_session_id":   body.ChildSessionID,
		"forked_at_event_id": body.ForkedAtEventID,
	})
}

// handleSessionStreamSSE implements §6.2 deterministic watermark SSE replay:
// replays `K < event_id <= W`, emits `event: replay_sync` `{"watermark_event_id": W}`.
func (s *Server) handleSessionStreamSSE(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	afterK, _ := strconv.ParseInt(r.URL.Query().Get("after_event_id"), 10, 64)
	evs, err := session.VisibleEvents(r.Context(), s.Store, sessID, afterK)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	watermark := afterK
	for _, ev := range evs {
		if ev.EventID > watermark {
			watermark = ev.EventID
		}
		raw, _ := json.Marshal(ev)
		fmt.Fprintf(w, "id: %d\nevent: session_event\ndata: %s\n\n", ev.EventID, string(raw))
	}
	fmt.Fprintf(w, "event: replay_sync\ndata: {\"watermark_event_id\":%d}\n\n", watermark)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
}

func (s *Server) handleDeleteEventTombstone(w http.ResponseWriter, r *http.Request) {
	evID, err := strconv.ParseInt(r.PathValue("event_id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid event_id"})
		return
	}
	if err := session.DeleteEventWithTombstone(r.Context(), s.Store, evID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted_event_id": evID, "tombstone_scrubbed": true})
}

func (s *Server) handleCreateTopicShare(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ShareID          string  `json:"share_id"`
		ProjectID        string  `json:"project_id"`
		SourceSessionID  string  `json:"source_session_id"`
		TargetSessionID  string  `json:"target_session_id"`
		SharedBy         string  `json:"shared_by"`
		FrozenMaxEventID int64   `json:"frozen_max_event_id"`
		EventIDs         []int64 `json:"event_ids"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ShareID == "" {
		body.ShareID = fmt.Sprintf("share-%d", time.Now().UnixNano())
	}
	if body.ProjectID == "" {
		body.ProjectID = s.ProjectID
	}
	if body.SharedBy == "" {
		body.SharedBy = "human:owner"
	}
	if err := session.CreateFrozenShare(r.Context(), s.Store, body.ShareID, body.ProjectID, body.SourceSessionID, body.TargetSessionID, body.SharedBy, body.FrozenMaxEventID, body.EventIDs); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"share_id": body.ShareID, "frozen_max_event_id": body.FrozenMaxEventID})
}

func (s *Server) handleGetTopicShare(w http.ResponseWriter, r *http.Request) {
	shareID := r.PathValue("share_id")
	items, err := session.ListShareItems(r.Context(), s.Store, shareID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"share_id": shareID, "items": items})
}

func (s *Server) handleMutateShareItem(w http.ResponseWriter, r *http.Request) {
	itemID, _ := strconv.ParseInt(r.PathValue("item_id"), 10, 64)
	var body struct {
		ExcerptText       string `json:"excerpt_text"`
		ScrubbedTombstone int    `json:"scrubbed_tombstone"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			"UPDATE topic_share_items SET excerpt_text = ?, scrubbed_tombstone = ? WHERE item_id = ?",
			body.ExcerptText, body.ScrubbedTombstone, itemID,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item_id": itemID})
}

func (s *Server) handleSearchTrigram(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing q parameter"})
		return
	}
	hits, err := session.SearchEventsTrigram(r.Context(), s.Store, s.ProjectID, q, 20)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": q, "results": hits})
}

func (s *Server) handleCreateRun(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	var body struct {
		RunID          string               `json:"run_id"`
		IdempotencyKey string               `json:"idempotency_key"`
		Prompt         string               `json:"prompt"`
		RequesterID    string               `json:"requester_principal_id"`
		TaintClass     principal.TaintClass `json:"taint_class"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if r.URL.Query().Get("dry_estimate") == "true" {
		tok := int64((len(body.Prompt) + 3) / 4)
		p50 := (tok + 256) * 3
		writeJSON(w, http.StatusOK, map[string]any{
			"dry_estimate":  true,
			"p50_micro_usd": p50,
			"p90_micro_usd": p50 * 3,
		})
		return
	}
	if body.RequesterID == "" {
		body.RequesterID = "human:owner"
	}
	if body.IdempotencyKey == "" {
		body.IdempotencyKey = fmt.Sprintf("idem-%d", time.Now().UnixNano())
	}
	if body.RunID == "" {
		body.RunID = fmt.Sprintf("run-%d", time.Now().UnixNano())
	}
	rawTaint := body.TaintClass
	if rawTaint == "" {
		rawTaint = principal.TaintNone
	} else if _, err := principal.ParseTaintClass(string(rawTaint)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	// (#35, #62) Compute canonical fingerprint from caller payload BEFORE session taint escalation
	sumV2 := sha256.Sum256([]byte("v2|" + body.Prompt + "|" + string(rawTaint)))
	reqSHA := hex.EncodeToString(sumV2[:])
	sumV1 := sha256.Sum256([]byte(body.Prompt))
	reqSHAV1 := hex.EncodeToString(sumV1[:])
	// (#38) Inherit max visible taint from session (including forked parent ancestry)
	sessTaint := principal.TaintClass(session.MaxVisibleSessionTaint(r.Context(), s.Store, sessID))
	body.TaintClass = principal.EscalateTaint(sessTaint, rawTaint)
	tainted := 0
	if body.TaintClass != principal.TaintNone {
		tainted = 1
	}
	now := time.Now().Unix()

	var existingID, existingSHA string
	var mismatch bool
	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		err := tx.QueryRowContext(r.Context(),
			"SELECT run_id, request_sha256 FROM runs WHERE requester_principal_id = ? AND session_id = ? AND idempotency_key = ?",
			body.RequesterID, sessID, body.IdempotencyKey,
		).Scan(&existingID, &existingSHA)
		if err == nil && existingID != "" {
			if existingSHA != reqSHA && existingSHA != reqSHAV1 {
				mismatch = true
			}
			return nil
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, last_heartbeat_at, started_at)
			 VALUES (?, ?, ?, ?, ?, ?, 'default', 1, ?, ?, 'running', ?, ?)`,
			body.RunID, sessID, body.RequesterID, s.ProjectID, body.IdempotencyKey, reqSHA, tainted, string(body.TaintClass), now, now,
		)
		return e
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if mismatch {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "idempotency_key already bound to a different request payload"})
		return
	}
	if existingID != "" {
		writeJSON(w, http.StatusAccepted, map[string]any{"run_id": existingID, "deduplicated": true})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"run_id": body.RunID, "status": "running", "taint_class": body.TaintClass})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var status, taint string
	var takeover int
	var stop sql.NullString
	if err := s.Store.DB().QueryRowContext(r.Context(),
		"SELECT status, taint_class, human_takeover, stop_reason FROM runs WHERE run_id = ? AND billing_project_id = ?", runID, s.ProjectID,
	).Scan(&status, &taint, &takeover, &stop); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":         runID,
		"status":         status,
		"taint_class":    taint,
		"human_takeover": takeover == 1,
		"stop_reason":    stop.String,
	})
}

func (s *Server) handleEscalateRunTaint(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		TaintClass string `json:"taint_class"`
		ForceRawDB bool   `json:"force_raw_db"` // true tests SQLite trigger `runs_taint_monotonic` directly
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if _, err := principal.ParseTaintClass(body.TaintClass); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	target := body.TaintClass
	if !body.ForceRawDB {
		var cur string
		if err := s.Store.DB().QueryRowContext(r.Context(), "SELECT taint_class FROM runs WHERE run_id = ?", runID).Scan(&cur); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		target = string(principal.EscalateTaint(principal.TaintClass(cur), principal.TaintClass(body.TaintClass)))
	}
	tainted := 0
	if target != "none" {
		tainted = 1
	}
	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			"UPDATE runs SET tainted = ?, taint_class = ? WHERE run_id = ?", tainted, target, runID)
		return e
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_id": runID, "taint_class": target})
}

func (s *Server) handleRunTakeover(w http.ResponseWriter, r *http.Request) {
	s.setTakeover(w, r, true)
}

func (s *Server) handleRunReturnControl(w http.ResponseWriter, r *http.Request) {
	s.setTakeover(w, r, false)
}

func (s *Server) setTakeover(w http.ResponseWriter, r *http.Request, val bool) {
	runID := r.PathValue("run_id")
	effective, err := run.SetTakeover(r.Context(), s.Store, s.ProjectID, runID, val)
	if err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_id": runID, "human_takeover": effective})
}

func (s *Server) handleRunStepTransition(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		Config *run.LoopConfig `json:"config,omitempty"`
		Obs    run.StepObs     `json:"obs"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	cfg := run.DefaultLoopConfig()
	if body.Config != nil {
		cfg = *body.Config
	}
	next, err := s.stepRunPersistent(r.Context(), runID, cfg, body.Obs)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, sql.ErrNoRows) {
			code = http.StatusNotFound
		} else if errors.Is(err, errRunTerminal) {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_id": runID, "state": next})
}

func (s *Server) handleRecordSnapshot(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		StepNo int `json:"step_no"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	treeSHA, err := run.CaptureStepSnapshot(r.Context(), s.Store, s.WorkspaceRoot, runID, body.StepNo)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"run_id": runID, "step_no": body.StepNo, "tree_sha": treeSHA})
}
func (s *Server) handleRewind(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		StepNo   int    `json:"step_no"`
		Expected string `json:"expected_tree_sha,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	treeSHA, err := run.RewindToStep(r.Context(), s.Store, s.WorkspaceRoot, runID, body.StepNo, body.Expected)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, sql.ErrNoRows) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":            runID,
		"rewound_step_no":   body.StepNo,
		"restored_tree_sha": treeSHA,
	})
}

func (s *Server) handleHashEdit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path               string           `json:"path,omitempty"`
		ExpectedFileSHA256 string           `json:"expected_file_sha256,omitempty"`
		Buffer             string           `json:"buffer,omitempty"`
		Hunks              []tools.EditHunk `json:"hunks"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Path != "" {
		out, err := tools.ApplyHashEditFileCAS(s.WorkspaceRoot, body.Path, body.ExpectedFileSHA256, body.Hunks, nil)
		if err != nil {
			code := http.StatusConflict
			if errors.Is(err, tools.ErrForbiddenTarget) {
				code = http.StatusForbidden
			}
			writeJSON(w, code, map[string]any{"error": err.Error(), "preserved": out})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": body.Path, "content": out})
		return
	}
	out, err := tools.ApplyHashEdit(body.Buffer, body.Hunks)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "preserved": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"content": out})
}
