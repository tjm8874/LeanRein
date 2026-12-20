package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/session"
)

// Distinguish absent (the initial cursor) from empty, repeated or malformed values.
func parseCursor(values []string) (int64, bool) {
	if len(values) == 0 {
		return 0, true
	}
	if len(values) != 1 || len(values[0]) > policy.StreamCursorDigits {
		return 0, false
	}
	n, err := strconv.ParseUint(values[0], 10, 63)
	return int64(n), err == nil
}

// handleSessionStreamSSE (§6.2) replays `K < event_id <= W`, emits `event: replay_sync` `{"watermark_event_id": W}`.
func (s *Server) handleSessionStreamSSE(w http.ResponseWriter, r *http.Request) {
	sessID := r.PathValue("session_id")
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	q, h := query["after_event_id"], r.Header.Values("Last-Event-ID")
	afterK, qOK := parseCursor(q)
	headerK, hOK := parseCursor(h)
	if !policy.ResolveStreamResumeCursor(parseErr == nil && qOK, hOK, len(q) == 0 || len(h) == 0 || afterK == headerK) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid or conflicting stream cursor"})
		return
	}
	if len(q) == 0 {
		afterK = headerK
	}
	evs, err := session.VisibleEvents(r.Context(), s.Store, sessID, afterK)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	principal, _ := authenticatedPrincipal(r.Context())
	if !s.Store.CanResume(r.Context(), s.ProjectID, principal, sessID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "active project membership required"})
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
